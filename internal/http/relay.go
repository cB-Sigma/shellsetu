package httpapi

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/internal/privacy"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// relayPath is the relay's route.
const relayPath = "/api/v1/relay"

// Target is a server the relay may connect to.
type Target struct {
	// ID is what the web app sends back in ?target=. For a configured target it is the name.
	ID string
	// Name is what the web app shows.
	Name string
	// Host is the address dialled.
	Host string
	// Port is the port dialled: the one an administrator listed (SSH_TARGETS, the access service) or the person typed
	// (a personal connection); 0 is 22. Whatever the port, the relay carries only SSH (sshgate.go).
	Port int
}

// port is the port the target is dialled on.
func (t Target) port() int { return sshaddr.OrDefault(t.Port) }

// portFields are the log fields that name the port a session is dialled on: none on port 22, "port" on any other.
func (t Target) portFields() []any {
	if t.port() == sshaddr.DefaultPort {
		return nil
	}
	return []any{"port", t.port()}
}

// Dialer opens the TCP connection to a target's SSH port. Tests replace it; production uses DialSSH.
type Dialer func(ctx context.Context, target Target) (net.Conn, error)

// Relay carries SSH between a browser (a WebSocket of binary messages) and a target's SSH port. It only copies bytes:
// the SSH session is encrypted between the browser and the server, so the relay never sees keys or content. Before
// it copies, both sides must show that they speak SSH (sshgate.go), so that no port becomes a tunnel to anything else.
type Relay struct {
	// wag verifies the relay's own access tokens, which agents with a Workload Authorization Grant present
	// (internal/agentauth); nil without WAG.
	wag *agentauth.Authority
	// policyWithoutSignIn refuses every session (Deps.PolicyWithoutSignIn).
	policyWithoutSignIn bool
	logger              *slog.Logger
	targets             map[string]Target
	ordered             []Target
	dial                Dialer
	maxSessions         int64
	sessions            atomic.Int64
	// publicHost is the host name the service is served under (set by NewRouter from Deps.PublicHost); empty when
	// not configured. See originAllowed.
	publicHost string
	// pingEvery is how often the relay pings the browser, and pongWait how long the browser has to answer before the
	// session is dropped. Fields so that tests can shorten them.
	pingEvery time.Duration
	pongWait  time.Duration
	// access is the sign-in the relay requires (set by NewRouter from Deps.Access); nil is the trial, without one.
	access *Access
	// book holds the sessions the directory has on record (see sessions.go).
	book sessionBook
	// personal are the networks personal connections may reach (set by NewRouter from Deps.PersonalNetworks); empty
	// means there are none. See personal.go.
	personal []netip.Prefix
	// ownAddresses returns this machine's own addresses, which a personal connection never reaches.
	ownAddresses func() []netip.Addr
	// clientLog is how much of a client address the relay's log lines carry (set by NewRouter from
	// Deps.LogClientAddress). It never changes what the directory is told.
	clientLog privacy.ClientAddress
	// events takes the session events (set by NewRouter from Deps.Events); nil sends none.
	events EventSink
	// logSearchURL is told to the page in /api/v1/config (set by NewRouter from Deps.LogSearchURL).
	logSearchURL string
	// keychain is told to the page in /api/v1/config (set by NewRouter from Deps.Keychain).
	keychain KeychainSettings
	// live holds every session being carried, for Shutdown (shutdown.go).
	live liveRegistry
	// assist answers the page's AI requests (set by NewRouter from Deps.Assist); nil while they are off.
	assist *assist.Service
	// trustedProxies are the proxies whose X-Forwarded-For is believed (set by NewRouter from Deps.TrustedProxies).
	trustedProxies []netip.Prefix
	// gated holds the sessions the mesh is asked about again (mesh.go).
	gated gatedBook
	// proxyWarned keeps the mesh's warning about an untrusted proxy to one line, identityWarned that about a sign-in
	// without an identity, and meshWarned the "mesh unreachable" lines of people's requests to a few (mesh.go).
	proxyWarned    sync.Once
	identityWarned sync.Once
	meshWarned     warnEvery
	// meshPersonLogged keeps the "mesh unavailable to a person" lines of people's requests to a few.
	meshPersonLogged warnEvery
	// resolve looks up a listed server's name for an agent's session (agents.go) and for one on a chosen port
	// (portchoice.go); nil is the system's resolver.
	resolve Resolver
	// knownWait bounds each lookup of a known server's name for a chosen port (portchoice.go); 0 is resolveWait. A
	// field so that tests need not wait.
	knownWait time.Duration
	// knownNet resolves those names in tests (portchoice.go, strictResolverDialling); nil is the strict system one.
	knownNet *net.Resolver
	// personalLimit bounds the personal connections each person (or, without sign-in, each client address) asks for
	// (personal.go).
	personalLimit personalLimiter
	// bannerWait is how long both sides have to show that they speak SSH (sshgate.go); 0 is the constant. A field so
	// that tests can shorten it.
	bannerWait time.Duration
}

// NewRelay builds the relay for targets. A nil dial means DialSSH; maxSessions below 1 means 64.
func NewRelay(logger *slog.Logger, targets []Target, maxSessions int, dial Dialer) *Relay {
	if dial == nil {
		dial = DialSSH
	}
	if maxSessions < 1 {
		maxSessions = 64
	}
	if logger == nil {
		logger = slog.Default()
	}
	byID := make(map[string]Target, len(targets))
	ordered := make([]Target, 0, len(targets))
	for _, target := range targets {
		if target.ID == "" {
			target.ID = target.Name
		}
		byID[target.ID] = target
		ordered = append(ordered, target)
	}
	return &Relay{
		logger: logger, targets: byID, ordered: ordered, dial: dial, maxSessions: int64(maxSessions),
		pingEvery: pingEvery, pongWait: pongWait,
		book:         sessionBook{heartbeatEvery: heartbeatEvery, silenceLimit: silenceLimit},
		ownAddresses: localAddresses,
	}
}

// DialSSH is the production Dialer: it connects to the target's host on its port, giving up after 10 seconds.
func DialSSH(ctx context.Context, target Target) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(target.Host, strconv.Itoa(target.port())))
}

// TargetBody is one server in the /api/v1/targets response.
type TargetBody struct {
	// ID is what the page asks the relay for; Name, Host and Port are shown (the port when it is not 22).
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
	// Port is the port the relay dials, always given: 22 unless the server was listed with another.
	Port int `json:"port"`
}

// TargetsBody is the /api/v1/targets response.
type TargetsBody struct {
	Success bool         `json:"success"`
	Targets []TargetBody `json:"targets"`
}

// listTargets answers GET /api/v1/targets: the servers the relay may reach, in configuration order. With sign-in it
// needs the person's token (401 without), and with a directory the list is the directory's answer for that person on
// that device: 403 with the directory's reason when it knows no such device, 503 when it cannot be asked.
func (r *Relay) listTargets(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	targets := r.ordered
	if r.access != nil {
		who, ok := r.person(w, req)
		if !ok || !r.relayAgentNeedsNoDirectory(w, who) {
			return
		}
		if targets, ok = r.targetsFor(w, req, who); !ok {
			return
		}
		if who.Agent != "" {
			targets = r.relayAgentListed(who, targets)
		}
	}
	body := TargetsBody{Success: true, Targets: make([]TargetBody, 0, len(targets))}
	for _, target := range targets {
		body.Targets = append(body.Targets, TargetBody{ID: target.ID, Name: target.Name, Host: target.Host, Port: target.port()})
	}
	respond.JSON(w, http.StatusOK, body)
}

// targetsFor returns the servers who may reach: those listedFor returns, narrowed by the mesh when there is one
// (mesh.go). When it cannot, it has answered.
func (r *Relay) targetsFor(w http.ResponseWriter, req *http.Request, who accessapi.Person) ([]Target, bool) {
	listed, ok := r.listedFor(w, req, who)
	if !ok {
		return nil, false
	}
	narrowed, ok := r.meshFilter(w, req, who, listed)
	if ok && r.access.Discovery != nil {
		// A name found twice in the mesh is told apart among the servers this person may reach, not among all.
		narrowed = distinctNames(narrowed)
	}
	return narrowed, ok
}

// listedFor returns the servers listed for who: the directory's answer, or every configured target without one. A
// name the directory lists twice is told apart by its ID, since the page shows and remembers servers by name.
func (r *Relay) listedFor(w http.ResponseWriter, req *http.Request, who accessapi.Person) ([]Target, bool) {
	if r.access.Discovery != nil {
		return r.discovered(w, req, who)
	}
	if r.access.Directory == nil {
		return r.ordered, true
	}
	listed, err := r.access.Directory.Targets(req.Context(), who)
	if err != nil {
		r.refuseForDirectory(w, err)
		return nil, false
	}
	targets := make([]Target, 0, len(listed))
	for _, entry := range listed {
		if r.isPersonal(entry.ID) {
			// Such an ID would be taken for a personal connection and never reach the directory: not offered.
			r.logger.Warn("the access service lists a server under an ID that starts with addr:; left out", keyTarget, entry.Name)
			continue
		}
		if entry.Port != 0 && !sshaddr.Valid(entry.Port) {
			r.logger.Warn("the access service lists a server on a port that is not 1 to 65535; left out", keyTarget, entry.Name, "port", entry.Port)
			continue
		}
		targets = append(targets, Target{ID: entry.ID, Name: entry.Name, Host: entry.Host, Port: entry.Port})
	}
	return distinctNames(targets), true
}

// distinctNames tells apart, by its ID, a name listed twice (or none): the page shows and remembers servers by name.
func distinctNames(targets []Target) []Target {
	seen := map[string]bool{}
	for i, target := range targets {
		if target.Name == "" || seen[target.Name] {
			targets[i].Name = strings.TrimSpace(target.Name + " " + target.ID)
		}
		seen[targets[i].Name] = true
	}
	return targets
}

// Close codes the web app tells apart (4000-4999 are for applications).
const (
	closeTargetUnreachable websocket.StatusCode = 4001
	closeTargetClosed      websocket.StatusCode = 4002
	closeBrowserSilent     websocket.StatusCode = 4003
	// closeAccessEnded: the directory said the session must end (an administrator cut it, or the person's access
	// to the server no longer holds), or refused to record it.
	closeAccessEnded websocket.StatusCode = 4004
	// closeAccessUnknown: the directory could not be reached to record the session, or has not answered for so long
	// that it no longer counts the session as open.
	closeAccessUnknown websocket.StatusCode = 4005
	// closeAgentLimit (4006, agents.go): an agent session reached AGENT_MAX_SESSION.
)

const (
	messageOwnPageOnly = "the relay only answers this service's own page"
	messageFull        = "the relay is at its session limit; try again shortly"
)

// Timings follow the relays this one is modelled on (sshterm-server, tlsproxy): a ping well inside the usual 60-second
// proxy idle timeout, and bounded writes so neither side can hold a goroutine for good.
const (
	// pingEvery is how often the relay pings the browser; a session that carries no bytes stays open through proxies.
	pingEvery = 25 * time.Second
	// pongWait is how long the browser has to answer a ping before the session is dropped.
	pongWait = 20 * time.Second
	// writeWait bounds one write to the server.
	writeWait = 15 * time.Second
	// maxMessage is the largest WebSocket message accepted: an SSH packet is at most 256 KiB plus framing, and the
	// library's 32 KiB default would cut large ones.
	maxMessage = 1 << 20
)

// originAllowed is the relay's rule about who may open it.
//
// With a public host configured: the request must have been sent to that host name (Host header, compared without
// regard to case) and its Origin must be absent or exactly https://<public host>. http:// is also accepted when the
// public host is localhost or 127.0.0.1 (local use, where there is no TLS). "null" and every other origin are refused.
//
// Without one: the Origin must be absent or name the host the request itself was sent to, whatever its scheme. That
// trusts the request's own Host header, so it only holds where something in front (an ingress rule) already decides
// which host names reach the service.
//
// Why a request without any Origin header is let through: the rule exists to stop another site's page from using a
// visitor's browser (and its network position) against the relay. Browsers always send Origin on a WebSocket
// handshake, and on the cross-origin POSTs that ask for a ticket or a certificate, and a page cannot remove it; so
// every request a browser makes on another site's behalf carries that site's origin and is refused here. A request
// with no Origin at all comes from a program that is not a browser (the command-line client cmd/shellsetu, its MCP
// server, curl), which could reach the relay directly anyway and gains nothing from the rule. Such a client is held
// to everything else exactly as the page is: the Host rule above, and with sign-in a verified token for a ticket and
// a single-use ticket, bound to the person, the target and the client address, for the WebSocket. An Origin that is
// present but foreign, "null" included, stays refused.
func (r *Relay) originAllowed(req *http.Request) bool {
	origin := req.Header.Get("Origin")
	if r.publicHost == "" {
		if origin == "" {
			return true
		}
		parsed, err := url.Parse(origin)
		return err == nil && parsed.Host != "" && strings.EqualFold(parsed.Host, req.Host)
	}
	if !strings.EqualFold(req.Host, r.publicHost) {
		return false
	}
	if origin == "" || origin == "https://"+r.publicHost {
		return true
	}
	return isLoopbackName(r.publicHost) && origin == "http://"+r.publicHost
}

// isLoopbackName reports whether host (optionally host:port) is localhost or 127.0.0.1.
func isLoopbackName(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return host == "localhost" || host == "127.0.0.1"
}

// isWebSocketUpgrade reports whether req asks to become a WebSocket.
func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
}

// ProbeBody answers a plain GET of the relay's URL for a target the relay would carry right now.
type ProbeBody struct {
	Success   bool `json:"success"`
	Available bool `json:"available"`
}

// connect answers GET /api/v1/relay?target=<id>: it upgrades to a WebSocket and copies bytes both ways until either
// side closes. Refused before the upgrade, in this order and without taking a session slot: another site's page or a
// wrong host name (403, see originAllowed), an unknown target (404), too many sessions (503). Only binary messages
// are carried; a text message ends the session.
//
// With sign-in the request also carries ?ticket=<value> from POST /api/v1/relay/tickets (see ticketBox): without a
// ticket that is unused, in time, for this target and from the same address the answer is 401; with broken settings
// it is 503. The session is then recorded with the directory, if there is one, before a byte is copied. What is
// recorded about the certificate the session logs in with is what the ticket holds; nothing in this request is read
// for it.
//
// After the dial nothing is copied until both sides have shown that they speak SSH (sshgate.go): a port whose answer
// is positively not SSH is closed with 4007, a client that does not start with an identification line with 4008, and
// a server that shows nothing in time with 4009.
//
// A plain GET (no WebSocket upgrade) is the page's probe: a browser tells a page nothing about a WebSocket that
// failed to open, so the page asks the same URL why. It gets the same refusals, or 200 with ProbeBody; it takes no
// session slot and nothing is dialled. With sign-in the probe needs no ticket and says nothing about targets.
func (r *Relay) connect(w http.ResponseWriter, req *http.Request) {
	granted, ok := r.admit(w, req)
	if !ok {
		return
	}
	defer r.sessions.Add(-1)
	release, ok := r.admitAgent(w, granted)
	if !ok {
		return
	}
	defer release()
	target := granted.target

	// The origin was checked above, by a rule at least as strict as the library's own (Origin host equals Host).
	socket, err := websocket.Accept(w, req, nil)
	if err != nil {
		// Accept has already answered (400 or 426: not a proper WebSocket handshake); nothing was relayed.
		r.logger.Info(logRefused, keyTarget, target.Name, "err", err)
		return
	}

	started := time.Now()
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()

	// The mesh first, whatever the session's kind: a session it refuses is never dialled nor recorded anywhere.
	if !r.meshAdmits(ctx, granted, socket) {
		return
	}
	upstream, dialled, err := r.dialGrant(ctx, granted)
	if err != nil {
		r.logger.Warn("relay target unreachable", append([]any{keyTarget, target.Name, "err", err}, target.portFields()...)...)
		_ = socket.Close(closeTargetUnreachable, fmt.Sprintf("the server's SSH port (%d) can't be reached", target.port()))
		return
	}
	live := &liveSession{
		target: target, socket: socket, upstream: upstream, cancel: cancel, code: closeTargetClosed, end: accessapi.EndServerClosed,
		dialled: dialled,
	}
	r.noteAssistHandle(req, granted, live)
	defer r.track(live)()
	browser := websocket.NetConn(ctx, socket, websocket.MessageBinary)
	// After NetConn, which switches the library's read limit off: a larger message ends the session (1009).
	socket.SetReadLimit(maxMessage)
	if !r.record(ctx, granted, live) {
		return
	}
	// Nothing is logged as opened or copied until both sides have shown that they speak SSH. A session that does
	// not is reported to the directory as ended at the next heartbeat.
	held := r.gateSSH(granted, live, browser)
	if held.outcome != gateOpen && held.outcome != gateServerEnded {
		r.book.finished(live, 0, 0)
		return
	}
	defer r.trackGated(granted, live)()
	defer r.limitAgent(granted, live)()
	r.logger.Info("relay opened", r.openedFields(granted, live)...)
	r.emitOpened(granted, live, started)

	// A server that closed after its identification line, before its first packet, is a session it ended; none of its
	// bytes are passed on, the client's line went to it.
	toServer, toBrowser := int64(held.clientLine), int64(0)
	if held.outcome == gateOpen {
		passedToServer, passedToBrowser := r.pass(live, browser, held)
		carriedToServer, carriedToBrowser := r.carry(ctx, live, browser)
		toServer, toBrowser = carriedToServer+passedToServer, carriedToBrowser+passedToBrowser
	}
	r.book.finished(live, toServer, toBrowser)
	r.logger.Info("relay closed", r.closedFields(granted, live, started, toServer, toBrowser)...)
	r.emitClosed(granted, live, started, toServer, toBrowser)
}

// closedFields are the fields of the "relay closed" line.
func (r *Relay) closedFields(granted grant, live *liveSession, started time.Time, toServer, toBrowser int64) []any {
	closed := append([]any{keyTarget, live.target.Name}, live.target.portFields()...)
	closed = append(closed,
		"duration_ms", time.Since(started).Milliseconds(),
		"bytes_to_server", toServer,
		"bytes_to_browser", toBrowser,
		"browser_silent", live.code == closeBrowserSilent,
	)
	if granted.kind.agent() {
		closed = append(closed, keyCredentialKind, granted.kind.credentialKind(), "agent_max_session", live.code == closeAgentLimit)
		closed = append(closed, subjectFields(granted.person.Principal)...)
	}
	return append(closed, r.personalFields(granted, live)...)
}

// personalFields are what the log lines of a personal connection add: nothing else records one, so both lines name
// the session (an ID of the relay's own), the person and where they connected from. Empty for a listed server.
func (r *Relay) personalFields(granted grant, live *liveSession) []any {
	if !granted.personal {
		return nil
	}
	fields := []any{"personal", true, "session", live.localID}
	if granted.person.Email != "" {
		fields = append(fields, r.personFields(granted.person)...)
	}
	return fields
}

// personFields name a signed-in person in a log line: who, and where they connected from as LOG_CLIENT_ADDRESS
// allows (the whole address, its network, or no client field at all).
func (r *Relay) personFields(who accessapi.Person) []any {
	fields := append([]any{"user", who.Email}, viaClientFields(who)...)
	if client := r.clientLog.Apply(who.ClientAddress); client != "" {
		fields = append(fields, "client", client)
	}
	return fields
}

// logRefused is the log line for a request the relay did not carry.
const logRefused = "relay refused"

// keyTarget is both the query parameter that names a server and the log key for its name.
const keyTarget = "target"

// openedFields are the fields of the "relay opened" line. Without a directory the line is the only record of who
// connected, so it names the person; with one, it names the session the directory holds.
//
// The same goes for the kind of client that asked for the ticket (client_kind: browser, cli or agent) and for the
// certificate the page said the session logs in with (cert_serial, cert_fingerprint): a
// session the directory holds was reported to it with them, and every other session (a personal connection, a relay
// without a directory) has them here, because this line is then the only record. They are the browser's claim, not
// something the relay saw (certificate.go).
func (r *Relay) openedFields(granted grant, live *liveSession) []any {
	fields := append([]any{keyTarget, live.target.Name}, live.target.portFields()...)
	fields = append(fields, "sessions", r.sessions.Load())
	switch {
	case granted.personal:
		fields = append(fields, r.personalFields(granted, live)...)
	case live.id != "":
		return append(fields, "session", live.id)
	case granted.person.Email != "":
		fields = append(fields, r.personFields(granted.person)...)
	}
	if r.access != nil {
		// With a ticket there is a kind of client to name (browser, cli, agent); the trial has neither.
		fields = append(fields, keyClientKind, granted.kind.claimed.logged(), keyCredentialKind, granted.kind.credentialKind())
	}
	if granted.kind.agent() {
		fields = append(fields, subjectFields(granted.person.Principal)...)
	}
	if live.dialled != "" {
		fields = append(fields, "dial_address", live.dialled)
	}
	return append(fields, granted.certificate.logFields()...)
}

// carry copies bytes both ways until either side ends or the session is cut, and returns how many went each way.
// browser is the session's WebSocket as a stream, past the SSH gate (sshgate.go).
func (r *Relay) carry(ctx context.Context, live *liveSession, browser net.Conn) (toServer, toBrowser int64) {
	const ended = "the SSH connection ended"
	var copies sync.WaitGroup
	copies.Add(2)
	go func() {
		defer copies.Done()
		toServer, _ = io.Copy(deadlineWriter{live.upstream}, browser)
		live.close(closeTargetClosed, ended, accessapi.EndClientClosed)
	}()
	go func() {
		defer copies.Done()
		toBrowser, _ = io.Copy(browser, live.upstream)
		live.close(closeTargetClosed, ended, accessapi.EndServerClosed)
	}()
	// Pings need the browser's pong, which only arrives while something reads the socket: the copy above does.
	go r.keepPinging(ctx, live.socket, func() {
		live.close(closeBrowserSilent, "the browser stopped answering", accessapi.EndClientClosed)
	})
	copies.Wait()
	return toServer, toBrowser
}

// grant is what admit found a request may do: open a session to target, for person when there is a sign-in.
type grant struct {
	target Target
	person accessapi.Person
	// personal: a connection to an address the person typed (personal.go), which the directory is not told of.
	personal bool
	// certificate is what the ticket holds about the certificate the session logs in with: the page's claim, made
	// when it asked for the ticket (certificate.go). Empty without sign-in, where there is no ticket to hold one.
	certificate certificateClaim
	// kind is what kind of client the ticket was asked for by (clientkind.go), and whether the credential is an
	// agent's (agents.go); empty without sign-in.
	kind sessionKind
	// pinned are the only addresses the session dials: an agent's (agents.go, agentPin) and one on a chosen port
	// (portchoice.go, chosenPortPin); empty: the target's host.
	pinned []netip.Addr
	// portChosen: target.Port is the port the person chose for a listed server (portchoice.go), not the listed one.
	portChosen bool
}

// admit answers everything that is not a session: the refusals (wrong origin, unknown target or no valid ticket,
// session limit) and the probe. It reports true when the request is a WebSocket upgrade that now holds a session
// slot, which the caller gives back.
func (r *Relay) admit(w http.ResponseWriter, req *http.Request) (grant, bool) {
	if !r.originAllowed(req) {
		r.logger.Info(logRefused, "reason", "origin")
		respond.Error(w, http.StatusForbidden, messageOwnPageOnly)
		return grant{}, false
	}
	upgrade := isWebSocketUpgrade(req)
	if !upgrade {
		w.Header().Set(headerCacheControl, noStore)
	}
	granted, ok := r.granted(w, req, upgrade)
	if !ok {
		return grant{}, false
	}
	if !upgrade {
		if r.sessions.Load() >= r.maxSessions {
			respond.Refusal(w, http.StatusServiceUnavailable, codeRelayBusy, messageFull)
			return grant{}, false
		}
		respond.JSON(w, http.StatusOK, ProbeBody{Success: true, Available: true})
		return grant{}, false
	}
	if r.sessions.Add(1) > r.maxSessions {
		r.sessions.Add(-1)
		respond.Refusal(w, http.StatusServiceUnavailable, codeRelayBusy, messageFull)
		return grant{}, false
	}
	return granted, true
}

// granted finds what the request may open: the configured target it names (on the port ?port= chooses, portchoice.go),
// or with sign-in what its ticket is for. A ?port= given with a ticket must be the port the ticket is for: the ticket
// binds it. When there is nothing, it has answered.
func (r *Relay) granted(w http.ResponseWriter, req *http.Request, upgrade bool) (grant, bool) {
	query := req.URL.Query()
	port, ok := portFromQuery(w, query)
	if !ok {
		return grant{}, false
	}
	if r.access == nil && r.policyWithoutSignIn {
		// An external policy that cannot be asked without sign-in: closed, not the trial's open door.
		respondPolicyUnavailable(w)
		return grant{}, false
	}
	if r.access == nil {
		return r.trialGrant(w, req, query.Get(keyTarget), port, upgrade)
	}
	if r.access.Broken {
		respond.Refusal(w, http.StatusServiceUnavailable, codeMisconfigured, messageMisconfigured)
		return grant{}, false
	}
	if !upgrade {
		// The probe: who asks is unknown, so nothing is said about servers.
		return grant{}, true
	}
	held, ok := r.access.tickets.redeem(query.Get("ticket"), time.Now())
	if !ok || !held.matches(query.Get(keyTarget), port, clientAddress(req, r.access.TrustedProxies)) {
		r.logger.Info(logRefused, "reason", "ticket")
		respond.Refusal(w, http.StatusUnauthorized, codeSignInRequired, "the relay needs a fresh ticket for this session")
		return grant{}, false
	}
	return grant{
		target: held.target, person: held.person, personal: held.personal, certificate: held.certificate, kind: held.kind, pinned: held.pinned,
		portChosen: held.portChosen,
	}, true
}

// matches reports whether a WebSocket for targetID, from client, on port (0: none named) may redeem t.
func (t ticket) matches(targetID string, port int, client string) bool {
	return t.target.ID == targetID && t.person.ClientAddress == client && (port == 0 || port == t.target.port())
}

// keepPinging pings the browser until ctx ends, and calls silent when a pong does not come back in time.
func (r *Relay) keepPinging(ctx context.Context, socket *websocket.Conn, silent func()) {
	ticker := time.NewTicker(r.pingEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pingCtx, stop := context.WithTimeout(ctx, r.pongWait)
			err := socket.Ping(pingCtx)
			stop()
			if err != nil && ctx.Err() == nil {
				silent()
				return
			}
		}
	}
}

// deadlineWriter bounds every write to the server, so a server that stops reading can't hold the relay.
type deadlineWriter struct {
	conn net.Conn
}

func (w deadlineWriter) Write(p []byte) (int, error) {
	_ = w.conn.SetWriteDeadline(time.Now().Add(writeWait))
	return w.conn.Write(p)
}
