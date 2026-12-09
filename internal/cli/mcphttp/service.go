package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/cb-sigma/shellsetu/internal/cli/mcpserver"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
)

// The log lines (docs/LOGS.md, "The remote MCP service").
const (
	logToolCall       = "mcp tool call"
	logSessionRefused = "mcp session refused"
	logKeysUnreadable = "the relay's keys cannot be read"
	logServing        = "remote MCP service serving"
)

// pendingGrace is how long a session the service admitted may go without its first request being seen.
const pendingGrace = 30 * time.Second

// Options are what the service needs besides its settings.
type Options struct {
	Logger *slog.Logger
	// HTTP reaches the relay; nil: relayclient.HTTPClient.
	HTTP *http.Client
	// Version names the program, in MCP and to the relay.
	Version string
	// Now is the clock (tests); nil: time.Now.
	Now func() time.Time
}

// Service is the remote MCP service: its handler and its sessions.
type Service struct {
	settings Settings
	options  Options
	verifier *verifier
	// seed is the known hosts of --known-hosts; knownHosts are each agent's own, starting from it, so that what one
	// agent's first connection trusts (--accept-new-host-keys) is trusted for that agent only.
	seed       map[string]remote.KnownHost
	hostsMu    sync.Mutex
	knownHosts map[string]*remote.KnownHosts

	mu       sync.Mutex
	sessions map[*agentSession]bool
}

// New builds the service for settings (WithDefaults and Check first).
func New(settings Settings, options Options) (*Service, error) {
	if options.Logger == nil {
		options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if options.HTTP == nil {
		options.HTTP = relayclient.HTTPClient()
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	var seed map[string]remote.KnownHost
	if settings.KnownHostsFile != "" {
		// A file that is not there would trust no server, silently: every call would fail on an unknown host.
		if _, err := os.Stat(settings.KnownHostsFile); err != nil {
			return nil, fmt.Errorf("--known-hosts %s cannot be read: %w", settings.KnownHostsFile, err)
		}
		var err error
		if seed, err = remote.ReadKnownHostsFile(settings.KnownHostsFile); err != nil {
			return nil, err
		}
	}
	logger := options.Logger
	keys := &keySet{relay: settings.Relay, issuer: settings.AuthorizationServer, gateway: settings.Gateway, client: options.HTTP, now: options.Now,
		logger: func(err error) { logger.Warn(logKeysUnreadable, "cause", err.Error()) }}
	return &Service{
		settings: settings, options: options, verifier: &verifier{keys: keys, resource: settings.Resource, now: options.Now},
		seed: seed, knownHosts: map[string]*remote.KnownHosts{}, sessions: map[*agentSession]bool{},
	}, nil
}

// Handler serves the protected resource metadata (RFC 9728) and MCP (streamable HTTP) behind the bearer token.
func (s *Service) Handler() http.Handler {
	metadata := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource: s.settings.Resource, AuthorizationServers: []string{s.settings.AuthorizationServer},
		BearerMethodsSupported: []string{"header"}, ResourceName: s.settings.ResourceName,
	})
	streamable := mcp.NewStreamableHTTPHandler(s.serverFor, &mcp.StreamableHTTPOptions{
		SessionTimeout: s.settings.IdleTimeout,
		// The Host header is checked against the resource's own host (onlyOurHost), which is stricter.
		DisableLocalhostProtection: true,
	})
	protected := auth.RequireBearerToken(verified, &auth.RequireBearerTokenOptions{ResourceMetadataURL: s.settings.metadataURL(), ClockSkew: clockSkew})
	mux := http.NewServeMux()
	// RFC 9728 §3.3: the well-known path with the resource's path inserted (the bare one for a resource without one).
	mux.Handle(s.settings.metadataPath(), metadata)
	mux.Handle(s.settings.mcpPath(), s.bounded(s.checked(protected(s.admitted(streamable)))))
	return s.onlyOurHost(mux)
}

// verifiedKey carries the verifier's answer from checked to the SDK's middleware.
type verifiedKey struct{}

// verdict is the verifier's answer about a request's token.
type verdict struct {
	info *auth.TokenInfo
	err  error
}

// checked verifies the request's bearer token before the SDK's middleware sees it, so that a key set the relay
// cannot give now is 503 (the agent keeps its token and tries again) and not 401; without a token the SDK answers.
func (s *Service) checked(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		token, ok := bearerToken(req)
		if !ok {
			next.ServeHTTP(w, req)
			return
		}
		info, err := s.verifier.verify(req.Context(), token, req)
		if errors.Is(err, errKeysUnavailable) {
			w.Header().Set("Retry-After", strconv.Itoa(int(failureBackoff.Seconds())))
			http.Error(w, "the service cannot check tokens right now; try again shortly", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), verifiedKey{}, verdict{info: info, err: err})))
	})
}

// verified is the SDK's verifier: the answer checked gave for this request.
func verified(_ context.Context, _ string, req *http.Request) (*auth.TokenInfo, error) {
	answer, ok := req.Context().Value(verifiedKey{}).(verdict)
	if !ok || (answer.info == nil && answer.err == nil) {
		return nil, errToken
	}
	return answer.info, answer.err
}

// bearerToken is the request's bearer token, read as the SDK reads it.
func bearerToken(req *http.Request) (string, bool) {
	fields := strings.Fields(req.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "bearer") {
		return "", false
	}
	return fields[1], true
}

// onlyOurHost answers only requests for the resource's own host: a page elsewhere cannot reach the service through
// a name of its own (DNS rebinding). A proxy in front must pass the Host header on.
func (s *Service) onlyOurHost(next http.Handler) http.Handler {
	host := hostOf(s.settings.Resource)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if canonicalHost(req.Host, s.settings.Resource) != host {
			http.Error(w, "this service answers for "+host+" only", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// bounded caps a request's body, and refuses a token in the query: the bearer token goes in the header only.
func (s *Service) bounded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Has("access_token") {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_request"`)
			http.Error(w, "the access token goes in the Authorization header, never in the address", http.StatusBadRequest)
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, s.settings.MaxBody)
		if req.Method == http.MethodPost && batched(req) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_request"`)
			http.Error(w, "JSON-RPC batches are not taken: MCP has had none since 2025-06-18", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// leadingSpaceLimit bounds the white space read before a body's first character.
const leadingSpaceLimit = 1 << 10

// batched reports whether the body is a JSON-RPC batch (its first character other than white space is '['), or
// starts with more white space than leadingSpaceLimit; it leaves the body whole for the next reader. A batch could
// answer one of its requests before its initialize is done, which would free the new session's place too early.
func batched(req *http.Request) bool {
	reader := bufio.NewReaderSize(req.Body, leadingSpaceLimit+1)
	req.Body = struct {
		io.Reader
		io.Closer
	}{reader, req.Body}
	start, _ := reader.Peek(leadingSpaceLimit + 1)
	first := bytes.TrimLeft(start, " \t\r\n")
	return len(first) == 0 && len(start) > leadingSpaceLimit || len(first) > 0 && first[0] == '['
}

// sessionHeader is the header of MCP's streamable HTTP that names a session.
const sessionHeader = "Mcp-Session-Id"

// admittedKey carries a new session's place to serverFor.
type admittedKey struct{}

// admitted gives a request that starts a session (no Mcp-Session-Id) a place within the limits, or answers 429.
func (s *Service) admitted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.Header.Get(sessionHeader) != "" {
			next.ServeHTTP(w, req)
			return
		}
		info := auth.TokenInfoFromContext(req.Context())
		session, refusal := s.admit(info)
		if session == nil {
			s.options.Logger.Info(logSessionRefused, append(whoFields(info), "reason", refusal)...)
			w.Header().Set("Retry-After", strconv.Itoa(int(pendingGrace.Seconds())))
			http.Error(w, "too many sessions at once ("+refusal+"); close one or try again later", http.StatusTooManyRequests)
			return
		}
		// A request that makes no session (malformed, refused) gives its place back before it is answered, so that the
		// client's next request finds it free.
		answer := &releasing{ResponseWriter: w, release: func() { s.releaseUnlessAttached(session) }}
		next.ServeHTTP(answer, req.WithContext(context.WithValue(req.Context(), admittedKey{}, session)))
		answer.once.Do(answer.release)
	})
}

// releaseUnlessAttached gives session's place back, and counts it ended, when no initialised MCP session was made
// for it: a malformed or refused request, or one such as server/discover, which go-sdk clients send before
// initialize and after which the SDK closes the session it made.
func (s *Service) releaseUnlessAttached(session *agentSession) {
	if mcpSession, _ := session.state(); mcpSession == nil || mcpSession.InitializeParams() == nil {
		session.end()
		s.release(session)
	}
}

// releasing calls release once, before the answer's header is written (an initialize that made a session has
// attached it by then).
type releasing struct {
	http.ResponseWriter
	once    sync.Once
	release func()
}

func (r *releasing) WriteHeader(status int) {
	r.once.Do(r.release)
	r.ResponseWriter.WriteHeader(status)
}

func (r *releasing) Write(p []byte) (int, error) {
	r.once.Do(r.release)
	return r.ResponseWriter.Write(p)
}

// Flush passes a flush on (the answers that stream need it).
func (r *releasing) Flush() {
	r.once.Do(r.release)
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Unwrap is the writer underneath, for http.ResponseController.
func (r *releasing) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// release drops a session's place.
func (s *Service) release(session *agentSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, session)
}

// The reasons a session is refused.
const (
	refusedTotal = "max_sessions"
	refusedAgent = "max_sessions_per_agent"
)

// admit makes a place for a new session of the token's agent; nil, with the limit, when there is none.
func (s *Service) admit(info *auth.TokenInfo) (*agentSession, string) {
	now := s.options.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	mine := 0
	for session := range s.sessions {
		if session.agent == info.UserID {
			mine++
		}
	}
	switch {
	case len(s.sessions) >= s.settings.MaxSessions:
		return nil, refusedTotal
	case mine >= s.settings.MaxSessionsPerAgent:
		return nil, refusedAgent
	}
	session := &agentSession{service: s, agent: info.UserID, who: whoFields(info), created: now, slots: make(chan struct{}, s.settings.MaxConcurrentCalls)}
	s.sessions[session] = true
	return session, ""
}

// prune drops the places of sessions that ended, or never began, and closes those older than SessionTimeout (their
// places are dropped when they end). s.mu is held.
func (s *Service) prune(now time.Time) {
	for session := range s.sessions {
		mcpSession, ended := session.state()
		switch {
		case ended || (mcpSession == nil && now.Sub(session.created) > pendingGrace):
			delete(s.sessions, session)
		case mcpSession != nil && now.Sub(session.created) > s.settings.SessionTimeout:
			go func() { _ = mcpSession.Close() }()
		}
	}
}

// Prune applies the session timeout now; Serve calls it every minute.
func (s *Service) Prune() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(s.options.Now())
}

// serverFor is the MCP server of a new session: the tools of `shellsetu mcp`, acting for the session's agent only.
func (s *Service) serverFor(req *http.Request) *mcp.Server {
	session, _ := req.Context().Value(admittedKey{}).(*agentSession)
	if session == nil {
		return nil
	}
	server := mcpserver.New(mcpserver.Options{
		Open: session.open, Server: s.settings.Relay, Version: s.options.Version, AcceptNewHostKeys: s.settings.AcceptNewHostKeys,
		Guard: mcpserver.Guard{AllListed: true, ReadOnly: s.settings.ReadOnly},
		// The service logs one line per call itself (session.calls), without what a call carried.
		Log: io.Discard,
	})
	server.AddReceivingMiddleware(session.calls)
	return server
}

// agentSession is one MCP session: its agent, its account at the relay (with the key and certificate kept in memory
// only), and the agent's current access token, which the account presents to the relay.
type agentSession struct {
	service *Service
	// agent is the token's subject, wag:<name>; the SDK lets only a token with the same subject use the session.
	agent string
	// who names the session's holder in the log: the agent, or the person and their client.
	who     []any
	created time.Time
	// slots bound the tool calls running at once in the session (MaxConcurrentCalls).
	slots chan struct{}

	mu      sync.Mutex
	token   string
	session *mcp.ServerSession
	ended   bool
}

// end counts the session ended.
func (a *agentSession) end() {
	a.mu.Lock()
	a.ended = true
	a.mu.Unlock()
}

// state is the session's MCP session (nil before its first request) and whether it ended.
func (a *agentSession) state() (*mcp.ServerSession, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.session, a.ended
}

// attach notes the MCP session the first time a request of it is seen, and its end.
func (a *agentSession) attach(session *mcp.ServerSession) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session != nil || session == nil {
		return
	}
	a.session = session
	go func() {
		_ = session.Wait()
		a.end()
		a.service.Prune()
	}()
}

// currentToken is the access token the agent presented last: what the relay is shown.
func (a *agentSession) currentToken(context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == "" {
		return "", errNoAgent
	}
	return a.token, nil
}

// knownHostsOf is agent's own known hosts, in memory, starting from --known-hosts, and kept until the service
// restarts, so that a key trusted on first use stays the one trusted. They are bounded: an agent reaches only the
// servers its mapping allows, so each holds at most that many (and --known-hosts) per agent of the relay's.
func (s *Service) knownHostsOf(agent string) *remote.KnownHosts {
	s.hostsMu.Lock()
	defer s.hostsMu.Unlock()
	hosts := s.knownHosts[agent]
	if hosts == nil {
		hosts = remote.NewMemoryKnownHosts(s.seed)
		s.knownHosts[agent] = hosts
	}
	return hosts
}

// open is the agent's account at the relay, made when a tool first needs it (mcpserver keeps it for the session).
func (a *agentSession) open(ctx context.Context) (*remote.Account, error) {
	service := a.service
	return remote.ForAgent(ctx, remote.AgentOptions{
		Server: service.settings.Relay, HTTP: service.options.HTTP, UserAgent: "shellsetu-mcp/" + service.options.Version,
		Token: a.currentToken, KnownHosts: service.knownHostsOf(a.agent),
	})
}

// calls notes the session and, for a tool call, takes the call's token as the one shown to the relay (only a token
// of this agent's reaches here), and logs one line: the agent, the tool, the server, the outcome and how long it
// took; never what the call carried or returned.
func (a *agentSession) calls(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if session, ok := req.GetSession().(*mcp.ServerSession); ok {
			a.attach(session)
		}
		call, ok := req.(*mcp.CallToolRequest)
		if !ok {
			return next(ctx, method, req)
		}
		if err := a.takeToken(call); err != nil {
			return nil, err
		}
		return a.tool(ctx, method, call, next)
	}
}

// tool runs a tool call within the session's slots and logs it.
func (a *agentSession) tool(ctx context.Context, method string, call *mcp.CallToolRequest, next mcp.MethodHandler) (mcp.Result, error) {
	started := a.service.options.Now()
	var result mcp.Result
	var err error
	outcome := outcomeRefused
	select {
	case a.slots <- struct{}{}:
		result, err = a.inSlot(ctx, method, call, next)
		outcome = outcomeOf(result, err)
	default:
		err = fmt.Errorf("too many tool calls at once in this session (at most %d); wait for one to end", cap(a.slots))
	}
	a.service.options.Logger.Info(logToolCall, append(slices.Clip(a.who), "tool", toolName(call.Params.Name), "target", targetOf(call.Params.Arguments),
		"outcome", outcome, "duration_ms", a.service.options.Now().Sub(started).Milliseconds())...)
	return result, err
}

// inSlot runs the call in the slot taken for it, and gives the slot back however the call ends.
func (a *agentSession) inSlot(ctx context.Context, method string, call *mcp.CallToolRequest, next mcp.MethodHandler) (mcp.Result, error) {
	defer func() { <-a.slots }()
	return next(ctx, method, call)
}

// outcomeRefused is the outcome of a call over the session's limit.
const outcomeRefused = "refused"

// knownTools are the tools' names, logged as they are; any other name is logged as unknown.
var knownTools = map[string]bool{"list_servers": true, "run_command": true, "read_file": true, "write_file": true}

// toolName is name for the log: a tool's, or "unknown".
func toolName(name string) string {
	if knownTools[name] {
		return name
	}
	return "unknown"
}

// logTargetLimit bounds the target in the log.
const logTargetLimit = 256

// takeToken keeps the call's verified token for the relay; one of another agent is refused (the SDK refuses it first).
func (a *agentSession) takeToken(call *mcp.CallToolRequest) error {
	if call.Extra == nil || call.Extra.TokenInfo == nil || call.Extra.TokenInfo.UserID != a.agent {
		return errNoAgent
	}
	token, _ := call.Extra.TokenInfo.Extra[extraToken].(string)
	if token == "" {
		return errNoAgent
	}
	a.mu.Lock()
	a.token = token
	a.mu.Unlock()
	return nil
}

// targetOf is the server a tool call names, for the log.
func targetOf(arguments json.RawMessage) string {
	var named struct {
		Server string `json:"server"`
	}
	_ = json.Unmarshal(arguments, &named)
	if len(named.Server) > logTargetLimit {
		cut := logTargetLimit
		for cut > 0 && !utf8.RuneStart(named.Server[cut]) {
			cut--
		}
		return named.Server[:cut]
	}
	return named.Server
}

// outcomeOf is ok, failed (the tool answered with an error) or error (the call itself failed).
func outcomeOf(result mcp.Result, err error) string {
	if err != nil {
		return "error"
	}
	if called, ok := result.(*mcp.CallToolResult); ok && called.IsError {
		return "failed"
	}
	return "ok"
}

// hostOf is the resource's host as canonicalHost writes it.
func hostOf(resource string) string {
	parsed, _ := url.Parse(resource)
	return canonicalHost(parsed.Host, resource)
}

// canonicalHost is host (a Host header's) in lowercase, without the resource scheme's default port.
func canonicalHost(host, resource string) string {
	host = strings.ToLower(host)
	switch {
	case strings.HasPrefix(resource, "https://"):
		return strings.TrimSuffix(host, ":443")
	case strings.HasPrefix(resource, "http://"):
		return strings.TrimSuffix(host, ":80")
	}
	return host
}

// Serve serves until ctx ends: TLS when the settings name a certificate, plain HTTP otherwise.
func (s *Service) Serve(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.settings.Listen)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(s.options.Logger.Handler(), slog.LevelWarn)}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = server.Shutdown(shutdown)
				cancel()
				return
			case <-ticker.C:
				s.Prune()
			}
		}
	}()
	s.options.Logger.Info(logServing, "listen", listener.Addr().String(), "resource", s.settings.Resource,
		"authorization_server", s.settings.AuthorizationServer, "relay", s.settings.Relay, "tls", s.settings.TLSCert != "")
	if s.settings.TLSCert != "" {
		err = server.ServeTLS(listener, s.settings.TLSCert, s.settings.TLSKey)
	} else {
		err = server.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
