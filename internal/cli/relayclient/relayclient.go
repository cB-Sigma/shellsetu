// Package relayclient is the command-line client's side of the relay's HTTP API: the public settings, the server
// list, certificates, tickets and the WebSocket, asked exactly as the page asks them, without an Origin header (a
// program that is not a browser; internal/http/relay.go, originAllowed).
package relayclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/cli/signin"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
)

// The kinds of client the relay is told (clientKind on a ticket or a certificate request).
const (
	KindCLI   = "cli"
	KindAgent = "agent"
)

// Client talks to one relay.
type Client struct {
	// Server is the relay's address, e.g. https://ssh.example.com.
	Server *url.URL
	HTTP   *http.Client
	// Token returns the bearer token to present; fresh asks for one the issuer has just issued (step-ca takes each
	// ID token once). Nil: the relay has no sign-in.
	Token func(ctx context.Context, fresh bool) (string, error)
	// Kind is what the relay is told this client is: KindCLI or KindAgent.
	Kind string
	// UserAgent names this program in requests to the relay.
	UserAgent string
}

// ParseServer reads a relay's address: https, or http for localhost, 127.0.0.1 and ::1 only (as the relay's own
// origin rule, which gives those http). A bare name means https, or http for those. The address is the relay's
// origin, spelled one way: the host in lower case and in ASCII, without the scheme's default port; a path, a host name
// ending in a dot, an IPv6 zone or an empty port is refused (the sign-in is bound to the origin, so the spelling must
// be the relay's own).
func ParseServer(text string) (*url.URL, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("no server given; use --server https://ssh.example.com (or set SHELLSETU_SERVER)")
	}
	if !strings.Contains(text, schemeSeparator) {
		text = bareScheme(text) + schemeSeparator + text
	}
	parsed, err := url.Parse(text)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, fmt.Errorf("%q is not a server address like https://ssh.example.com", text)
	}
	if err := checkHost(text, parsed); err != nil {
		return nil, err
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	if strings.Trim(parsed.Path, "/") != "" || strings.HasSuffix(parsed.Hostname(), ".") {
		return nil, fmt.Errorf("%q must be the server's address alone, like https://ssh.example.com (no path, no dot at the end)", text)
	}
	switch local := isLocal(parsed.Hostname()); {
	case local && parsed.Scheme != schemeHTTP:
		return nil, fmt.Errorf("%q: a relay on this machine (localhost, 127.0.0.1, ::1) is reached over http, like http://localhost:8080", text)
	case !local && parsed.Scheme != schemeHTTPS:
		return nil, fmt.Errorf("%q must use https (http only for localhost)", text)
	}
	parsed.Host = strings.TrimSuffix(parsed.Host, defaultPorts[parsed.Scheme])
	parsed.Path, parsed.RawPath = "", ""
	return parsed, nil
}

// isLocal: the hosts whose origin is http, at the relay (config, originOf) as here.
func isLocal(hostname string) bool {
	hostname = strings.ToLower(hostname)
	return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
}

// bareScheme is the scheme of an address given without one: http for this machine, https for any other.
func bareScheme(text string) string {
	if parsed, err := url.Parse("//" + text); err == nil && isLocal(parsed.Hostname()) {
		return schemeHTTP
	}
	return schemeHTTPS
}

// checkHost refuses spellings of a host that the relay's PUBLIC_HOST cannot have, so that the person is told what to
// change rather than, at sign-in, that the server poses as another.
func checkHost(text string, parsed *url.URL) error {
	switch {
	case strings.ContainsFunc(parsed.Host, func(r rune) bool { return r > unicode.MaxASCII }):
		return fmt.Errorf("%q: write the host name in its ASCII (punycode) form, xn--..., as the relay's PUBLIC_HOST does", text)
	case strings.Contains(parsed.Hostname(), "%"):
		return fmt.Errorf("%q: an IPv6 zone (%%...) is not part of a server address", text)
	case strings.HasSuffix(parsed.Host, ":"):
		return fmt.Errorf("%q: the port after the colon is missing", text)
	}
	return nil
}

// defaultPorts are the ports an origin leaves out.
var defaultPorts = map[string]string{schemeHTTPS: ":443", schemeHTTP: ":80"}

// The schemes of a relay's address.
const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
	// schemeSeparator ends the scheme in an address.
	schemeSeparator = "://"
)

// Name is the server's address as text, the key sign-ins and known hosts are kept under.
func Name(server *url.URL) string { return server.String() }

// Config is the relay's /api/v1/config.
type Config struct {
	SignIn       signin.Settings `json:"signIn"`
	Certificates *struct {
		Issuer  string `json:"issuer"`
		Signing string `json:"signing"`
	} `json:"certificates"`
	PersonalConnections bool `json:"personalConnections"`
	// CLI is the command-line client's sign-in; nil where the relay offers none.
	CLI *CLIConfig `json:"cli"`
}

// CLIConfig is the command-line client's sign-in as the relay publishes it: its own client ID, the scopes, the
// resource the tokens are for (the relay's origin), and whether the device grant is allowed.
type CLIConfig struct {
	ClientID string `json:"clientId"`
	Scopes   string `json:"scopes"`
	Resource string `json:"resource"`
	Device   bool   `json:"device"`
	// AgentClientID is the agent app's client (OIDC_AGENT_CLIENT_ID); empty where the relay has none.
	AgentClientID string `json:"agentClientId"`
}

// Origin is the origin of a relay's address, scheme, host and port: what its tokens must be for.
func Origin(server *url.URL) string {
	return server.Scheme + schemeSeparator + server.Host
}

// SignsCertificates reports whether the relay signs certificates (POST /api/v1/certificates).
func (c Config) SignsCertificates() bool { return c.Certificates != nil }

// StepCA reports whether the relay signs with step-ca, which takes each ID token once.
func (c Config) StepCA() bool { return c.Certificates != nil && c.Certificates.Issuer == "step-ca" }

// Target is one server the person may open.
type Target struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
	// Port is the port the relay dials; 0 (a relay before ports) is 22.
	Port int `json:"port,omitempty"`
	// PortChosen: Port is the port the person chose for this listed server (shellsetu ssh name:port, -p), which the
	// ticket request and the WebSocket name, rather than the one it is listed on. Never read from the relay's list.
	PortChosen bool `json:"-"`
}

// OnPort is t opened on port, chosen by the person; t itself for port 0 or the port it is already on (nothing chosen).
// A personal connection's port is part of its address, so it is opened at that address on port instead.
func (t Target) OnPort(port int) Target {
	if port == 0 || port == sshaddr.OrDefault(t.Port) {
		return t
	}
	if endpoint, ok := sshaddr.ParsePersonal(strings.TrimPrefix(t.ID, PersonalPrefix)); ok && IsPersonal(t) && sshaddr.Valid(port) && port <= math.MaxUint16 {
		endpoint = netip.AddrPortFrom(endpoint.Addr(), uint16(port))
		t.ID = PersonalPrefix + sshaddr.PersonalText(endpoint)
		t.Port = port
		return t
	}
	t.Port, t.PortChosen = port, true
	return t
}

// ChosenPort is the port the person chose for a listed server, 0 when none was: what the ticket request and the
// WebSocket name.
func (t Target) ChosenPort() int {
	if t.PortChosen {
		return t.Port
	}
	return 0
}

// Address is the server's address as people read it: the host, with ":port" when the port is not 22.
func (t Target) Address() string { return sshaddr.Display(t.Host, t.Port) }

// KnownHostsNames are the names a server's host key may be kept under.
type KnownHostsNames struct {
	// Key is where it is kept now.
	Key string
	// Legacy, when not empty, is where it may have been kept before ports existed, read when nothing is kept under
	// Key: a personal connection's name on port 22, or a listed server's name on port 22 that Key writes escaped.
	Legacy string
	// LegacyIsThisServer: what is kept under Legacy can only be this server's (a listed server's own name); for a
	// personal connection it may be a listed server's of that name, so it is trusted when it matches and otherwise
	// neither trusted nor taken for a changed key.
	LegacyIsThisServer bool
}

// KnownHostsKeys is what the server's host key is remembered under, as the page keeps it: a listed server by its
// name, "[name]:port" when the port is not 22 (sshaddr.KnownHostsKey, which escapes brackets, colons and "%"); a
// personal connection by its "addr:" ID on every port.
func (t Target) KnownHostsKeys() KnownHostsNames {
	if IsPersonal(t) {
		if endpoint, ok := sshaddr.ParsePersonal(strings.TrimPrefix(t.ID, PersonalPrefix)); ok {
			key, legacy := sshaddr.PersonalKnownHostsKey(endpoint, t.Name)
			return KnownHostsNames{Key: key, Legacy: legacy}
		}
	}
	names := KnownHostsNames{Key: sshaddr.KnownHostsKey(t.Name, t.Port), LegacyIsThisServer: true}
	if sshaddr.OrDefault(t.Port) == sshaddr.DefaultPort && names.Key != t.Name {
		names.Legacy = t.Name
	}
	return names
}

// IsPersonal reports whether target is a personal connection: an address, not a listed server.
func IsPersonal(target Target) bool { return strings.HasPrefix(target.ID, PersonalPrefix) }

// PersonalPrefix starts a personal connection's ID: addr:192.0.2.10, addr:192.0.2.10:2222.
const PersonalPrefix = "addr:"

// Claim is what a ticket request says about the certificate the session logs in with.
type Claim struct {
	Serial      string
	Fingerprint string
}

// Certificate is a signed certificate, as the relay answers it.
type Certificate struct {
	Certificate string `json:"certificate"`
	Serial      string `json:"serial"`
	ValidBefore string `json:"validBefore"`
}

// RelayError is a refusal of the relay, in its own words.
type RelayError struct {
	Status  int
	Code    string
	Reason  string
	Message string
	// RetryAfter is the answer's Retry-After in seconds, 0 when it has none (or an HTTP date, which is not read).
	RetryAfter time.Duration `json:"-"`
}

// Is makes a 401 (the relay no longer takes the sign-in) a signin.ErrSignedOut.
func (e *RelayError) Is(target error) bool {
	return target == signin.ErrSignedOut && e.Status == http.StatusUnauthorized
}

func (e *RelayError) Error() string {
	text := e.Message
	if text == "" {
		text = fmt.Sprintf("the relay answered HTTP status %d", e.Status)
	}
	if e.Reason != "" {
		text += " (" + e.Reason + ")"
	}
	if e.Status == http.StatusTooManyRequests && e.RetryAfter > 0 {
		text += fmt.Sprintf("; try again in %d s", int(e.RetryAfter.Seconds()))
	}
	return text
}

// ErrCertificatesOff means the relay signs no certificates: log in with a key of your own (--identity).
var ErrCertificatesOff = errors.New("this server's relay does not sign certificates; log in with your own key: --identity <file>")

// answerLimit bounds a relay answer that is read.
const answerLimit = 1 << 20

// address is the relay's route with the query.
func (c *Client) address(route string, query url.Values) string {
	next := *c.Server
	next.Path = c.Server.Path + route
	next.RawQuery = query.Encode()
	return next.String()
}

// call sends one request (a JSON body when body is not nil, the token when signedIn) and decodes a 2xx answer.
//
// A 401 to a request with a token is asked once more with a token the issuer has just issued: the token may have
// expired by the relay's clock while this machine's said it had time left. Only a second 401 means signed out.
//
// A 429 or a 503 relay_busy is asked again after a wait (retryWait), a few times and never past ctx's deadline.
func (c *Client) call(ctx context.Context, method, route string, body any, signedIn, fresh bool, out any) error {
	for attempt := 0; ; attempt++ {
		err := c.callFresh(ctx, method, route, body, signedIn, fresh, out)
		wait, again := retryWait(err, attempt)
		if !again {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}

// callFresh is one request, asked once more with a fresh token after a 401.
func (c *Client) callFresh(ctx context.Context, method, route string, body any, signedIn, fresh bool, out any) error {
	err := c.callOnce(ctx, method, route, body, signedIn, fresh, out)
	var refused *RelayError
	if signedIn && !fresh && c.Token != nil && errors.As(err, &refused) && refused.Status == http.StatusUnauthorized {
		err = c.callOnce(ctx, method, route, body, signedIn, true, out)
	}
	return err
}

// The backoff: a 429 without Retry-After, or with one no longer than backoffCap, and a 503 relay_busy (the relay at
// its session limit) are asked again after Retry-After, or else a wait that doubles from backoffBase, never more than
// backoffCap, with up to half of it again at random so that many clients do not come back at once; at most
// backoffRetries times. Anything else, a 503 that is not relay_busy (misconfigured, an issuer or access service down)
// included, is answered at once; so is a 429 asking for longer (an agent's limits ask for a minute): its message says
// when to try again. Variables for tests.
var (
	backoffBase    = time.Second
	backoffCap     = 10 * time.Second
	backoffRetries = 3
)

// codeRelayBusy is the relay's refusal when it carries all the sessions it may.
const codeRelayBusy = "relay_busy"

// retryWait says whether a refusal is asked again after attempt tries so far, and after how long.
func retryWait(err error, attempt int) (time.Duration, bool) {
	var refused *RelayError
	if attempt >= backoffRetries || !errors.As(err, &refused) {
		return 0, false
	}
	switch {
	case refused.Status == http.StatusTooManyRequests && refused.RetryAfter <= backoffCap:
	case refused.Status == http.StatusServiceUnavailable && refused.Code == codeRelayBusy:
	default:
		return 0, false
	}
	wait := refused.RetryAfter
	if wait <= 0 {
		wait = backoffBase << attempt
	}
	wait = min(wait, backoffCap)
	return wait + rand.N(wait/2+1), true
}

func (c *Client) callOnce(ctx context.Context, method, route string, body any, signedIn, fresh bool, out any) error {
	ctx, cancel := context.WithTimeout(ctx, RequestWait)
	defer cancel()
	var reader io.Reader = http.NoBody
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.address(route, nil), reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if signedIn && c.Token != nil {
		token, err := c.Token(ctx, fresh)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	response, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("the relay at %s could not be reached: %w", c.Server.Host, err)
	}
	defer response.Body.Close()
	text, err := io.ReadAll(io.LimitReader(response.Body, answerLimit))
	if err != nil {
		return fmt.Errorf("the relay's answer was cut off: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		refusal := &RelayError{Status: response.StatusCode}
		_ = json.Unmarshal(text, refusal)
		if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds > 0 {
			// Clamped first: a huge value would overflow to a negative duration and read as no Retry-After at all.
			refusal.RetryAfter = time.Duration(min(seconds, maxRetryAfterSeconds)) * time.Second
		}
		return refusal
	}
	if json.Unmarshal(text, out) != nil {
		return fmt.Errorf("the relay at %s answered something that is not its API (is this a ShellSetu server?)", c.Server.Host)
	}
	return nil
}

// Config reads the relay's public settings.
func (c *Client) Config(ctx context.Context) (Config, error) {
	var config Config
	err := c.call(ctx, http.MethodGet, "/api/v1/config", nil, false, false, &config)
	return config, err
}

// Targets lists the servers the person may open.
func (c *Client) Targets(ctx context.Context) ([]Target, error) {
	var answer struct {
		Targets []Target `json:"targets"`
	}
	err := c.call(ctx, http.MethodGet, "/api/v1/targets", nil, true, false, &answer)
	return answer.Targets, err
}

// Sign has the relay sign publicKey (authorized_keys form). fresh presents a token the issuer has just issued.
func (c *Client) Sign(ctx context.Context, publicKey string, fresh bool) (Certificate, error) {
	var answer Certificate
	body := map[string]string{"publicKey": publicKey, "clientKind": c.Kind}
	err := c.call(ctx, http.MethodPost, "/api/v1/certificates", body, true, fresh, &answer)
	var refused *RelayError
	if errors.As(err, &refused) && refused.Code == "certificates_off" {
		return Certificate{}, ErrCertificatesOff
	}
	return answer, err
}

// Ticket asks for a single-use ticket for target, saying which certificate the session logs in with (none: an empty
// claim), what kind of client this is and, when the person chose one, the port (0: the server's own). It returns the
// ticket with the port the session will be dialled on: the one chosen, or the one the relay authorized now (0 from a
// relay before ports, which is 22).
func (c *Client) Ticket(ctx context.Context, target string, port int, claim Claim) (string, int, error) {
	body := map[string]any{"target": target, "clientKind": c.Kind}
	if claim.Serial != "" && claim.Fingerprint != "" {
		body["certificateSerial"], body["certificateFingerprint"] = claim.Serial, claim.Fingerprint
	}
	if port != 0 {
		body["port"] = port
	}
	var answer struct {
		Ticket string `json:"ticket"`
		Port   int    `json:"port"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/relay/tickets", body, true, false, &answer); err != nil {
		return "", 0, err
	}
	if !sshaddr.Valid(answer.Port) {
		answer.Port = 0
	}
	return answer.Ticket, answer.Port, nil
}

// Dial opens the relay's WebSocket to target (with a ticket when the relay has sign-in, and the port when the person
// chose one: without sign-in that is how it is chosen, with a ticket it must be the ticket's) as a byte stream. The
// connection says why it ended through CloseCode, as the browser's does.
func (c *Client) Dial(ctx context.Context, target, ticket string, port int) (net.Conn, error) {
	query := url.Values{"target": {target}}
	if ticket != "" {
		query.Set("ticket", ticket)
	}
	if port != 0 {
		query.Set("port", strconv.Itoa(port))
	}
	address := c.address("/api/v1/relay", query)
	address = "ws" + strings.TrimPrefix(address, "http")
	// No Origin header: this is not a browser. The same HTTP client as the ticket request, so the relay sees the
	// same client address.
	options := &websocket.DialOptions{HTTPClient: c.HTTP, HTTPHeader: http.Header{}}
	if c.UserAgent != "" {
		options.HTTPHeader.Set("User-Agent", c.UserAgent)
	}
	socket, response, err := websocket.Dial(ctx, address, options)
	if err != nil {
		return nil, dialError(response, err, ticket)
	}
	socket.SetReadLimit(maxMessage)
	stream := &stream{socket: socket}
	stream.Conn = websocket.NetConn(context.Background(), socket, websocket.MessageBinary)
	return stream, nil
}

// withoutTicket is text with the ticket's value taken out, wherever it is.
func withoutTicket(text, ticket string) string {
	if ticket == "" {
		return text
	}
	return strings.ReplaceAll(text, ticket, "[ticket]")
}

// maxMessage is the largest message accepted from the relay (it sends at most what the server sent, in SSH packets).
const maxMessage = 1 << 20

// dialError says why the WebSocket did not open: the relay's refusal when it answered one. The library's error names
// the address it dialled, ticket included, so the address is left out: the error is printed, and the MCP server hands
// it to a model.
func dialError(response *http.Response, err error, ticket string) error {
	if response == nil {
		var failed *url.Error
		if errors.As(err, &failed) {
			return fmt.Errorf("the relay's WebSocket could not be opened: %s: %s", failed.Op, withoutTicket(failed.Err.Error(), ticket))
		}
		return errors.New("the relay's WebSocket could not be opened: " + withoutTicket(err.Error(), ticket))
	}
	refusal := &RelayError{Status: response.StatusCode}
	if response.Body != nil {
		_ = json.NewDecoder(io.LimitReader(response.Body, answerLimit)).Decode(refusal)
	}
	return refusal
}

// stream is the WebSocket as a net.Conn that remembers the relay's close code.
type stream struct {
	net.Conn
	socket *websocket.Conn

	mu   sync.Mutex
	code int
}

func (s *stream) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if err != nil {
		if status := websocket.CloseStatus(err); status != -1 {
			s.mu.Lock()
			s.code = int(status)
			s.mu.Unlock()
		}
	}
	return n, err
}

// CloseCode is the relay's close code once it closed the socket; 0 before (sshclient.CloseCoder).
func (s *stream) CloseCode() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code
}

// HTTPClient is the client the command-line client uses for the relay and the issuer. It follows no redirects (a
// token is sent where it was meant to go, or nowhere). It has no timeout of its own, which the WebSocket library
// refuses: each request to the relay is bounded by RequestWait, and each to the issuer by signin's own bound.
func HTTPClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// RequestWait bounds one request to the relay's API.
const RequestWait = 30 * time.Second

// ErrNoCLISignIn means the relay offers no sign-in from the command line.
var ErrNoCLISignIn = errors.New("this server does not offer sign-in from the command line (its administrator has not set OIDC_CLI_CLIENT_ID)")

// CLISignIn is the command-line client's sign-in settings at the relay at server, from its config: its own client,
// an access token for the relay's origin. It refuses a relay that says its tokens are for another origin than the
// address the person gave: such a relay would be asking for another relay's token.
//
// The request is the client's to build, not the relay's: at Entra ID (oidc.IsEntra) the scopes are always
// "openid offline_access <origin>/Ssh.Session", whatever the relay publishes; elsewhere the relay's scopes are taken
// only as bare names (one with "/" or ":" names an API, perhaps another relay's) and the resource names the relay.
func CLISignIn(config Config, server *url.URL) (signin.Settings, error) {
	cli := config.CLI
	if cli == nil || cli.ClientID == "" {
		return signin.Settings{}, ErrNoCLISignIn
	}
	return boundSignIn(config, server, cli.ClientID)
}

// ErrNoAgentSignIn means the relay has no agent app: an agent signs in as the person, with the command-line client.
var ErrNoAgentSignIn = errors.New("this server has no agent app (its administrator has not set OIDC_AGENT_CLIENT_ID)")

// AgentSignIn is the agent app's sign-in at the relay at server: exactly the command-line client's (CLISignIn), the
// same request and the same checks of every token, with the agent app as the client.
func AgentSignIn(config Config, server *url.URL) (signin.Settings, error) {
	cli := config.CLI
	if cli == nil || cli.ClientID == "" {
		return signin.Settings{}, ErrNoCLISignIn
	}
	if cli.AgentClientID == "" {
		return signin.Settings{}, ErrNoAgentSignIn
	}
	return boundSignIn(config, server, cli.AgentClientID)
}

// boundSignIn is the sign-in of clientID, a native client of the relay at server, as CLISignIn says.
func boundSignIn(config Config, server *url.URL, clientID string) (signin.Settings, error) {
	cli := config.CLI
	origin := Origin(server)
	if cli.Resource != origin {
		return signin.Settings{}, fmt.Errorf("the server at %s says its sign-in is for %q, not for %s itself; it may be posing as another server, and nothing was sent to it", server.Host, cli.Resource, origin)
	}
	scopes := cli.Scopes
	if oidc.IsEntra(config.SignIn.Issuer) {
		scopes = oidc.EntraCLIScopes(origin)
	} else if strings.ContainsAny(scopes, "/:") {
		return signin.Settings{}, fmt.Errorf("the server at %s asks for the scopes %q, which name an API rather than a permission (perhaps another server's); nothing was sent to it", server.Host, scopes)
	}
	return signin.Settings{
		State: config.SignIn.State, Issuer: config.SignIn.Issuer, ClientID: clientID, Scopes: scopes,
		TokenUse: signin.UseAccessToken, UserClaim: config.SignIn.UserClaim, Resource: origin, MaxAuthAge: config.SignIn.MaxAuthAge,
	}, nil
}

// maxRetryAfterSeconds bounds a relay's Retry-After (one day): anything longer is as good as "not soon".
const maxRetryAfterSeconds = 24 * 60 * 60
