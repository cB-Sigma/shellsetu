package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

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
	settings   Settings
	options    Options
	verifier   *verifier
	knownHosts *remote.KnownHosts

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
		var err error
		if seed, err = remote.ReadKnownHostsFile(settings.KnownHostsFile); err != nil {
			return nil, err
		}
	}
	keys := &keySet{relay: settings.Relay, issuer: settings.AuthorizationServer, client: options.HTTP, now: options.Now}
	return &Service{
		settings: settings, options: options, verifier: &verifier{keys: keys, resource: settings.Resource, now: options.Now},
		knownHosts: remote.NewMemoryKnownHosts(seed), sessions: map[*agentSession]bool{},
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
	protected := auth.RequireBearerToken(s.verify, &auth.RequireBearerTokenOptions{ResourceMetadataURL: s.settings.metadataURL(), ClockSkew: clockSkew})
	mux := http.NewServeMux()
	mux.Handle(wellKnownMetadata, metadata)
	if path := s.settings.metadataPath(); path != wellKnownMetadata {
		mux.Handle(path, metadata)
	}
	mux.Handle(s.settings.mcpPath(), s.bounded(protected(s.admitted(streamable))))
	return s.onlyOurHost(mux)
}

// verify is the verifier, with the reason a key set could not be read logged here and not told to the client.
func (s *Service) verify(ctx context.Context, token string, req *http.Request) (*auth.TokenInfo, error) {
	info, err := s.verifier.verify(ctx, token, req)
	if err != nil && !errors.Is(err, auth.ErrInvalidToken) {
		s.options.Logger.Warn(logKeysUnreadable, "cause", err.Error())
		return nil, errors.New("the service cannot check tokens right now")
	}
	return info, err
}

// onlyOurHost answers only requests for the resource's own host: a page elsewhere cannot reach the service through
// a name of its own (DNS rebinding). A proxy in front must pass the Host header on.
func (s *Service) onlyOurHost(next http.Handler) http.Handler {
	host := hostOf(s.settings.Resource)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != host {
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
			http.Error(w, "the access token goes in the Authorization header, never in the address", http.StatusBadRequest)
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, s.settings.MaxBody)
		next.ServeHTTP(w, req)
	})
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
			s.options.Logger.Info(logSessionRefused, "agent", info.UserID, "reason", refusal)
			w.Header().Set("Retry-After", strconv.Itoa(int(pendingGrace.Seconds())))
			http.Error(w, "too many sessions at once ("+refusal+"); close one or try again later", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), admittedKey{}, session)))
	})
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
	session := &agentSession{service: s, agent: info.UserID, created: now}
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
	agent   string
	created time.Time

	mu      sync.Mutex
	token   string
	session *mcp.ServerSession
	ended   bool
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
		a.mu.Lock()
		a.ended = true
		a.mu.Unlock()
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

// open is the agent's account at the relay, made when a tool first needs it (mcpserver keeps it for the session).
func (a *agentSession) open(ctx context.Context) (*remote.Account, error) {
	service := a.service
	return remote.ForAgent(ctx, remote.AgentOptions{
		Server: service.settings.Relay, HTTP: service.options.HTTP, UserAgent: "shellsetu-mcp/" + service.options.Version,
		Token: a.currentToken, KnownHosts: service.knownHosts,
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
		started := a.service.options.Now()
		result, err := next(ctx, method, req)
		a.service.options.Logger.Info(logToolCall, "agent", a.agent, "tool", call.Params.Name, "target", targetOf(call.Params.Arguments),
			"outcome", outcomeOf(result, err), "duration_ms", a.service.options.Now().Sub(started).Milliseconds())
		return result, err
	}
}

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

// hostOf is a URL's host (with its port, as a Host header has it).
func hostOf(resource string) string {
	parsed, _ := url.Parse(resource)
	return parsed.Host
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
