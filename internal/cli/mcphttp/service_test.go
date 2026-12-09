package mcphttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testIssuer = "https://relay.example.test"

// fakeRelay stands for the relay: its metadata and key set, and the two API routes list_servers needs, which record
// the bearer token they are shown.
type fakeRelay struct {
	key     *ecdsa.PrivateKey
	kid     string
	server  *httptest.Server
	fetches atomic.Int32
	// failing makes the key set answer 500; jwksGate, when set, holds every key set request until it is closed;
	// targetsGate holds the server list the same way.
	failing     atomic.Bool
	jwksGate    chan struct{}
	targetsGate chan struct{}

	mu    sync.Mutex
	shown []string
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	relay := &fakeRelay{key: key, kid: "relay-key"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+relayMetadataPath, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": testIssuer})
	})
	mux.HandleFunc("GET "+relayJWKSPath, func(w http.ResponseWriter, _ *http.Request) {
		relay.fetches.Add(1)
		if relay.jwksGate != nil {
			<-relay.jwksGate
		}
		if relay.failing.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		key, kid := relay.current()
		x, y := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": kid,
			"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}}})
	})
	mux.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"signIn":{"state":"on"},"certificates":{"issuer":"local","signing":"relay"}}`))
	})
	mux.HandleFunc("GET /api/v1/targets", func(w http.ResponseWriter, req *http.Request) {
		relay.mu.Lock()
		relay.shown = append(relay.shown, req.Header.Get("Authorization"))
		relay.mu.Unlock()
		if relay.targetsGate != nil {
			<-relay.targetsGate
		}
		_, _ = w.Write([]byte(`{"success":true,"targets":[{"id":"web-1","name":"web-1","host":"192.0.2.10","port":22}]}`))
	})
	relay.server = httptest.NewServer(mux)
	t.Cleanup(relay.server.Close)
	return relay
}

// current is the relay's signing key and its ID now.
func (r *fakeRelay) current() (*ecdsa.PrivateKey, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.key, r.kid
}

// token is an access token of the relay's for resource and agent, with changes to its claims (nil removes one) and
// header.
func (r *fakeRelay) token(t *testing.T, resource, agent string, changes map[string]any, header map[string]string) string {
	t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{"iss": testIssuer, "sub": agentPrefix + agent, "agent": agent, "aud": resource, "iat": now, "nbf": now,
		"exp": now + 300, "jti": agent + "-1", "wag": map[string]string{"registration": "agents"}}
	for name, value := range changes {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	key, kid := r.current()
	head := map[string]string{"alg": "ES256", "typ": accessTokenType, "kid": kid}
	for name, value := range header {
		head[name] = value
	}
	return sign(t, key, head, claims)
}

func sign(t *testing.T, key *ecdsa.PrivateKey, header map[string]string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// world is the service in front of a fake relay, on a clock the test moves.
type world struct {
	service  *Service
	clock    *clock
	relay    *fakeRelay
	server   *httptest.Server
	resource string
	logs     *bytes.Buffer
	logsMu   *sync.Mutex
}

// clock is a time a test sets.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(by time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(by)
	c.mu.Unlock()
}

func newWorld(t *testing.T, change func(*Settings)) *world {
	t.Helper()
	return newWorldWith(t, newFakeRelay(t), change)
}

func newWorldWith(t *testing.T, relay *fakeRelay, change func(*Settings)) *world {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	resource := "http://" + server.Listener.Addr().String() + "/mcp"
	settings := Settings{Relay: relay.server.URL, Resource: resource, AuthorizationServer: testIssuer, Listen: server.Listener.Addr().String()}
	if change != nil {
		change(&settings)
	}
	settings = settings.WithDefaults()
	if err := settings.Check(); err != nil {
		t.Fatal(err)
	}
	logs, mu := &bytes.Buffer{}, &sync.Mutex{}
	now := &clock{now: time.Now()}
	service, err := New(settings, Options{Logger: slog.New(slog.NewTextHandler(lockedWriter{logs, mu}, nil)), Version: "test", Now: now.Now})
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = service.Handler()
	server.Start()
	t.Cleanup(server.Close)
	return &world{service: service, clock: now, relay: relay, server: server, resource: resource, logs: logs, logsMu: mu}
}

type lockedWriter struct {
	out *bytes.Buffer
	mu  *sync.Mutex
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.out.Write(p)
}

func (w *world) logged() string {
	w.logsMu.Lock()
	defer w.logsMu.Unlock()
	return w.logs.String()
}

// post sends an MCP initialize with token (none when empty) and answers the response.
func (w *world) post(t *testing.T, path, token string, header map[string]string) *http.Response {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	req, _ := http.NewRequest(http.MethodPost, w.server.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

func TestWithoutATokenTheServiceSaysWhereItsMetadataIs(t *testing.T) {
	w := newWorld(t, nil)
	response := w.post(t, "/mcp", "", nil)
	challenge := response.Header.Get("WWW-Authenticate")
	want := `resource_metadata="` + strings.TrimSuffix(w.resource, "/mcp") + "/.well-known/oauth-protected-resource/mcp" + `"`
	if response.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, want) || strings.Contains(challenge, "error=") {
		t.Errorf("%d %q", response.StatusCode, challenge)
	}
}

func TestTheProtectedResourceMetadataNamesTheRelay(t *testing.T) {
	w := newWorld(t, nil)
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp"} {
		response, err := http.Get(w.server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var metadata map[string]any
		_ = json.NewDecoder(response.Body).Decode(&metadata)
		response.Body.Close()
		servers, _ := metadata["authorization_servers"].([]any)
		methods, _ := metadata["bearer_methods_supported"].([]any)
		if response.StatusCode != http.StatusOK || metadata["resource"] != w.resource || len(servers) != 1 || servers[0] != testIssuer ||
			len(methods) != 1 || methods[0] != "header" || metadata["resource_name"] != "ShellSetu" {
			t.Errorf("%s: %d %v", path, response.StatusCode, metadata)
		}
	}
}

func TestOnlyTheRelaysTokensForThisResourceAreTaken(t *testing.T) {
	w := newWorld(t, nil)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := w.relay.token(t, w.resource, "deploy", nil, nil)
	cases := map[string]string{
		"another resource":     w.relay.token(t, "https://elsewhere.example.test/mcp", "deploy", nil, nil),
		"two audiences":        w.relay.token(t, w.resource, "deploy", map[string]any{"aud": []string{w.resource, "https://elsewhere.example.test"}}, nil),
		"another issuer":       w.relay.token(t, w.resource, "deploy", map[string]any{"iss": "https://other.example.test"}, nil),
		"expired":              w.relay.token(t, w.resource, "deploy", map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, nil),
		"no expiry":            w.relay.token(t, w.resource, "deploy", map[string]any{"exp": nil}, nil),
		"not yet":              w.relay.token(t, w.resource, "deploy", map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}, nil),
		"a person's subject":   w.relay.token(t, w.resource, "deploy", map[string]any{"sub": "alice"}, nil),
		"another agent's name": w.relay.token(t, w.resource, "deploy", map[string]any{"agent": "backup"}, nil),
		"no registration":      w.relay.token(t, w.resource, "deploy", map[string]any{"wag": map[string]string{}}, nil),
		"a login token":        w.relay.token(t, w.resource, "deploy", nil, map[string]string{"typ": "JWT"}),
		"another key":          sign(t, other, map[string]string{"alg": "ES256", "typ": accessTokenType, "kid": "relay-key"}, map[string]any{"aud": w.resource}),
		"tampered":             good[:len(good)-6] + "AAAAAA",
	}
	for name, token := range cases {
		response := w.post(t, "/mcp", token, nil)
		if challenge := response.Header.Get("WWW-Authenticate"); response.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, `error="invalid_token"`) ||
			!strings.Contains(challenge, "resource_metadata=") {
			t.Errorf("%s: %d %q", name, response.StatusCode, challenge)
		}
	}
	if response := w.post(t, "/mcp", good, nil); response.StatusCode != http.StatusOK {
		t.Errorf("a good token: %d", response.StatusCode)
	}
}

func TestTheBareMetadataPathIsOnlyForAResourceWithoutAPath(t *testing.T) {
	w := newWorld(t, nil)
	if status := getStatus(t, w.server.URL+wellKnownMetadata); status != http.StatusNotFound {
		t.Errorf("the bare path for a resource with one: %d", status)
	}
	root := newWorld(t, func(s *Settings) { s.Resource = strings.TrimSuffix(s.Resource, "/mcp") })
	if status := getStatus(t, root.server.URL+wellKnownMetadata); status != http.StatusOK {
		t.Errorf("the bare path for a resource at the root: %d", status)
	}
	if response := root.post(t, "/", root.relay.token(t, strings.TrimSuffix(root.resource, "/mcp"), "deploy", nil, nil), nil); response.StatusCode != http.StatusOK {
		t.Errorf("MCP at the root: %d", response.StatusCode)
	}
}

func getStatus(t *testing.T, address string) int {
	t.Helper()
	response, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

func TestATokenIsNeverTakenFromTheAddressAndTheHostMustBeTheResources(t *testing.T) {
	w := newWorld(t, nil)
	good := w.relay.token(t, w.resource, "deploy", nil, nil)
	if response := w.post(t, "/mcp?access_token="+good, good, nil); response.StatusCode != http.StatusBadRequest ||
		response.Header.Get("WWW-Authenticate") != `Bearer error="invalid_request"` {
		t.Errorf("a token in the query: %d %q", response.StatusCode, response.Header.Get("WWW-Authenticate"))
	}
	req, _ := http.NewRequest(http.MethodGet, w.server.URL+"/.well-known/oauth-protected-resource", http.NoBody)
	req.Host = "attacker.example.test"
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("another host: %d", response.StatusCode)
	}
}

func TestTheKeySetIsFetchedAgainOnlySoOften(t *testing.T) {
	w := newWorld(t, nil)
	unknown := w.relay.token(t, w.resource, "deploy", nil, map[string]string{"kid": "unknown"})
	for range 5 {
		w.post(t, "/mcp", unknown, nil)
	}
	if fetched := w.relay.fetches.Load(); fetched != 1 {
		t.Errorf("fetched %d times", fetched)
	}
}

// connect is an MCP client session for agent's token.
func (w *world) connect(t *testing.T, token string) (*mcp.ClientSession, error) {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: w.resource, HTTPClient: &http.Client{Transport: bearer{token}}}
	session, err := client.Connect(context.Background(), transport, nil)
	if err == nil {
		t.Cleanup(func() { _ = session.Close() })
	}
	return session, err
}

type bearer struct{ token string }

func (b bearer) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(req)
}

func TestAnAgentUsesTheToolsWithItsOwnTokenAtTheRelay(t *testing.T) {
	w := newWorld(t, nil)
	token := w.relay.token(t, w.resource, "deploy", nil, nil)
	session, err := w.connect(t, token)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Fatalf("%v %v", tools, err)
	}
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_servers"})
	if err != nil || result.IsError {
		t.Fatalf("%v %v", result, err)
	}
	w.relay.mu.Lock()
	shown := w.relay.shown
	w.relay.mu.Unlock()
	if len(shown) != 1 || shown[0] != "Bearer "+token {
		t.Errorf("the relay was shown %d tokens", len(shown))
	}
	logged := w.logged()
	if !strings.Contains(logged, `msg="mcp tool call" agent=wag:deploy tool=list_servers target="" outcome=ok duration_ms=`) || strings.Contains(logged, token) {
		t.Errorf("log: %s", logged)
	}
}

func TestSessionsAreLimitedAndKeptToTheirAgent(t *testing.T) {
	w := newWorld(t, func(s *Settings) { s.MaxSessionsPerAgent, s.MaxSessions = 1, 2 })
	deploy := w.relay.token(t, w.resource, "deploy", nil, nil)
	first, err := w.connect(t, deploy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.connect(t, deploy); err == nil {
		t.Error("a second session for one agent")
	}
	backup := w.relay.token(t, w.resource, "backup", nil, nil)
	if _, err := w.connect(t, backup); err != nil {
		t.Errorf("another agent: %v", err)
	}
	if _, err := w.connect(t, w.relay.token(t, w.resource, "third", nil, nil)); err == nil {
		t.Error("a session over the total")
	}
	if !strings.Contains(w.logged(), `msg="mcp session refused" agent=wag:deploy reason=max_sessions_per_agent`) {
		t.Errorf("log: %s", w.logged())
	}
	// Another agent's token cannot use deploy's session.
	response := w.post(t, "/mcp", backup, map[string]string{sessionHeader: first.ID()})
	if response.StatusCode != http.StatusForbidden {
		t.Errorf("another agent in deploy's session: %d", response.StatusCode)
	}
	// A session that ends gives its place back.
	_ = first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := w.connect(t, deploy); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the place of a closed session was not given back")
}

func TestTheSettingsThatCannotBeServed(t *testing.T) {
	base := Settings{Relay: "https://relay.example.com", Resource: "https://mcp.example.com/mcp", Listen: "127.0.0.1:8443"}
	for name, change := range map[string]func(*Settings){
		"plain http on all addresses":   func(s *Settings) { s.Listen = "0.0.0.0:8080" },
		"a resource over http":          func(s *Settings) { s.Resource = "http://mcp.example.com/mcp" },
		"a resource with a query":       func(s *Settings) { s.Resource = "https://mcp.example.com/mcp?x=1" },
		"a resource with a slash":       func(s *Settings) { s.Resource = "https://mcp.example.com/mcp/" },
		"a resource in capitals":        func(s *Settings) { s.Resource = "https://MCP.example.com/mcp" },
		"a certificate without its key": func(s *Settings) { s.TLSCert = "cert.pem" },
		"a server with a path":          func(s *Settings) { s.AuthorizationServer = "https://relay.example.com/x" },
		"more per agent than in all":    func(s *Settings) { s.MaxSessions, s.MaxSessionsPerAgent = 2, 3 },
	} {
		settings := base
		change(&settings)
		if err := settings.WithDefaults().Check(); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	for name, change := range map[string]func(*Settings){
		"loopback":             func(*Settings) {},
		"behind TLS":           func(s *Settings) { s.Listen = "0.0.0.0:8080"; s.BehindTLS = true },
		"TLS here":             func(s *Settings) { s.Listen = "0.0.0.0:8443"; s.TLSCert, s.TLSKey = "c.pem", "k.pem" },
		"a resource at a root": func(s *Settings) { s.Resource = "https://mcp.example.com" },
	} {
		settings := base
		change(&settings)
		if err := settings.WithDefaults().Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := base.WithDefaults().AuthorizationServer; got != "https://relay.example.com" {
		t.Errorf("the default authorization server: %q", got)
	}
}

// personVia is the claims of a person-via-client token for user and client.
func personVia(user, client string) map[string]any {
	return map[string]any{"sub": user, "agent": nil, "wag": nil, "act": map[string]string{"sub": client}, "client_id": client,
		"idjag": map[string]string{"registration": "corp", "client_id": client}}
}

func TestAPersonViaAClientHasSessionsOfTheirOwnPerClient(t *testing.T) {
	w := newWorld(t, func(s *Settings) { s.MaxSessionsPerAgent, s.MaxSessions = 1, 4 })
	ada := w.relay.token(t, w.resource, "x", personVia("ada", "app-1"), nil)
	if _, err := w.connect(t, ada); err != nil {
		t.Fatalf("ada via app-1: %v", err)
	}
	if _, err := w.connect(t, ada); err == nil {
		t.Error("a second session for ada via app-1")
	}
	if _, err := w.connect(t, w.relay.token(t, w.resource, "x", personVia("ada", "app-2"), nil)); err != nil {
		t.Errorf("ada via another client: %v", err)
	}
	if !strings.Contains(w.logged(), `msg="mcp session refused" user=ada via_client=app-1 reason=max_sessions_per_agent`) {
		t.Errorf("log: %s", w.logged())
	}
	bad := map[string]map[string]any{
		"an agent's subject":  {"sub": "wag:deploy"},
		"another actor":       {"act": map[string]string{"sub": "app-2"}},
		"no client":           {"client_id": nil},
		"an agent too":        {"agent": "deploy"},
		"no registration":     {"idjag": map[string]string{"client_id": "app-1"}},
		"the grant's client":  {"idjag": map[string]string{"registration": "corp", "client_id": "app-2"}},
		"an agent's with act": {"sub": "wag:deploy", "agent": "deploy", "wag": map[string]string{"registration": "agents"}},
	}
	for name, change := range bad {
		claims := personVia("ada", "app-1")
		for key, value := range change {
			claims[key] = value
		}
		if response := w.post(t, "/mcp", w.relay.token(t, w.resource, "x", claims, nil), nil); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, response.StatusCode)
		}
	}
}
