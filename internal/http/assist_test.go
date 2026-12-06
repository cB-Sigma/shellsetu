package httpapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/internal/logcontract"
)

// Values the tests use again and again.
const (
	jsonType      = "application/json"
	kindExplain   = "explain"
	kindCommand   = "command"
	assistParam   = "&assist="
	assistKey     = "assist"
	noSession     = "no_session"
	statusAndBody = "%d %v"
	okAnswer      = `{"explanation":"ok"}`
	// Client addresses: two people, and a peer that forwards for others.
	clientA     = "203.0.113.10"
	clientB     = "198.51.100.20"
	peerAddress = "100.64.0.10"
)

// assistCanary is in every request and answer of these tests; it must never reach the log.
const assistCanary = "CANARY-41b7e2"

// stubProvider answers every call with the same text, after delay, and remembers what it was asked.
type stubProvider struct {
	mu    sync.Mutex
	calls []assist.Call
	text  string
	delay time.Duration
}

func (p *stubProvider) Name() string   { return "anthropic" }
func (p *stubProvider) Model() string  { return "test-model" }
func (p *stubProvider) MaxTokens() int { return 100 }
func (p *stubProvider) Ask(ctx context.Context, call assist.Call) (assist.Reply, error) {
	select {
	case <-time.After(p.delay):
	case <-ctx.Done():
		return assist.Reply{}, ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, call)
	return assist.Reply{Text: p.text, Usage: assist.Usage{Input: 50, Output: 10}, StopReason: "end_turn"}, nil
}

func (p *stubProvider) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

func newAssistService(provider assist.Provider, logs *lockedBuffer, rate int) *assist.Service {
	return assist.New(assist.Options{
		Provider: provider, DisplayName: "Test AI (test-model)", Kinds: []assist.Kind{assist.Explain, assist.Command}, MaxInputBytes: 1024,
		Limits: assist.Limits{RatePerHour: rate, TokensPerDay: 100000, TokensPerDayTotal: 1000000}, Timeout: 5 * time.Second,
		Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
}

const testHandle = "aGFuZGxlLW9mLWEtdGFiLTAx"

func assistBody(kind, handle, input string) string {
	body, _ := json.Marshal(map[string]any{"kind": kind, "session": handle, "input": input, "context": map[string]string{"cwd": "/srv"}})
	return string(body)
}

// openWithHandle opens a session to "box" whose page named it handle.
func (s *signedIn) openWithHandle(handle string) *websocket.Conn {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := "ws" + strings.TrimPrefix(s.server.URL, "http") + "/api/v1/relay?target=box&ticket=" + s.ticket("box") + assistParam + handle
	socket, _, err := dialRelay(ctx, address, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		s.t.Fatalf("greeting %q %v", greeting, err)
	}
	return socket
}

func TestWithoutAssistNothingChanges(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	response, err := http.Post(server.URL+assistPath, jsonType, strings.NewReader(assistBody(kindExplain, testHandle, "ls")))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	_ = json.NewDecoder(response.Body).Decode(&body)
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound || body["message"] != "not found" || body["code"] != nil {
		t.Errorf("POST %s: %d %v, want the plain API 404", assistPath, response.StatusCode, body)
	}
	config := get(t, newTestRouter(Deps{}), "/api/v1/config")
	if strings.Contains(config.Body.String(), assistKey) {
		t.Errorf("config mentions assist: %s", config.Body.String())
	}
}

func TestAssistAnswersOnlyForAnOpenSessionOfTheCallersOwn(t *testing.T) {
	logs := &lockedBuffer{}
	provider := &stubProvider{text: `{"suggestions":[{"command":"du -sh * | sort -h","explanation":"sizes ` + assistCanary + `"}]}`}
	s := newSignedIn(t, signedInOptions{withoutDirectory: true, assist: newAssistService(provider, logs, 30)})
	token := s.issuer.UserToken()

	status, config := s.request(http.MethodGet, "/api/v1/config", "", "")
	if want := map[string]any{"state": "on", "provider": "Test AI (test-model)", "kinds": []any{kindExplain, kindCommand}, "maxInputBytes": float64(1024)}; status != http.StatusOK || !sameJSON(config[assistKey], want) {
		t.Errorf("config assist %v", config[assistKey])
	}
	if status, _ := s.request(http.MethodPost, assistPath, "", assistBody(kindCommand, testHandle, "x")); status != http.StatusUnauthorized {
		t.Errorf("without a token: %d", status)
	}
	expectNoSession(t, s, token, "before the session opened")

	socket := s.openWithHandle(testHandle)
	expectNoSession(t, s, s.issuer.Sign(s.issuer.Claims("bob@example.test", s.issuer.ClientID, time.Hour)), "someone else's session")
	if status, _ := s.request(http.MethodPost, assistPath, token, assistBody(kindCommand, testHandle, "x"), "Origin", "https://elsewhere.example"); status != http.StatusForbidden {
		t.Errorf("another site's page: %d", status)
	}
	expectOwnSessionAnswered(t, s, token, provider)
	expectMalformedRefused(t, s, token)

	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForSessions(t, s.relay, 0)
	expectNoSession(t, s, token, "after the session closed")
	if provider.count() != 1 {
		t.Errorf("the provider was asked %d times", provider.count())
	}

	everything := logs.String() + s.logs.String()
	if strings.Contains(everything, assistCanary) || strings.Contains(everything, biggestFiles) || strings.Contains(everything, "sort -h") {
		t.Errorf("the log holds request or answer text:\n%s", everything)
	}
	checkAssistLogs(t, logs.String())
}

// biggestFiles is what the person asks in TestAssistAnswersOnlyForAnOpenSessionOfTheCallersOwn.
const biggestFiles = "biggest files here"

// expectNoSession: a request with token for the test handle is refused, no session of the caller's being open.
func expectNoSession(t *testing.T, s *signedIn, token, when string) {
	t.Helper()
	if status, body := s.request(http.MethodPost, assistPath, token, assistBody(kindCommand, testHandle, "x")); status != http.StatusForbidden || body["code"] != noSession {
		t.Errorf("%s: %d %v", when, status, body)
	}
}

// expectOwnSessionAnswered: the caller's own open session is answered, the provider asked once with the request and
// the session's folder.
func expectOwnSessionAnswered(t *testing.T, s *signedIn, token string, provider *stubProvider) {
	t.Helper()
	status, body := s.request(http.MethodPost, assistPath, token, assistBody(kindCommand, testHandle, biggestFiles+" "+assistCanary))
	suggestions, _ := body["suggestions"].([]any)
	if status != http.StatusOK || body["success"] != true || len(suggestions) != 1 {
		t.Fatalf("own session: %d %v", status, body)
	}
	if provider.count() != 1 || !strings.Contains(provider.calls[0].User, biggestFiles) || !strings.Contains(provider.calls[0].User, "/srv") {
		t.Errorf("the provider was asked %d times: %+v", provider.count(), provider.calls)
	}
}

// expectMalformedRefused: too large an input, an unknown kind and an unknown field are refused.
func expectMalformedRefused(t *testing.T, s *signedIn, token string) {
	t.Helper()
	if status, body := s.request(http.MethodPost, assistPath, token, assistBody(kindCommand, testHandle, strings.Repeat("x", 6000))); status != http.StatusRequestEntityTooLarge || body["code"] != "too_large" {
		t.Errorf("too large: %d %v", status, body)
	}
	if status, _ := s.request(http.MethodPost, assistPath, token, `{"kind":"fix","session":"`+testHandle+`"}`); status != http.StatusBadRequest {
		t.Errorf("an unknown kind: %d", status)
	}
	if status, _ := s.request(http.MethodPost, assistPath, token, `{"kind":"explain","session":"`+testHandle+`","target":"box"}`); status != http.StatusBadRequest {
		t.Errorf("an unknown field: %d", status)
	}
}

// checkAssistLogs: the assist lines as documented in docs/LOGS.md, all of their fields but `client`'s absence aside.
func checkAssistLogs(t *testing.T, logs string) {
	t.Helper()
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs, seen) {
		t.Error(problem)
	}
	for _, missing := range doc.Missing(seen, "assist answered", "assist refused") {
		t.Errorf("no scenario produced %s", missing)
	}
}

func TestAssistRateLimitAnswers429(t *testing.T) {
	logs := &lockedBuffer{}
	provider := &stubProvider{text: `{"explanation":"It lists files."}`}
	s := newSignedIn(t, signedInOptions{withoutDirectory: true, assist: newAssistService(provider, logs, 1)})
	token := s.issuer.UserToken()
	s.openWithHandle(testHandle)
	if status, body := s.request(http.MethodPost, assistPath, token, assistBody(kindExplain, testHandle, "ls")); status != http.StatusOK || body["explanation"] != "It lists files." {
		t.Fatalf(statusAndBody, status, body)
	}
	status, body := s.request(http.MethodPost, assistPath, token, assistBody(kindExplain, testHandle, "ls"))
	if retry, _ := body["retryAfter"].(float64); status != http.StatusTooManyRequests || body["code"] != "rate_limited" || retry < 3500 {
		t.Errorf(statusAndBody, status, body)
	}
}

func TestAssistWithoutSignInIsPerClientAddress(t *testing.T) {
	logs := &lockedBuffer{}
	provider := &stubProvider{text: okAnswer}
	echo := echoServer(t).Addr().String()
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: peerAddress}}, 4, func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", echo)
	})
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay, Assist: newAssistService(provider, logs, 30)}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(server, "box")+assistParam+testHandle, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if _, _, err := socket.Read(ctx); err != nil {
		t.Fatal(err)
	}
	response, err := http.Post(server.URL+assistPath, jsonType, strings.NewReader(assistBody(kindExplain, testHandle, "ls")))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Errorf("status %d", response.StatusCode)
	}
	if !strings.Contains(logs.String(), `"client":"127.0.0.1"`) || strings.Contains(logs.String(), `"user"`) {
		t.Errorf("log %s", logs.String())
	}
}

// trialServer is a relay without sign-in, with AI suggestions on, whose server has writeTimeout as its WriteTimeout
// (0: none).
func trialServer(t *testing.T, deps Deps, writeTimeout time.Duration) *httptest.Server {
	t.Helper()
	echo := echoServer(t).Addr().String()
	deps.Relay = NewRelay(newTestLogger(), []Target{{Name: "box", Host: peerAddress}}, 4, func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", echo)
	})
	server := httptest.NewUnstartedServer(newTestRouter(deps))
	server.Config.WriteTimeout = writeTimeout
	server.Start()
	t.Cleanup(server.Close)
	return server
}

// openTrial opens a session to "box" named handle, from the client address forwarded (none: the peer's own).
func openTrial(t *testing.T, server *httptest.Server, handle, forwarded string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	options := &websocket.DialOptions{HTTPHeader: http.Header{}}
	if forwarded != "" {
		options.HTTPHeader.Set("X-Forwarded-For", forwarded)
	}
	socket, _, err := dialRelay(ctx, relayURL(server, "box")+assistParam+handle, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.CloseNow() })
	if _, _, err := socket.Read(ctx); err != nil {
		t.Fatal(err)
	}
}

// postAssist POSTs body to the assist route as the client address forwarded.
func postAssist(t *testing.T, server *httptest.Server, body, forwarded string) (int, map[string]any) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, server.URL+assistPath, strings.NewReader(body))
	request.Header.Set("Content-Type", jsonType)
	if forwarded != "" {
		request.Header.Set("X-Forwarded-For", forwarded)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer map[string]any
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

// Without sign-in behind a trusted proxy, each forwarded client is its own owner: one cannot use another's session,
// and their limits are apart.
func TestAssistWithoutSignInBelievesTrustedProxies(t *testing.T) {
	logs := &lockedBuffer{}
	provider := &stubProvider{text: okAnswer}
	loopback := netip.MustParsePrefix("127.0.0.0/8")
	server := trialServer(t, Deps{Assist: newAssistService(provider, logs, 1), TrustedProxies: []netip.Prefix{loopback}}, 0)
	openTrial(t, server, testHandle, clientA)
	if status, body := postAssist(t, server, assistBody(kindExplain, testHandle, "ls"), clientB); status != http.StatusForbidden || body["code"] != codeNoSession {
		t.Errorf("another client used the session: %d %v", status, body)
	}
	if status, body := postAssist(t, server, assistBody(kindExplain, testHandle, "ls"), clientA); status != http.StatusOK {
		t.Errorf("the session's own client: %d %v", status, body)
	}
	// A second client's session and its own limit (one an hour): the first one's use does not count against it.
	other := "aGFuZGxlLW9mLWEtdGFiLTAy"
	openTrial(t, server, other, clientB)
	if status, body := postAssist(t, server, assistBody(kindExplain, other, "ls"), clientB); status != http.StatusOK {
		t.Errorf("the second client: %d %v", status, body)
	}
	if !strings.Contains(logs.String(), `"client":"203.0.113.10"`) || !strings.Contains(logs.String(), `"client":"198.51.100.20"`) {
		t.Errorf("log %s", logs.String())
	}
}

func TestAssistOwnerOfIPv6IsItsSlash64(t *testing.T) {
	a := assistOwnerOf(accessapi.Person{ClientAddress: "2001:db8:1:2:aaaa::1"})
	b := assistOwnerOf(accessapi.Person{ClientAddress: "2001:db8:1:2:bbbb::9"})
	c := assistOwnerOf(accessapi.Person{ClientAddress: "2001:db8:1:3::1"})
	if a != b || a != "addr:2001:db8:1:2::/64" || a == c {
		t.Errorf("%s %s %s", a, b, c)
	}
	if got := assistOwnerOf(accessapi.Person{ClientAddress: clientA}); got != "addr:203.0.113.10" {
		t.Errorf("IPv4: %s", got)
	}
}

// An answer that takes longer than the server's WriteTimeout (30 s in cmd/server, AI_TIMEOUT_S may be 60) still
// reaches the page: the handler gives itself the call's timeout and a grace.
func TestAssistOutlastsTheServersWriteTimeout(t *testing.T) {
	logs := &lockedBuffer{}
	provider := &stubProvider{text: `{"explanation":"slow but here"}`, delay: 600 * time.Millisecond}
	server := trialServer(t, Deps{Assist: newAssistService(provider, logs, 30)}, 200*time.Millisecond)
	openTrial(t, server, testHandle, "")
	if status, body := postAssist(t, server, assistBody(kindExplain, testHandle, "ls"), ""); status != http.StatusOK || body["explanation"] != "slow but here" {
		t.Errorf(statusAndBody, status, body)
	}
}

func TestAssistBodyIsOneJSONObject(t *testing.T) {
	logs := &lockedBuffer{}
	provider := &stubProvider{text: okAnswer}
	server := trialServer(t, Deps{Assist: newAssistService(provider, logs, 30)}, 0)
	openTrial(t, server, testHandle, "")
	for _, trailing := range []string{` {"kind":"command"}`, ` x`, `]`} {
		if status, _ := postAssist(t, server, assistBody(kindExplain, testHandle, "ls")+trailing, ""); status != http.StatusBadRequest {
			t.Errorf("%q after the object: %d", trailing, status)
		}
	}
	if status, _ := postAssist(t, server, assistBody(kindExplain, testHandle, "ls")+"\n", ""); status != http.StatusOK {
		t.Errorf("white space after the object: %d", status)
	}
	if provider.count() != 1 {
		t.Errorf("%d calls", provider.count())
	}
}

// With AI suggestions off, ?assist= is not even read: the session opens as before and is named by no handle.
func TestAssistHandleIgnoredWhenOff(t *testing.T) {
	echo := echoServer(t).Addr().String()
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: peerAddress}}, 4, func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", echo)
	})
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay}))
	t.Cleanup(server.Close)
	openTrial(t, server, testHandle, "")
	relay.live.mu.Lock()
	defer relay.live.mu.Unlock()
	if len(relay.live.sessions) != 1 || relay.live.byAssist != nil {
		t.Fatalf("sessions %d, by handle %v", len(relay.live.sessions), relay.live.byAssist)
	}
	for live := range relay.live.sessions {
		if live.assistHandle != "" || live.assistOwner != "" {
			t.Errorf("handle %q owner %q", live.assistHandle, live.assistOwner)
		}
	}
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
