package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"
)

// testClientBanner is the identification line the tests' browser sends first, as an SSH client does (sshgate.go).
const testClientBanner = "SSH-2.0-test-client\r\n"

// testKexInit is the start of an SSH server's first packet as the gate checks it (sshgate.go): packet_length 12,
// padding_length 4, SSH_MSG_KEXINIT, six bytes of payload and four of padding.
const testKexInit = "\x00\x00\x00\x0c\x04\x14kexini\x00\x00\x00\x00"

// serverHello is what a test's SSH server sends first: its identification line, as software name, and testKexInit.
func serverHello(name string) string { return "SSH-2.0-" + name + "\r\n" + testKexInit }

// testServerHello is what echoServer sends first.
var testServerHello = serverHello("test")

// readGreeting reads what the session passes on until it holds testServerHello's length, as one string.
func readGreeting(ctx context.Context, socket *websocket.Conn) (string, error) {
	var got []byte
	for len(got) < len(testServerHello) {
		_, data, err := socket.Read(ctx)
		if err != nil {
			return string(got), err
		}
		got = append(got, data...)
	}
	return string(got), nil
}

// dialRelay opens the relay's WebSocket as websocket.Dial does and, when it opened, sends testClientBanner: what the
// SSH client in the page sends before anything else.
func dialRelay(ctx context.Context, address string, options *websocket.DialOptions) (*websocket.Conn, *http.Response, error) {
	socket, response, err := websocket.Dial(ctx, address, options)
	if err != nil {
		return socket, response, err
	}
	if err := socket.Write(ctx, websocket.MessageBinary, []byte(testClientBanner)); err != nil {
		_ = socket.CloseNow()
		return nil, response, err
	}
	return socket, response, nil
}

// readUntilClosed reads what the session sends until it ends, and returns how it ended.
func readUntilClosed(ctx context.Context, socket *websocket.Conn) error {
	for {
		if _, _, err := socket.Read(ctx); err != nil {
			return err
		}
	}
}

// echoServer stands in for a server's SSH port: it greets like sshd, takes the client's identification line, and
// echoes every line after it back.
func echoServer(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go echo(conn)
		}
	}()
	return listener
}

// echo is echoServer's side of one connection.
func echo(conn net.Conn) {
	defer conn.Close()
	_, _ = conn.Write([]byte(testServerHello))
	reader := bufio.NewReader(conn)
	if _, err := reader.ReadString('\n'); err != nil {
		return
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("echo:" + line))
	}
}

// relayServer serves the router with one target, "box", dialled at addr whatever its configured host says.
func relayServer(t *testing.T, addr string, maxSessions int) *httptest.Server {
	t.Helper()
	server, _ := relayServerFor(t, addr, maxSessions, "")
	return server
}

// relayServerFor is relayServer with the service's public host name set (empty: not configured), and the relay
// itself for tests that look at its session count or shorten its timings.
func relayServerFor(t *testing.T, addr string, maxSessions int, publicHost string) (*httptest.Server, *Relay) {
	t.Helper()
	dial := func(ctx context.Context, target Target) (net.Conn, error) {
		if target.Name == "down" {
			return nil, errors.New("connection refused")
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", addr)
	}
	targets := []Target{{Name: "box", Host: "100.64.0.10"}, {Name: "down", Host: "100.64.0.11"}}
	relay := NewRelay(newTestLogger(), targets, maxSessions, dial)
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay, PublicHost: publicHost}))
	t.Cleanup(server.Close)
	return server, relay
}

func relayURL(server *httptest.Server, target string) string {
	return "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/relay?target=" + target
}

func TestRelayCarriesBytesBothWays(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socket, _, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()

	kind, greeting, err := socket.Read(ctx)
	if err != nil || kind != websocket.MessageBinary || string(greeting) != testServerHello {
		t.Fatalf("greeting = %v %q, %v; want the server's banner and first packet as a binary message", kind, greeting, err)
	}
	if err := socket.Write(ctx, websocket.MessageBinary, []byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if _, reply, err := socket.Read(ctx); err != nil || string(reply) != "echo:hello\n" {
		t.Fatalf("reply = %q, %v; want the server's echo", reply, err)
	}
}

func TestRelayRefusesAnUnknownTarget(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	for _, target := range []string{"nope", "", "100.64.0.10", "box:23"} {
		response, err := http.Get(server.URL + "/api/v1/relay?target=" + target)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Errorf("target %q: status = %d, want 404 (only configured names are reachable)", target, response.StatusCode)
		}
	}
}

func TestRelayRefusesAnotherSitesPage(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	header := http.Header{"Origin": []string{"https://evil.example"}}
	_, response, err := dialRelay(ctx, relayURL(server, "box"), &websocket.DialOptions{HTTPHeader: header})
	if err == nil {
		t.Fatal("a page on another site opened the relay")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Errorf("response = %v, want 403", response)
	}
}

func TestRelayTellsAnUnreachableServerApart(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socket, _, err := dialRelay(ctx, relayURL(server, "down"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	_, _, err = socket.Read(ctx)
	if websocket.CloseStatus(err) != closeTargetUnreachable {
		t.Errorf("close = %v, want code %d", err, closeTargetUnreachable)
	}
}

func TestRelayClosesWhenTheServerHangsUp(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_, _ = conn.Write([]byte(serverHello("bye")))
			_ = conn.Close()
		}
	}()
	server := relayServer(t, listener.Addr().String(), 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socket, _, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if _, data, err := socket.Read(ctx); err != nil || string(data) != serverHello("bye") {
		t.Fatalf("data = %q, %v", data, err)
	}
	_, _, err = socket.Read(ctx)
	if websocket.CloseStatus(err) != closeTargetClosed {
		t.Errorf("close = %v, want code %d", err, closeTargetClosed)
	}
}

func TestRelayHoldsToItsSessionLimit(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	first, _, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseNow()
	if _, _, err := first.Read(ctx); err != nil {
		t.Fatal(err)
	}

	_, response, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err == nil || response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("second session: err = %v, response = %v; want 503", err, response)
	}
}

func TestTargetsAreListedInConfiguredOrder(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	response, err := http.Get(server.URL + "/api/v1/targets")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body TargetsBody
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	want := []TargetBody{{ID: "box", Name: "box", Host: "100.64.0.10", Port: 22}, {ID: "down", Name: "down", Host: "100.64.0.11", Port: 22}}
	if !body.Success || len(body.Targets) != 2 || body.Targets[0] != want[0] || body.Targets[1] != want[1] {
		t.Errorf("body = %+v, want %+v", body, want)
	}
}

// The page's files in these tests: enough for /, a hashed asset and a client route.
func testWeb() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><title>app</title>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
}

func TestEveryAnswerCarriesTheScriptPolicy(t *testing.T) {
	router := newTestRouter(Deps{Web: testWeb()})
	routes := map[string]int{
		"/":                         http.StatusOK,
		"/assets/app.js":            http.StatusOK,
		"/some/client/route":        http.StatusOK,
		"/api/v1/targets":           http.StatusOK,
		"/api/v1/relay?target=nope": http.StatusNotFound,
		"/api/nope":                 http.StatusNotFound,
		"/assets/missing.js":        http.StatusNotFound,
		"/__import_meta_env__.js":   http.StatusOK,
		"/health":                   http.StatusOK,
	}
	for route, status := range routes {
		rec := get(t, router, route)
		if rec.Code != status {
			t.Errorf("%s: status = %d, want %d", route, rec.Code, status)
		}
		checkScriptPolicy(t, route, rec.Header().Get("Content-Security-Policy"))
		checkSecurityHeaders(t, route, rec.Header())
	}
}

// checkScriptPolicy fails unless policy has the directives the page relies on and lets nothing but this site's files
// and WebAssembly run.
func checkScriptPolicy(t *testing.T, route, policy string) {
	t.Helper()
	for _, want := range []string{"default-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("%s: policy %q lacks %q", route, policy, want)
		}
	}
	var script string
	for _, directive := range strings.Split(policy, ";") {
		if directive = strings.TrimSpace(directive); strings.HasPrefix(directive, "script-src") {
			script = directive
		}
	}
	if script != "script-src 'self' 'wasm-unsafe-eval'" {
		t.Errorf("%s: script policy = %q: nothing but this site's files and WebAssembly may run", route, script)
	}
}

func checkSecurityHeaders(t *testing.T, route string, headers http.Header) {
	t.Helper()
	for header, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cross-Origin-Opener-Policy": "same-origin"} {
		if got := headers.Get(header); got != want {
			t.Errorf("%s: %s = %q, want %q", route, header, got, want)
		}
	}
}

// A refused request (421 for a wrong host name, 403 from the relay) carries the policy too.
func TestRefusalsCarryTheScriptPolicy(t *testing.T) {
	router := newTestRouter(Deps{Web: testWeb(), PublicHost: "ssh.example.test"})
	rec := get(t, router, "/") // httptest's Host is example.com
	if rec.Code != http.StatusMisdirectedRequest || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self' 'wasm-unsafe-eval'") {
		t.Errorf("status = %d, policy = %q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}
}

const publicHost = "ssh.example.test"

// dialAs opens the relay's WebSocket as a browser would that reached the server under host with the given Origin
// header (empty: none). It returns the HTTP status of the answer: 101 when the WebSocket opened.
func dialAs(t *testing.T, server *httptest.Server, host, origin string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	options := &websocket.DialOptions{Host: host, HTTPHeader: http.Header{}}
	if origin != "" {
		options.HTTPHeader.Set("Origin", origin)
	}
	socket, response, err := dialRelay(ctx, relayURL(server, "box"), options)
	if err == nil {
		_ = socket.Close(websocket.StatusNormalClosure, "")
	}
	if response == nil {
		t.Fatalf("host %q origin %q: no answer: %v", host, origin, err)
	}
	return response.StatusCode
}

func TestRelayWithAPublicHostAcceptsOnlyThatHostAndItsOrigin(t *testing.T) {
	server, relay := relayServerFor(t, echoServer(t).Addr().String(), 1, publicHost)
	cases := []struct {
		host, origin string
		want         int
	}{
		{publicHost, "https://" + publicHost, http.StatusSwitchingProtocols},
		{publicHost, "", http.StatusSwitchingProtocols},
		{"SSH.Example.Test", "https://" + publicHost, http.StatusSwitchingProtocols},
		// A page elsewhere, a plain-http page of the right name, a sandboxed page, a look-alike.
		{publicHost, "https://evil.example", http.StatusForbidden},
		{publicHost, "http://" + publicHost, http.StatusForbidden},
		{publicHost, "null", http.StatusForbidden},
		{publicHost, "https://" + publicHost + ".evil.example", http.StatusForbidden},
		{publicHost, "https://" + publicHost + ":8443", http.StatusForbidden},
		// DNS rebinding: the attacker's name resolves here, so Host and Origin agree with each other. Every route
		// answers 421 under a wrong name, the relay included.
		{"evil.example", "http://evil.example", http.StatusMisdirectedRequest},
		{"evil.example", "https://evil.example", http.StatusMisdirectedRequest},
		{"evil.example", "", http.StatusMisdirectedRequest},
	}
	for _, c := range cases {
		if got := dialAs(t, server, c.host, c.origin); got != c.want {
			t.Errorf("Host %q, Origin %q: status = %d, want %d", c.host, c.origin, got, c.want)
		}
		// With room for one session, any slot a refusal kept would refuse the next accepted one.
		waitForSessions(t, relay, 0)
	}
}

// The relay's own rule, without the router's host check in front of it.
func TestRelayItselfRefusesAWrongHost(t *testing.T) {
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: "100.64.0.10"}}, 1, nil)
	relay.publicHost = publicHost
	for _, origin := range []string{"", "http://evil.example", "https://" + publicHost} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/relay?target=box", nil)
		req.Host = "evil.example"
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		relay.connect(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
			t.Errorf("Origin %q: status = %d (%s), want a JSON 403", origin, rec.Code, rec.Header().Get("Content-Type"))
		}
		if relay.sessions.Load() != 0 {
			t.Errorf("Origin %q: a refused request holds a session slot", origin)
		}
	}
}

func TestALocalPublicHostAlsoAcceptsItsHTTPOrigin(t *testing.T) {
	for _, local := range []string{"127.0.0.1:8080", "localhost:8080", "localhost"} {
		server, _ := relayServerFor(t, echoServer(t).Addr().String(), 4, local)
		for origin, want := range map[string]int{
			"http://" + local:      http.StatusSwitchingProtocols,
			"https://" + local:     http.StatusSwitchingProtocols,
			"http://evil.example":  http.StatusForbidden,
			"http://127.0.0.1:999": http.StatusForbidden,
		} {
			if got := dialAs(t, server, local, origin); got != want {
				t.Errorf("PUBLIC_HOST %q, Origin %q: status = %d, want %d", local, origin, got, want)
			}
		}
	}
}

func TestOtherRoutesAnswerOnlyUnderThePublicHost(t *testing.T) {
	router := newTestRouter(Deps{Web: testWeb(), PublicHost: publicHost})
	request := func(method, host, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	for _, route := range []string{"/", "/assets/app.js", "/stream-sw.js", "/api/v1/targets", "/api/v1/relay?target=box", "/api/nope", "/__import_meta_env__.js", "/some/client/route"} {
		for _, host := range []string{"evil.example", "10.1.2.3:8080", publicHost + ".evil.example", ""} {
			rec := request(http.MethodGet, host, route)
			if rec.Code != http.StatusMisdirectedRequest || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
				t.Errorf("GET %s under Host %q: status = %d, want a JSON 421", route, host, rec.Code)
			}
		}
		if rec := request(http.MethodGet, publicHost, route); rec.Code == http.StatusMisdirectedRequest {
			t.Errorf("GET %s under the public host: 421", route)
		}
	}
	// The platform probes /health by pod IP.
	for _, host := range []string{"evil.example", "10.1.2.3:8080", publicHost} {
		if rec := request(http.MethodGet, host, "/health"); rec.Code != http.StatusOK {
			t.Errorf("GET /health under Host %q: status = %d, want 200", host, rec.Code)
		}
	}
	if rec := request(http.MethodPost, "evil.example", "/health"); rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("POST /health under another host: status = %d, want 421 (only the GET probe is exempt)", rec.Code)
	}
}

// Without PUBLIC_HOST the relay keeps the rule it had: the Origin's host must be the request's own Host.
func TestWithoutAPublicHostTheOriginMustMatchTheRequestsHost(t *testing.T) {
	server, relay := relayServerFor(t, echoServer(t).Addr().String(), 1, "")
	own := strings.TrimPrefix(server.URL, "http://")
	cases := []struct {
		host, origin string
		want         int
	}{
		{own, "http://" + own, http.StatusSwitchingProtocols},
		{own, "https://" + own, http.StatusSwitchingProtocols},
		{own, "", http.StatusSwitchingProtocols},
		{"other.example", "http://other.example", http.StatusSwitchingProtocols},
		{own, "https://evil.example", http.StatusForbidden},
		{own, "null", http.StatusForbidden},
	}
	for _, c := range cases {
		if got := dialAs(t, server, c.host, c.origin); got != c.want {
			t.Errorf("Host %q, Origin %q: status = %d, want %d", c.host, c.origin, got, c.want)
		}
		waitForSessions(t, relay, 0)
	}
	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode == http.StatusMisdirectedRequest {
		t.Error("without a public host no route may answer 421")
	}
}

// waitForSessions waits until the relay counts want sessions: a session's slot is released when its handler returns,
// a moment after the browser sees the close.
func waitForSessions(t *testing.T, relay *Relay, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for relay.sessions.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("the relay counts %d sessions, want %d", relay.sessions.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRelaySlotsAreReleasedOnEveryExit(t *testing.T) {
	server, relay := relayServerFor(t, echoServer(t).Addr().String(), 1, "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	slots := slotTest{t: t, ctx: ctx, server: server, relay: relay}
	for round := 0; round < 3; round++ {
		slots.sessionsThatEnd()
		slots.refusals()
	}
	socket := slots.open("box")
	defer socket.CloseNow()
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		t.Fatalf("after all that the relay does not carry a session: %q, %v", greeting, err)
	}
}

// slotTest is a relay with one session slot, and the ways a test takes and gives back that slot.
type slotTest struct {
	t      *testing.T
	ctx    context.Context
	server *httptest.Server
	relay  *Relay
}

func (s slotTest) open(target string) *websocket.Conn {
	s.t.Helper()
	socket, _, err := dialRelay(s.ctx, relayURL(s.server, target), nil)
	if err != nil {
		s.t.Fatalf("the relay's one slot was not free: %v", err)
	}
	return socket
}

// plain asks for the relay without a WebSocket handshake and returns the status.
func (s slotTest) plain(target string, header http.Header) int {
	s.t.Helper()
	req, _ := http.NewRequestWithContext(s.ctx, http.MethodGet, s.server.URL+"/api/v1/relay?target="+target, nil)
	req.Header = header
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

// sessionsThatEnd opens a session and ends it in each of four ways; the slot must be free after every one.
func (s slotTest) sessionsThatEnd() {
	s.t.Helper()
	// The browser closes.
	socket := s.open("box")
	if _, _, err := socket.Read(s.ctx); err != nil {
		s.t.Fatal(err)
	}
	if got := s.relay.sessions.Load(); got != 1 {
		s.t.Fatalf("an open session counts as %d", got)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForSessions(s.t, s.relay, 0)

	// The browser vanishes without a close frame.
	socket = s.open("box")
	_ = socket.CloseNow()
	waitForSessions(s.t, s.relay, 0)

	// The server cannot be reached.
	socket = s.open("down")
	if _, _, err := socket.Read(s.ctx); websocket.CloseStatus(err) != closeTargetUnreachable {
		s.t.Fatalf("close = %v, want %d", err, closeTargetUnreachable)
	}
	waitForSessions(s.t, s.relay, 0)

	// A message over the limit.
	socket = s.open("box")
	_ = socket.Write(s.ctx, websocket.MessageBinary, make([]byte, maxMessage+1))
	for {
		if _, _, err := socket.Read(s.ctx); err != nil {
			break
		}
	}
	_ = socket.CloseNow()
	waitForSessions(s.t, s.relay, 0)
}

// refusals makes the requests that never become a session; none may take the slot.
func (s slotTest) refusals() {
	s.t.Helper()
	// Refused before the upgrade: another site's page, an unknown target, a handshake that is not one.
	if _, response, err := dialRelay(s.ctx, relayURL(s.server, "box"), &websocket.DialOptions{HTTPHeader: http.Header{"Origin": []string{"https://evil.example"}}}); err == nil || response.StatusCode != http.StatusForbidden {
		s.t.Fatalf("another site's page: %v, %v", response, err)
	}
	if status := s.plain("nope", nil); status != http.StatusNotFound {
		s.t.Fatalf("unknown target: %d", status)
	}
	if status := s.plain("box", http.Header{"Upgrade": []string{"websocket"}}); status != http.StatusUpgradeRequired {
		s.t.Fatalf("a broken handshake: %d, want 426", status)
	}
	// The page's probe.
	if status := s.plain("box", nil); status != http.StatusOK {
		s.t.Fatalf("probe: %d", status)
	}
	waitForSessions(s.t, s.relay, 0)
}

func TestRelayEndsASessionOverTheMessageLimit(t *testing.T) {
	server, relay := relayServerFor(t, echoServer(t).Addr().String(), 4, "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	socket, _, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	socket.SetReadLimit(4 * maxMessage)
	if _, _, err := socket.Read(ctx); err != nil {
		t.Fatal(err)
	}
	// Exactly the limit is carried: the echo comes back.
	atLimit := append(bytes.Repeat([]byte("a"), maxMessage-1), '\n')
	if err := socket.Write(ctx, websocket.MessageBinary, atLimit); err != nil {
		t.Fatal(err)
	}
	for echoed := 0; echoed < len("echo:")+maxMessage; {
		_, data, err := socket.Read(ctx)
		if err != nil {
			t.Fatalf("a message of exactly the limit ended the session after %d bytes: %v", echoed, err)
		}
		echoed += len(data)
	}
	// One byte more ends it.
	if err := socket.Write(ctx, websocket.MessageBinary, make([]byte, maxMessage+1)); err != nil {
		t.Fatal(err)
	}
	_, _, err = socket.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusMessageTooBig {
		t.Errorf("close = %v, want %d (message too big)", err, websocket.StatusMessageTooBig)
	}
	waitForSessions(t, relay, 0)
}

func TestRelayDropsABrowserThatStopsAnsweringPings(t *testing.T) {
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: "100.64.0.10"}}, 1, func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", silentServer(t).Addr().String())
	})
	relay.pingEvery, relay.pongWait = 30*time.Millisecond, 60*time.Millisecond
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	socket, _, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	// A WebSocket client answers pings only while it reads. This one does not read until the relay has given up.
	time.Sleep(300 * time.Millisecond)
	err = readUntilClosed(ctx, socket)
	if websocket.CloseStatus(err) != closeBrowserSilent {
		t.Errorf("close = %v, want code %d (the browser stopped answering)", err, closeBrowserSilent)
	}
	waitForSessions(t, relay, 0)
}

func TestRelayKeepsABrowserThatAnswersPings(t *testing.T) {
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: "100.64.0.10"}}, 1, func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", silentServer(t).Addr().String())
	})
	relay.pingEvery, relay.pongWait = 20*time.Millisecond, 2*time.Second
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay}))
	t.Cleanup(server.Close)

	// The browser's side counts the pongs it sends, so the test waits for answered pings rather than for a clock.
	pongs := &pongCounter{}
	client := &http.Client{Transport: &http.Transport{DialContext: pongs.dial}}
	socket, _, err := dialRelay(context.Background(), relayURL(server, "box"), &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	// Reading answers the pings. Nothing else arrives, so the read ends only when the session does: a read context
	// with a deadline is not used, as its expiry closes the connection, which races with a pong being written.
	ended := make(chan error, 1)
	go func() {
		for {
			if _, _, err := socket.Read(context.Background()); err != nil {
				ended <- err
				return
			}
		}
	}()

	const answered = 12
	deadline := time.Now().Add(10 * time.Second)
	for pongs.count.Load() < answered {
		select {
		case err := <-ended:
			t.Fatalf("the session ended after %d answered pings: %v", pongs.count.Load(), err)
		case <-time.After(5 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d pings were answered in 10s", pongs.count.Load())
		}
	}
	select {
	case err := <-ended:
		t.Fatalf("the session ended after %d answered pings: %v", answered, err)
	default:
	}
	if open := relay.sessions.Load(); open != 1 {
		t.Errorf("the relay counts %d sessions after %d answered pings, want 1", open, answered)
	}
}

// pongCounter dials the browser's side of the relay and counts the pong frames it writes: a client frame is one
// write, and a pong's first byte is 0x8A (FIN and opcode 10).
type pongCounter struct{ count atomic.Int64 }

func (p *pongCounter) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return countingConn{Conn: conn, pongs: &p.count}, nil
}

type countingConn struct {
	net.Conn
	pongs *atomic.Int64
}

func (c countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil && len(b) > 0 && b[0] == 0x8A {
		c.pongs.Add(1)
	}
	return n, err
}

// silentServer accepts connections and says nothing but its identification line, so then only pings travel.
func silentServer(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte(serverHello("silent")))
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	return listener
}

func TestAPlainGETProbesTheRelayWithoutASessionOrADial(t *testing.T) {
	var dials atomic.Int64
	upstream := echoServer(t).Addr().String()
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: "100.64.0.10"}}, 1, func(ctx context.Context, _ Target) (net.Conn, error) {
		dials.Add(1)
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", upstream)
	})
	logs := &lockedBuffer{}
	router := NewRouter(Deps{Relay: relay, Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))})
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	probe := func(target string) (int, string) {
		t.Helper()
		response, err := http.Get(server.URL + "/api/v1/relay?target=" + target)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, strings.TrimSpace(string(body))
	}

	for i := 0; i < 5; i++ {
		if status, body := probe("box"); status != http.StatusOK || body != `{"success":true,"available":true}` {
			t.Fatalf("probe of a known target = %d %s", status, body)
		}
	}
	if status, _ := probe("nope"); status != http.StatusNotFound {
		t.Errorf("probe of an unknown target = %d, want 404", status)
	}
	if relay.sessions.Load() != 0 || dials.Load() != 0 {
		t.Errorf("probes took %d slots and dialled %d times; want neither", relay.sessions.Load(), dials.Load())
	}
	time.Sleep(50 * time.Millisecond) // a request's line is written just after its answer
	if strings.Contains(logs.String(), "/api/v1/relay") {
		t.Errorf("probes are logged above debug level:\n%s", logs.String())
	}
	sessionIsLoggedWhileProbesAreRefused(t, server, logs, probe)
}

// With the relay's one slot taken by a real session, a probe is told so; and unlike a probe, that session's request
// is logged.
func sessionIsLoggedWhileProbesAreRefused(t *testing.T, server *httptest.Server, logs *lockedBuffer, probe func(string) (int, string)) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(server, "box"), nil)
	if err != nil {
		t.Fatalf("after five probes the relay's one slot is taken: %v", err)
	}
	defer socket.CloseNow()
	if status, body := probe("box"); status != http.StatusServiceUnavailable || !strings.Contains(body, `"success":false`) {
		t.Errorf("probe of a full relay = %d %s, want a JSON 503", status, body)
	}
	// A session's own request is still logged at info level, once it has ended.
	_ = socket.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "path=/api/v1/relay status=101") {
		if time.Now().After(deadline) {
			t.Fatalf("a real session's request is not logged:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// lockedBuffer collects log output written by the server's goroutines while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
