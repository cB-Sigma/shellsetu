package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

const (
	testUser       = "ada@example.test"
	testAudience   = "access-app"
	testCredential = "relay-credential-value"
	ticketsPath    = "/api/v1/relay/tickets"
	targetsPath    = "/api/v1/targets"
)

// signedIn is the relay with sign-in: a fake issuer, a fake access service behind the real client, and an echo server as the
// one place every target is dialled at.
type signedIn struct {
	t                 *testing.T
	issuer            *devauth.Issuer
	accessService     *devauth.AccessService
	accessServiceDown atomic.Bool
	relay             *Relay
	access            *Access
	server            *httptest.Server
	logs              *lockedBuffer
	stop              context.CancelFunc
	stopped           chan struct{}
	// meshAhead is how far the mesh gate's clock is ahead of the real one (meshLater).
	meshAhead atomic.Int64
}

type signedInOptions struct {
	// withoutDirectory leaves the access service out: the configured targets, for everyone who signed in.
	withoutDirectory bool
	heartbeatEvery   time.Duration
	silenceLimit     time.Duration
	trusted          []netip.Prefix
	// wrap, when set, stands between the relay and the access service client.
	wrap func(Directory) Directory
	// infoOnly makes the relay log at info level, as in production (default: debug).
	infoOnly bool
	// assist turns the AI suggestions on.
	assist *assist.Service
	// mesh, when set, is a fake NetBird the relay's mesh access check asks (mesh_test.go); the tokens then carry an
	// e-mail address, the identity it compares.
	mesh *devauth.NetBird
	// gate, when set, is the mesh access check itself (gate_test.go); like mesh it is in place before Run starts.
	gate mesh.Gate
	// discovery, with mesh, are NETBIRD_TARGET_GROUPS: the servers are the fake NetBird's peers in them.
	discovery []string
	// source, with gate, is where the servers come from (the gate's own discovery).
	source mesh.Source
	// withoutGate drops the gate discovery came with (a combination internal/config never builds).
	withoutGate bool
	meshRecheck time.Duration
	meshSilence time.Duration
}

func newSignedIn(t *testing.T, options signedInOptions) *signedIn {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.RelayID, issuer.RelayCredential, issuer.RelayRoles = "relay-client", testCredential, []string{devauth.RelayRole}
	issuerServer := httptest.NewServer(issuer.Handler())
	t.Cleanup(issuerServer.Close)
	issuer.URL = issuerServer.URL

	s := &signedIn{t: t, issuer: issuer, logs: &lockedBuffer{}, stopped: make(chan struct{})}
	s.accessService = &devauth.AccessService{Issuer: issuer, Audience: testAudience, Email: testUser, Targets: []devauth.AccessServiceTarget{
		{ID: "peer-1", Name: "stage-1", Host: "100.64.0.10", Kind: "PEER"},
		{ID: "peer-2", Name: "db-1", Host: "100.64.0.11", Kind: "PEER"},
		{ID: "peer-3", Name: "db-1", Host: "100.64.0.12", Kind: "PEER"},
	}}
	accessServiceHandler := s.accessService.Handler()
	accessServiceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if s.accessServiceDown.Load() {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		accessServiceHandler.ServeHTTP(w, req)
	}))
	t.Cleanup(accessServiceServer.Close)

	identityClaim := ""
	if options.mesh != nil || options.gate != nil {
		identityClaim = "email"
		issuer.Extra = map[string]any{"email": testUser, "email_verified": true}
	}
	provider := oidc.New(oidc.Options{Issuer: issuer.URL, Audience: issuer.ClientID, UserClaim: "preferred_username", IdentityClaim: identityClaim})
	s.access = &Access{
		Verifier: provider, Instance: "relay-test", TrustedProxies: options.trusted,
		Page: PageSettings{Issuer: issuer.URL, ClientID: issuer.ClientID, Scopes: "openid profile", TokenUse: "id_token", UserClaim: "preferred_username",
			Certificates: &CertificateSettings{VaultAddr: "https://vault.example", JWTMount: "jwt", JWTRole: "ssh-administrator", SignPath: "ssh/sign/administrator-access"}},
	}
	if !options.withoutDirectory {
		s.access.Directory = accessapi.New(accessapi.Options{
			APIURL: accessServiceServer.URL, ClientID: "relay-client", Scope: testAudience + "/.default",
			TokenURL:   func(context.Context) (string, error) { return issuer.URL + "/token", nil },
			Credential: func() string { return testCredential },
		})
	}

	s.setGate(options)
	s.access.MeshRecheckEvery, s.access.MeshSilenceLimit = options.meshRecheck, options.meshSilence

	if options.wrap != nil && s.access.Directory != nil {
		s.access.Directory = options.wrap(s.access.Directory)
	}

	echo := echoServer(t).Addr().String()
	dial := func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", echo)
	}
	level := slog.LevelDebug
	if options.infoOnly {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(s.logs, &slog.HandlerOptions{Level: level}))
	s.relay = NewRelay(logger, []Target{{Name: "box", Host: "100.64.0.10"}}, 4, dial)
	if options.heartbeatEvery > 0 {
		s.relay.book.heartbeatEvery = options.heartbeatEvery
	}
	if options.silenceLimit > 0 {
		s.relay.book.silenceLimit = options.silenceLimit
	}
	s.server = httptest.NewServer(NewRouter(Deps{Logger: logger, Relay: s.relay, Access: s.access, Assist: options.assist}))
	t.Cleanup(s.server.Close)

	ctx, cancel := context.WithCancel(context.Background())
	s.stop = cancel
	go func() {
		defer close(s.stopped)
		s.relay.Run(ctx, 2*time.Second)
	}()
	t.Cleanup(s.shutdown)
	return s
}

// shutdown stops the relay's reporting the way the process stopping does, and waits for its last report.
func (s *signedIn) shutdown() {
	s.stop()
	<-s.stopped
}

// request sends method and path with the token (none when empty) and a JSON body, and returns status and body.
func (s *signedIn) request(method, path, token, body string, headers ...string) (int, map[string]any) {
	s.t.Helper()
	req, err := http.NewRequest(method, s.server.URL+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	var decoded map[string]any
	_ = json.NewDecoder(response.Body).Decode(&decoded)
	return response.StatusCode, decoded
}

// ticket gets a ticket for target with a fresh token of the test user.
func (s *signedIn) ticket(target string, headers ...string) string {
	s.t.Helper()
	status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"`+target+`"}`, headers...)
	value, _ := body["ticket"].(string)
	if status != http.StatusOK || value == "" {
		s.t.Fatalf("ticket for %s: status %d, body %v", target, status, body)
	}
	return value
}

func (s *signedIn) dial(target, ticket string) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := "ws" + strings.TrimPrefix(s.server.URL, "http") + "/api/v1/relay?target=" + target + "&ticket=" + ticket
	return dialRelay(ctx, address, nil)
}

// setGate puts the options' mesh access check in place (and its discovery, when asked).
func (s *signedIn) setGate(options signedInOptions) {
	s.t.Helper()
	if options.mesh != nil {
		s.access.Gate = newTestGate(s.t, options.mesh, func() time.Time { return time.Now().Add(time.Duration(s.meshAhead.Load())) })
		if len(options.discovery) > 0 {
			source, err := s.access.Gate.(*mesh.NetBird).Discover(options.discovery)
			if err != nil {
				s.t.Fatal(err)
			}
			s.access.Discovery = source
		}
		if options.withoutGate {
			s.access.Gate = nil
		}
	}
	if options.gate != nil {
		s.access.Gate, s.access.Discovery = options.gate, options.source
	}
}

// open opens a session to target and reads the server's greeting.
func (s *signedIn) open(target string) *websocket.Conn {
	s.t.Helper()
	socket, _, err := s.dial(target, s.ticket(target))
	if err != nil {
		s.t.Fatalf("open %s: %v", target, err)
	}
	s.t.Cleanup(func() { _ = socket.CloseNow() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		s.t.Fatalf("greeting = %q, %v", greeting, err)
	}
	return socket
}

// closeCode reads until the relay closes the socket and returns the close code.
func closeCode(t *testing.T, socket *websocket.Conn) websocket.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if _, _, err := socket.Read(ctx); err != nil {
			return websocket.CloseStatus(err)
		}
	}
}

// recorded waits until the access service's record of its sessions satisfies done, and returns it.
func (s *signedIn) recorded(done func([]devauth.AccessServiceSession) bool) []devauth.AccessServiceSession {
	s.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sessions := s.accessService.Sessions()
		if done(sessions) {
			return sessions
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("the access service's sessions never got there: %+v\n%s", sessions, s.logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ended(sessions []devauth.AccessServiceSession) bool {
	return len(sessions) > 0 && sessions[len(sessions)-1].State == "ENDED"
}

func TestPageConfig(t *testing.T) {
	var off ConfigBody
	rec := get(t, newTestRouter(Deps{}), "/api/v1/config")
	if err := json.Unmarshal(rec.Body.Bytes(), &off); err != nil || rec.Code != http.StatusOK || off.SignIn.State != "off" || off.Certificates != nil {
		t.Errorf("without sign-in: %d %s", rec.Code, rec.Body)
	}
	if rec := get(t, newTestRouter(Deps{Access: &Access{Broken: true}}), "/api/v1/config"); !strings.Contains(rec.Body.String(), `"state":"misconfigured"`) {
		t.Errorf("broken settings: %s", rec.Body)
	}

	s := newSignedIn(t, signedInOptions{})
	status, body := s.request(http.MethodGet, "/api/v1/config", "", "")
	signIn, _ := body["signIn"].(map[string]any)
	certificates, _ := body["certificates"].(map[string]any)
	want := map[string]any{
		"state": "on", "issuer": s.issuer.URL, "clientId": s.issuer.ClientID, "scopes": "openid profile", "tokenUse": "id_token", "userClaim": "preferred_username",
		"authorizationEndpoint": s.issuer.URL + "/authorize", "tokenEndpoint": s.issuer.URL + "/token", "endSessionEndpoint": s.issuer.URL + "/logout",
	}
	if status != http.StatusOK || len(signIn) != len(want) {
		t.Fatalf("status %d, signIn %v", status, signIn)
	}
	for key, value := range want {
		if signIn[key] != value {
			t.Errorf("signIn.%s = %v, want %v", key, signIn[key], value)
		}
	}
	if certificates["vaultAddr"] != "https://vault.example" || certificates["jwtRole"] != "ssh-administrator" || certificates["signPath"] != "ssh/sign/administrator-access" || certificates["jwtMount"] != "jwt" {
		t.Errorf("certificates = %v", certificates)
	}
	if text, _ := json.Marshal(body); strings.Contains(string(text), testCredential) || strings.Contains(string(text), "relay-client") {
		t.Errorf("the page's settings carry the relay's own credentials: %s", text)
	}
}

func TestPageConfigWhileTheIssuerIsDown(t *testing.T) {
	provider := oidc.New(oidc.Options{Issuer: "http://127.0.0.1:1", Audience: "x", UserClaim: "sub"})
	rec := get(t, newTestRouter(Deps{Access: &Access{Verifier: provider}}), "/api/v1/config")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"unavailable"`) {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}

func TestTargetsNeedASignInAndComeFromTheAccessService(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	if status, body := s.request(http.MethodGet, targetsPath, "", ""); status != http.StatusUnauthorized || body["code"] != "sign_in_required" {
		t.Errorf("without a token: %d %v", status, body)
	}
	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	listed, _ := body["targets"].([]any)
	if status != http.StatusOK || len(listed) != 3 {
		t.Fatalf("%d %v", status, body)
	}
	first, _ := listed[0].(map[string]any)
	third, _ := listed[2].(map[string]any)
	if first["id"] != "peer-1" || first["name"] != "stage-1" || first["host"] != "100.64.0.10" {
		t.Errorf("first target = %v", first)
	}
	if third["id"] != "peer-3" || third["name"] != "db-1 peer-3" {
		t.Errorf("a name listed twice must be told apart: %v", third)
	}

	s.issuer.User = "eve@example.test"
	if status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), ""); status != http.StatusForbidden || body["code"] != "access_refused" || body["reason"] != "IDENTITY_MISMATCH" {
		t.Errorf("someone the access service does not know on this device: %d %v", status, body)
	}
	s.issuer.User = testUser
	s.accessService.SetUnavailable(true)
	if status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), ""); status != http.StatusServiceUnavailable || body["code"] != "access_unavailable" {
		t.Errorf("while the access service cannot decide: %d %v", status, body)
	}
}

func TestBadTokensGetNoTicket(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	expired := s.issuer.Claims(testUser, s.issuer.ClientID, -5*time.Minute)
	elsewhere := s.issuer.Claims(testUser, "another-app", time.Hour)
	for name, token := range map[string]string{
		"none": "", "garbage": "abc.def.ghi", "expired": s.issuer.Sign(expired), "for another audience": s.issuer.Sign(elsewhere),
	} {
		status, body := s.request(http.MethodPost, ticketsPath, token, `{"target":"peer-1"}`)
		if status != http.StatusUnauthorized || body["code"] != "sign_in_required" || body["ticket"] != nil {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
	if status, _ := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"nothing":1}`); status != http.StatusBadRequest {
		t.Errorf("a body without a target: %d", status)
	}
	if status, _ := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"peer-1"}`, "Origin", "https://evil.example"); status != http.StatusForbidden {
		t.Errorf("another site's page: %d", status)
	}
	if len(s.accessService.Sessions()) != 0 {
		t.Error("something was recorded")
	}
}

func TestASessionIsAuthorizedRecordedAndReported(t *testing.T) {
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 30 * time.Millisecond})
	socket := s.open("peer-2")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := socket.Write(ctx, websocket.MessageBinary, []byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if _, reply, err := socket.Read(ctx); err != nil || string(reply) != "echo:hello\n" {
		t.Fatalf("reply = %q, %v", reply, err)
	}
	open := s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })[0]
	if open.State != "OPEN" || open.Email != testUser || open.ClientAddress != "127.0.0.1" || open.TargetID != "peer-2" || open.RelayInstance != "relay-test" {
		t.Errorf("recorded = %+v", open)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
	closed := s.recorded(ended)[0]
	if closed.EndReason != "CLIENT_CLOSED" || closed.BytesToServer != int64(len(testClientBanner)+6) || closed.BytesToBrowser != int64(len(testServerHello)+len("echo:hello\n")) {
		t.Errorf("closed = %+v", closed)
	}
	if !strings.Contains(s.logs.String(), "session="+open.SessionID) || strings.Contains(s.logs.String(), testUser) {
		t.Errorf("with a directory the log names the session, not the person:\n%s", s.logs)
	}
}

func TestATicketWorksOnceForItsTargetFromItsAddress(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	s := newSignedIn(t, signedInOptions{trusted: trusted})
	refused := func(name, target, ticket string, headers http.Header) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		address := "ws" + strings.TrimPrefix(s.server.URL, "http") + "/api/v1/relay?target=" + target + "&ticket=" + ticket
		socket, response, err := dialRelay(ctx, address, &websocket.DialOptions{HTTPHeader: headers})
		if err == nil {
			_ = socket.CloseNow()
			t.Errorf("%s: the relay opened a session", name)
			return
		}
		if response == nil || response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %v, want 401", name, err)
		}
	}
	from := func(address string) http.Header { return http.Header{"X-Forwarded-For": {address}} }

	used := s.ticket("peer-1", "X-Forwarded-For", "100.64.0.7")
	socket, _, err := s.dial("peer-1", "")
	if err == nil {
		_ = socket.CloseNow()
		t.Fatal("the relay opened a session without a ticket")
	}
	refused("a made-up ticket", "peer-1", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", from("100.64.0.7"))
	refused("another target", "peer-2", s.ticket("peer-1", "X-Forwarded-For", "100.64.0.7"), from("100.64.0.7"))
	refused("another address", "peer-1", s.ticket("peer-1", "X-Forwarded-For", "100.64.0.7"), from("100.64.0.8"))
	refused("a forged first hop", "peer-1", s.ticket("peer-1", "X-Forwarded-For", "100.64.0.7"), from("100.64.0.7, 100.64.0.8"))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := "ws" + strings.TrimPrefix(s.server.URL, "http") + "/api/v1/relay?target=peer-1&ticket=" + used
	live, _, err := dialRelay(ctx, address, &websocket.DialOptions{HTTPHeader: from("100.64.0.7")})
	if err != nil {
		t.Fatalf("the right ticket from the right address: %v", err)
	}
	defer live.CloseNow()
	refused("the same ticket again", "peer-1", used, from("100.64.0.7"))
	sessions := s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })
	if sessions[0].ClientAddress != "100.64.0.7" {
		t.Errorf("the access service was told the address %q, want the one the trusted proxy forwarded", sessions[0].ClientAddress)
	}
	if strings.Contains(s.logs.String(), used) {
		t.Error("a ticket was logged")
	}
}

func TestAnExpiredTicketIsRefused(t *testing.T) {
	var box ticketBox
	now := time.Now()
	value, ok := box.issue(ticket{target: Target{ID: "a"}}, now)
	if !ok {
		t.Fatal("no ticket")
	}
	if _, ok := box.redeem(value, now.Add(ticketFor+time.Second)); ok {
		t.Error("a ticket was redeemed after its time")
	}
	if _, ok := box.redeem(value, now); ok {
		t.Error("a ticket was redeemed twice")
	}
	someone := func(i int) ticket {
		return ticket{person: accessapi.Person{Email: fmt.Sprintf("user-%d@example.test", i), ClientAddress: "100.64.0.7"}}
	}
	for i := range maxTickets {
		if _, ok := box.issue(someone(i), now); !ok {
			t.Fatal("the box filled early")
		}
	}
	if _, ok := box.issue(someone(maxTickets), now); ok {
		t.Error("the box took more tickets than its limit")
	}
	if _, ok := box.issue(someone(maxTickets), now.Add(ticketFor+time.Second)); !ok {
		t.Error("expired tickets were not cleared")
	}
}

func TestOnePersonCannotUseUpEveryonesTickets(t *testing.T) {
	var box ticketBox
	now := time.Now()
	greedy := ticket{person: accessapi.Person{Email: "eve@example.test", ClientAddress: "100.64.0.9"}}
	var values []string
	for range 3 * maxTickets {
		value, ok := box.issue(greedy, now)
		if !ok {
			t.Fatal("the person's own request was refused instead of replacing their oldest ticket")
		}
		values = append(values, value)
	}
	if len(box.waiting) != maxTicketsEach {
		t.Fatalf("%d tickets wait for one person, want at most %d", len(box.waiting), maxTicketsEach)
	}
	other, ok := box.issue(ticket{person: accessapi.Person{Email: testUser, ClientAddress: "100.64.0.7"}}, now)
	if !ok {
		t.Fatal("someone else got no ticket")
	}
	if _, ok := box.redeem(other, now); !ok {
		t.Error("someone else's ticket does not work")
	}
	if _, ok := box.redeem(values[len(values)-maxTicketsEach-1], now); ok {
		t.Error("a replaced ticket still works")
	}
	for _, value := range values[len(values)-maxTicketsEach:] {
		if _, ok := box.redeem(value, now); !ok {
			t.Error("one of the person's newest tickets does not work")
		}
	}
	// The same person from another device is counted on their own.
	elsewhere := ticket{person: accessapi.Person{Email: "eve@example.test", ClientAddress: "100.64.0.10"}}
	if _, ok := box.issue(elsewhere, now); !ok || len(box.waiting) != 1 {
		t.Errorf("waiting = %d", len(box.waiting))
	}
}

// meddling stands between the relay and the access service and changes what the relay hears.
type meddling struct {
	Directory
	heartbeats atomic.Int64
	// loseOpen makes the answer to Open get lost after the access service has recorded the session.
	loseOpen bool
}

func (m *meddling) Open(ctx context.Context, session accessapi.Session, dialled string) error {
	err := m.Directory.Open(ctx, session, dialled)
	if m.loseOpen && err == nil {
		return fmt.Errorf("%w: the answer was lost", accessapi.ErrUnavailable)
	}
	return err
}

// Heartbeat passes the report on and answers as the access service does with {"disconnect": null}, or with the field missing.
func (m *meddling) Heartbeat(ctx context.Context, instance string, open []string, closed []accessapi.Closed) ([]string, error) {
	_, err := m.Directory.Heartbeat(ctx, instance, open, closed)
	m.heartbeats.Add(1)
	return nil, err
}

func TestAHeartbeatAnswerWithoutAListCutsNothing(t *testing.T) {
	between := &meddling{}
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 20 * time.Millisecond, wrap: func(d Directory) Directory {
		between.Directory = d
		return between
	}})
	socket := s.open("peer-1")
	seen := between.heartbeats.Load()
	for deadline := time.Now().Add(5 * time.Second); between.heartbeats.Load() < seen+3 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := socket.Write(ctx, websocket.MessageBinary, []byte("still\n")); err != nil {
		t.Fatalf("the session was cut by an answer that listed nothing: %v", err)
	}
	if _, reply, err := socket.Read(ctx); err != nil || string(reply) != "echo:still\n" {
		t.Fatalf("the session was cut by an answer that listed nothing: %q, %v", reply, err)
	}
	if s.relay.book.cut(nil, closeAccessEnded, "", accessapi.EndDisconnected)+s.relay.book.cut([]string{}, closeAccessEnded, "", accessapi.EndDisconnected) != 0 {
		t.Error("an empty list cut something")
	}
}

func TestASessionTheAccessServiceRecordedButTheRelayDroppedIsReportedEnded(t *testing.T) {
	between := &meddling{loseOpen: true}
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 20 * time.Millisecond, wrap: func(d Directory) Directory {
		between.Directory = d
		return between
	}})
	socket, _, err := s.dial("peer-1", s.ticket("peer-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if code := closeCode(t, socket); code != closeAccessUnknown {
		t.Errorf("close code = %d, want %d", code, closeAccessUnknown)
	}
	last := s.recorded(ended)[0]
	if last.EndReason != "ERROR" || last.BytesToBrowser != 0 {
		t.Errorf("the access service's record of the session the relay never carried: %+v", last)
	}
}

func TestBadTokensAreNotLoggedAtTheUsualLevel(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	for range 3 {
		if status, _ := s.request(http.MethodGet, targetsPath, "abc.def.ghi", ""); status != http.StatusUnauthorized {
			t.Fatalf("status = %d", status)
		}
	}
	if strings.Contains(s.logs.String(), "sign-in refused") {
		t.Errorf("anyone can fill the log with bad tokens:\n%s", s.logs)
	}
}

func TestTheAccessServicesRefusalReachesThePage(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.accessService.Revoke("peer-1", true)
	status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"peer-1"}`)
	if status != http.StatusForbidden || body["code"] != "access_refused" || body["reason"] != "NOT_REACHABLE" {
		t.Errorf("%d %v", status, body)
	}
	status, body = s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"somebodys-laptop"}`)
	if status != http.StatusForbidden || body["reason"] != "NOT_A_SERVER" {
		t.Errorf("%d %v", status, body)
	}
	s.accessServiceDown.Store(true)
	status, body = s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"peer-2"}`)
	if status != http.StatusServiceUnavailable || body["code"] != "access_unavailable" {
		t.Errorf("%d %v", status, body)
	}
}

func TestTheAccessServiceCutsASession(t *testing.T) {
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 30 * time.Millisecond})
	cut := s.open("peer-1")
	s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })
	if s.accessService.CutAll() != 1 {
		t.Fatal("the access service had no open session to cut")
	}
	if code := closeCode(t, cut); code != closeAccessEnded {
		t.Errorf("close code = %d, want %d", code, closeAccessEnded)
	}
	if last := s.recorded(ended)[0]; last.EndReason != "DISCONNECTED" {
		t.Errorf("recorded = %+v", last)
	}

	// Access taken away while a session runs: the access service lists it at the next heartbeat.
	revoked := s.open("peer-2")
	s.accessService.Revoke("peer-2", true)
	if code := closeCode(t, revoked); code != closeAccessEnded {
		t.Errorf("close code = %d, want %d", code, closeAccessEnded)
	}
}

func TestASessionTheAccessServiceWillNotRecordIsNotCarried(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	value := s.ticket("peer-1")
	s.accessService.Revoke("peer-1", true)
	socket, _, err := s.dial("peer-1", value)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kind, data, err := socket.Read(ctx)
	if websocket.CloseStatus(err) != closeAccessEnded {
		t.Errorf("read = %v %q %v; want close code %d before any byte of the server", kind, data, err, closeAccessEnded)
	}

	s.accessService.Revoke("peer-1", false)
	value = s.ticket("peer-1")
	s.accessServiceDown.Store(true)
	unknown, _, err := s.dial("peer-1", value)
	if err != nil {
		t.Fatal(err)
	}
	defer unknown.CloseNow()
	if _, _, err := unknown.Read(ctx); websocket.CloseStatus(err) != closeAccessUnknown {
		t.Errorf("while the access service is down: %v, want close code %d", err, closeAccessUnknown)
	}
	for deadline := time.Now().Add(2 * time.Second); s.relay.sessions.Load() != 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if len(s.accessService.Sessions()) != 0 || s.relay.sessions.Load() != 0 {
		t.Errorf("sessions recorded %d, slots held %d; want none", len(s.accessService.Sessions()), s.relay.sessions.Load())
	}
}

func TestSessionsEndWhenTheAccessServiceStaysSilent(t *testing.T) {
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 20 * time.Millisecond, silenceLimit: 150 * time.Millisecond})
	socket := s.open("peer-1")
	s.accessServiceDown.Store(true)
	started := time.Now()
	if code := closeCode(t, socket); code != closeAccessUnknown {
		t.Errorf("close code = %d, want %d", code, closeAccessUnknown)
	}
	if waited := time.Since(started); waited < 100*time.Millisecond {
		t.Errorf("the session was ended after %v: one failed heartbeat must not end it", waited)
	}
	s.accessServiceDown.Store(false)
	if last := s.recorded(ended)[0]; last.EndReason != "ERROR" {
		t.Errorf("once the access service is back the end is reported: %+v", last)
	}
}

func TestStoppingTheRelayEndsAndReportsItsSessions(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	socket := s.open("peer-1")
	code := make(chan websocket.StatusCode, 1)
	go func() { code <- closeCode(t, socket) }()
	s.shutdown()
	if got := <-code; got != websocket.StatusGoingAway {
		t.Errorf("close code = %d, want going away", got)
	}
	if last := s.accessService.Sessions()[0]; last.State != "ENDED" || last.EndReason != "RELAY_SHUTDOWN" {
		t.Errorf("recorded = %+v", last)
	}
}

func TestTheServerClosingIsReportedAsSuch(t *testing.T) {
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 30 * time.Millisecond})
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
	s.relay.dial = func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	}
	socket, _, err := s.dial("peer-1", s.ticket("peer-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if code := closeCode(t, socket); code != closeTargetClosed {
		t.Errorf("close code = %d", code)
	}
	if last := s.recorded(ended)[0]; last.EndReason != "SERVER_CLOSED" || last.BytesToBrowser != int64(len(serverHello("bye"))) {
		t.Errorf("recorded = %+v", last)
	}
}

func TestSignInWithoutADirectoryUsesTheConfiguredTargets(t *testing.T) {
	s := newSignedIn(t, signedInOptions{withoutDirectory: true})
	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	listed, _ := body["targets"].([]any)
	if status != http.StatusOK || len(listed) != 1 {
		t.Fatalf("%d %v", status, body)
	}
	if status, _ := s.request(http.MethodGet, targetsPath, "", ""); status != http.StatusUnauthorized {
		t.Errorf("the list without a sign-in: %d", status)
	}
	if status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"nope"}`); status != http.StatusNotFound || body["code"] != "unknown_target" {
		t.Errorf("an unknown target: %d %v", status, body)
	}
	socket := s.open("box")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	if !strings.Contains(s.logs.String(), "user="+testUser) {
		t.Errorf("without a directory the log is the record of who connected:\n%s", s.logs)
	}
	if strings.Contains(s.logs.String(), "eyJ") {
		t.Errorf("a token was logged:\n%s", s.logs)
	}
	// The old way in, a target name without a ticket, is closed.
	if _, response, err := dialRelay(context.Background(), "ws"+strings.TrimPrefix(s.server.URL, "http")+"/api/v1/relay?target=box", nil); err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Errorf("a session without a ticket: %v", err)
	}
}

func TestBrokenSettingsRefuseEverything(t *testing.T) {
	relay := NewRelay(newTestLogger(), []Target{{Name: "box", Host: "100.64.0.10"}}, 4, nil)
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay, Access: &Access{Broken: true}}))
	defer server.Close()
	for name, request := range map[string]func() (*http.Response, error){
		"targets": func() (*http.Response, error) { return http.Get(server.URL + targetsPath) },
		"probe":   func() (*http.Response, error) { return http.Get(server.URL + "/api/v1/relay?target=box") },
		"ticket": func() (*http.Response, error) {
			return http.Post(server.URL+ticketsPath, "application/json", strings.NewReader(`{"target":"box"}`))
		},
	} {
		response, err := request()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), `"code":"misconfigured"`) {
			t.Errorf("%s: %d %s", name, response.StatusCode, body)
		}
	}
	_, response, err := dialRelay(context.Background(), "ws"+strings.TrimPrefix(server.URL, "http")+"/api/v1/relay?target=box", nil)
	if err == nil || response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a session with broken settings: %v", err)
	}
	if response, err := http.Get(server.URL + "/health"); err != nil || response.StatusCode != http.StatusOK {
		t.Errorf("health must stay up: %v", err)
	}
}

func TestWithoutSignInThereAreNoTickets(t *testing.T) {
	server := relayServer(t, echoServer(t).Addr().String(), 4)
	response, err := http.Post(server.URL+ticketsPath, "application/json", strings.NewReader(`{"target":"box"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", response.StatusCode)
	}
}

func TestTheScriptPolicyAdmitsOnlyTheIssuerAndVault(t *testing.T) {
	plain := get(t, newTestRouter(Deps{}), "/").Header().Get("Content-Security-Policy")
	if !strings.Contains(plain, "connect-src 'self'; worker-src") {
		t.Errorf("without sign-in the policy must be what it was: %s", plain)
	}
	if broken := get(t, newTestRouter(Deps{Access: &Access{Broken: true}}), "/").Header().Get("Content-Security-Policy"); broken != plain {
		t.Errorf("broken settings changed the policy: %s", broken)
	}
	s := newSignedIn(t, signedInOptions{})
	response, err := http.Get(s.server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	policy := response.Header.Get("Content-Security-Policy")
	want := "connect-src 'self' " + s.issuer.URL + " https://vault.example; worker-src"
	if !strings.Contains(policy, want) {
		t.Errorf("policy = %s\nwant it to contain %s", policy, want)
	}
}

func TestClientAddress(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("::1/128")}
	for name, c := range map[string]struct {
		remote    string
		forwarded []string
		want      string
	}{
		"direct":                        {"100.64.0.7:5000", nil, "100.64.0.7"},
		"direct, header ignored":        {"100.64.0.7:5000", []string{"1.2.3.4"}, "100.64.0.7"},
		"through the proxy":             {"10.42.0.9:5000", []string{"100.64.0.7"}, "100.64.0.7"},
		"client-supplied first hop":     {"10.42.0.9:5000", []string{"1.2.3.4, 100.64.0.7"}, "100.64.0.7"},
		"two header lines":              {"10.42.0.9:5000", []string{"1.2.3.4", "100.64.0.7"}, "100.64.0.7"},
		"proxy without the header":      {"10.42.0.9:5000", nil, "10.42.0.9"},
		"proxy with a broken header":    {"10.42.0.9:5000", []string{"100.64.0.7, unknown"}, "10.42.0.9"},
		"IPv6":                          {"[::1]:5000", []string{"fd00::7"}, "fd00::7"},
		"IPv4 written as IPv6":          {"[::ffff:100.64.0.7]:5000", nil, "100.64.0.7"},
		"a person in the proxies' net":  {"10.42.0.9:5000", []string{"10.42.7.7"}, "10.42.7.7"},
		"forged hop, person in the net": {"10.42.0.9:5000", []string{"1.2.3.4, 10.42.7.7"}, "10.42.7.7"},
		"two proxies: the inner's view": {"10.42.0.9:5000", []string{"100.64.0.7, 10.42.3.3"}, "10.42.3.3"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.remote
		for _, value := range c.forwarded {
			req.Header.Add("X-Forwarded-For", value)
		}
		if got := clientAddress(req, trusted); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestSessionIDsAreUUIDs(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		id, err := newSessionID()
		if err != nil || len(id) != 36 || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) || seen[id] {
			t.Fatalf("id = %q, %v", id, err)
		}
		seen[id] = true
	}
}

// failingDirectory answers every heartbeat with an error and counts them.
type failingDirectory struct {
	Directory
	beats atomic.Int64
}

func (d *failingDirectory) Heartbeat(context.Context, string, []string, []accessapi.Closed) ([]string, error) {
	d.beats.Add(1)
	return nil, errors.New("down")
}

func TestHeartbeatsCarryAtMostFiveHundredSessions(t *testing.T) {
	var sizes []int
	relay := NewRelay(newTestLogger(), nil, 0, nil)
	relay.access = &Access{Instance: "relay-test", Directory: countingDirectory(func(open []string, closed []accessapi.Closed) {
		sizes = append(sizes, len(open), len(closed))
	})}
	open := make([]string, 1100)
	closed := make([]accessapi.Closed, 600)
	for i := range closed {
		relay.book.unreported = append(relay.book.unreported, closed[i])
	}
	if err := relay.report(context.Background(), open, closed); err != nil {
		t.Fatal(err)
	}
	want := []int{500, 500, 500, 100, 100, 0}
	if len(sizes) != len(want) {
		t.Fatalf("heartbeat sizes = %v, want %v", sizes, want)
	}
	for i := range want {
		if sizes[i] != want[i] {
			t.Fatalf("heartbeat sizes = %v, want %v", sizes, want)
		}
	}
	if len(relay.book.unreported) != 0 {
		t.Errorf("%d ended sessions still unreported", len(relay.book.unreported))
	}

	down := &failingDirectory{}
	relay.access.Directory = down
	relay.book.unreported = closed[:3]
	relay.heartbeat(context.Background())
	if down.beats.Load() != 1 || len(relay.book.unreported) != 3 {
		t.Errorf("after a failed heartbeat: %d calls, %d unreported; want the ended sessions kept for the next one", down.beats.Load(), len(relay.book.unreported))
	}
}

type countingDirectory func(open []string, closed []accessapi.Closed)

func (countingDirectory) Targets(context.Context, accessapi.Person) ([]accessapi.Target, error) {
	return nil, nil
}
func (countingDirectory) Authorize(context.Context, accessapi.Person, string) (accessapi.Target, error) {
	return accessapi.Target{}, nil
}
func (countingDirectory) Open(context.Context, accessapi.Session, string) error { return nil }
func (c countingDirectory) Heartbeat(_ context.Context, _ string, open []string, closed []accessapi.Closed) ([]string, error) {
	c(open, closed)
	return nil, nil
}

// TestPageConfigNamesTheKeychain: where a keychain would be is handed to the page with the other Vault settings, and
// left out when there is none; either way the page may talk to the same origins as before, Vault's among them.
func TestPageConfigNamesTheKeychain(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	policy := func() string {
		response, err := http.Get(s.server.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.Header.Get("Content-Security-Policy")
	}
	_, body := s.request(http.MethodGet, "/api/v1/config", "", "")
	certificates, _ := body["certificates"].(map[string]any)
	if _, has := certificates["keychainMount"]; has || certificates["keychainPrefix"] != nil {
		t.Errorf("without keychain settings the page is told of one: %v", certificates)
	}
	before := policy()

	s.access.Page.Certificates.KeychainMount, s.access.Page.Certificates.KeychainPrefix = "secret", "shellsetu"
	_, body = s.request(http.MethodGet, "/api/v1/config", "", "")
	certificates, _ = body["certificates"].(map[string]any)
	if certificates["keychainMount"] != "secret" || certificates["keychainPrefix"] != "shellsetu" {
		t.Errorf("certificates = %v", certificates)
	}
	if after := policy(); after != before || !strings.Contains(after, " https://vault.example;") {
		t.Errorf("the keychain changed the policy:\n%s\n%s", before, after)
	}
}
