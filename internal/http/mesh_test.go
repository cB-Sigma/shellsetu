package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/logcontract"
	"github.com/cb-sigma/shellsetu/internal/mesh"
)

const (
	meshToken  = "nbp_relay-test-token-0123456789"
	meshGroup  = "servers"
	meshDevice = "peer-ada"
)

// meshWorld is the fake NetBird the relay tests ask: Ada's device is the test client's address (127.0.0.1); the
// fake access service's peer-1 (100.64.0.10, also SSH_TARGETS' "box") and peer-2 (.11) are servers she may reach, peer-3
// (.12) is a server she may not; .20 is a server she may reach that nobody lists (a personal address), .21 one she
// may not; Bob's laptop is .30.
func meshWorld() *devauth.NetBird {
	servers := []string{meshGroup}
	return &devauth.NetBird{
		Token: meshToken,
		Users: []devauth.NetBirdUser{{ID: "u-ada", Email: testUser}, {ID: "u-bob", Email: "bob@example.test"}},
		Peers: []devauth.NetBirdPeer{
			{ID: meshDevice, IP: "127.0.0.1", UserID: "u-ada"},
			{ID: "nb-1", IP: "100.64.0.10", Groups: servers},
			{ID: "nb-2", IP: "100.64.0.11", Groups: servers},
			{ID: "nb-3", IP: "100.64.0.12", Groups: servers},
			{ID: "nb-20", IP: "100.64.0.20", Groups: servers},
			{ID: "nb-21", IP: "100.64.0.21", Groups: servers},
			{ID: "nb-bob", IP: "100.64.0.30", UserID: "u-bob"},
		},
		Reach: map[string][]string{meshDevice: {"nb-1", "nb-2", "nb-20", "nb-bob"}},
	}
}

// newTestGate is the real NetBird gate in front of fake, which it reads over HTTP, on the clock now.
func newTestGate(t *testing.T, fake *devauth.NetBird, now func() time.Time) mesh.Gate {
	t.Helper()
	server := httptest.NewServer(fake.Handler())
	t.Cleanup(server.Close)
	gate, err := mesh.NewNetBird(mesh.NetBirdOptions{
		APIURL: server.URL, Token: func() string { return meshToken }, ServerGroups: []string{meshGroup}, RatePerMinute: 1000,
		// The host list's answers a second old at most, as MESH_CACHE_TTL keeps them (a ticket reads it too); meshLater
		// moves past them.
		CacheTTL: time.Second,
		Logger:   newTestLogger(), Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func TestTheMeshNarrowsTheAccessServicesList(t *testing.T) {
	s := newSignedIn(t, signedInOptions{mesh: meshWorld()})
	status, ids, body := s.listed(s.issuer.UserToken())
	if status != http.StatusOK || strings.Join(ids, ",") != "peer-1,peer-2" {
		t.Errorf("%d %v %v; want the two servers NetBird lets the device reach", status, ids, body)
	}
	// One the access service allows and NetBird hides is refused as an ID the access service does not know.
	if status, body := s.ticketAnswer("peer-3"); !refusedWith(status, body, "NOT_A_SERVER") {
		t.Errorf("a server the access service allows and NetBird does not: %d %v", status, body)
	}
	if !strings.Contains(s.logs.String(), `msg="relay refused" reason=listed_hidden target=db-1 user=`+testUser) {
		t.Errorf("the refusal's line:\n%s", s.logs)
	}
	socket := s.open("peer-1")
	_ = socket.Close(websocket.StatusNormalClosure, "")
}

func TestTheMeshNarrowsSSHTargets(t *testing.T) {
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true})
	if _, ids, _ := s.listed(s.issuer.UserToken()); strings.Join(ids, ",") != "box" {
		t.Errorf("listed %v", ids)
	}
	socket := s.open("box")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	world.Revoke(meshDevice, "nb-1", true)
	s.meshLater()
	// No longer shown, so no longer known (hidden_test.go, TestAShownServerTheGateRefusesSaysWhy).
	if status, body := s.ticketAnswer("box"); status != http.StatusNotFound || body["code"] != codeUnknownTarget {
		t.Errorf("after NetBird took the reach away: %d %v", status, body)
	}
	if status, ids, body := s.listed(s.issuer.UserToken()); status != http.StatusOK || len(ids) != 0 {
		t.Errorf("the list after: %d %v %v", status, ids, body)
	}
}

func TestTheMeshComparesTheVerifiedIdentity(t *testing.T) {
	s := newSignedIn(t, signedInOptions{mesh: meshWorld()})
	claims := s.issuer.Claims(testUser, s.issuer.ClientID, time.Hour)
	for _, c := range []struct {
		name     string
		identity map[string]any
	}{
		{"someone else's address", map[string]any{"email": "bob@example.test", "email_verified": true}},
		{"an unverified address", map[string]any{"email": testUser, "email_verified": false}},
		{"no address", map[string]any{}},
		{"a look-alike address", map[string]any{"email": "\u0430da@example.test", "email_verified": true}},
		{"the address with a +tag", map[string]any{"email": "ada+x@example.test", "email_verified": true}},
	} {
		delete(claims, "email")
		delete(claims, "email_verified")
		for key, value := range c.identity {
			claims[key] = value
		}
		token := s.issuer.Sign(claims)
		if status, _, body := s.listed(token); !refusedWith(status, body, "IDENTITY_MISMATCH") {
			t.Errorf("%s: the list: %d %v", c.name, status, body)
		}
		if status, body := s.request(http.MethodPost, ticketsPath, token, `{"target":"peer-1"}`); !refusedWith(status, body, "IDENTITY_MISMATCH") {
			t.Errorf("%s: a ticket: %d %v", c.name, status, body)
		}
	}
	claims["email"], claims["email_verified"] = strings.ToUpper(testUser), true
	if status, _, body := s.listed(s.issuer.Sign(claims)); status != http.StatusOK {
		t.Errorf("only the letter case differs: %d %v", status, body)
	}
}

func TestADeviceNetBirdDoesNotKnowGetsNothing(t *testing.T) {
	world := meshWorld()
	world.Peers[0].IP = "100.64.0.99"
	s := newSignedIn(t, signedInOptions{mesh: world})
	if status, _, body := s.listed(s.issuer.UserToken()); !refusedWith(status, body, "DEVICE_UNKNOWN") {
		t.Errorf("the list: %d %v", status, body)
	}
	if status, body := s.ticketAnswer("peer-1"); !refusedWith(status, body, "DEVICE_UNKNOWN") {
		t.Errorf("a ticket: %d %v", status, body)
	}
}

func TestWhileNetBirdCannotBeAskedNothingOpens(t *testing.T) {
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world})
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusUnauthorized} {
		world.SetStatus(code)
		if status, _, body := s.listed(s.issuer.UserToken()); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
			t.Errorf("%d: the list: %d %v; never an empty list", code, status, body)
		}
		if status, body := s.ticketAnswer("peer-1"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
			t.Errorf("%d: a ticket: %d %v", code, status, body)
		}
	}
	if !strings.Contains(s.logs.String(), `msg="mesh unreachable" provider=netbird`) {
		t.Errorf("the line:\n%s", s.logs)
	}
}

// TestTheMeshIsAskedAgainAsTheSessionOpens: a ticket NetBird allowed is not enough when NetBird no longer does by the
// time the WebSocket opens: the session is closed with 4004 before a byte is copied, and never recorded.
func TestTheMeshIsAskedAgainAsTheSessionOpens(t *testing.T) {
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	ticket := s.ticket("peer-1")
	world.Revoke(meshDevice, "nb-1", true)
	s.meshLater()
	socket, _, err := s.dial("peer-1", ticket)
	if err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, socket); code != closeAccessEnded {
		t.Errorf("close code %d, want 4004", code)
	}
	if dialled := dials.all(); len(dialled) != 0 {
		t.Errorf("port 22 was dialled for a session the mesh refused: %v", dialled)
	}
	if calls := s.accessService.Calls(); calls["sessions"] != 0 {
		t.Errorf("the access service was told of a session the mesh refused: %v", calls)
	}

	world.Revoke(meshDevice, "nb-1", false)
	s.meshLater()
	ticket = s.ticket("peer-1")
	world.SetStatus(http.StatusBadGateway)
	s.meshLater()
	socket, _, err = s.dial("peer-1", ticket)
	if err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, socket); code != closeAccessUnknown {
		t.Errorf("NetBird down as the session opens: close code %d, want 4005", code)
	}
}

func TestTheMeshCutsARunningSession(t *testing.T) {
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, meshRecheck: 50 * time.Millisecond, meshSilence: time.Hour, infoOnly: true, heartbeatEvery: 50 * time.Millisecond})
	kept := s.open("peer-2")
	cut := s.open("peer-1")
	world.Revoke(meshDevice, "nb-1", true)
	if code := closeCode(t, cut); code != closeAccessEnded {
		t.Errorf("close code %d, want 4004", code)
	}
	if err := kept.Write(context.Background(), websocket.MessageBinary, []byte("still here")); err != nil {
		t.Errorf("the other session was cut too: %v", err)
	}
	waitFor(t, s.logs, `msg="relay sessions cut by the mesh" provider=netbird sessions=1`)
	// The access service is told the session ended, as for any other.
	s.recorded(func(sessions []devauth.AccessServiceSession) bool {
		for _, session := range sessions {
			if session.TargetID == "peer-1" && session.State == "ENDED" {
				return session.EndReason == string(accessapi.EndDisconnected)
			}
		}
		return false
	})
}

func TestSessionsEndWhenTheMeshStaysSilent(t *testing.T) {
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, meshRecheck: 50 * time.Millisecond, meshSilence: 300 * time.Millisecond, infoOnly: true})
	socket := s.open("box")
	world.SetStatus(http.StatusServiceUnavailable)
	started := time.Now()
	if code := closeCode(t, socket); code != closeAccessUnknown {
		t.Errorf("close code %d, want 4005", code)
	}
	if waited := time.Since(started); waited < 250*time.Millisecond {
		t.Errorf("cut after %v, before the silence limit", waited)
	}
	waitFor(t, s.logs, `msg="relay sessions ended: the mesh has not answered" provider=netbird sessions=1 silent_for=`)
}

func TestSessionsOutlastAShortSilence(t *testing.T) {
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, meshRecheck: 50 * time.Millisecond, meshSilence: time.Hour, infoOnly: true})
	socket := s.open("box")
	world.SetStatus(http.StatusServiceUnavailable)
	waitFor(t, s.logs, `msg="mesh unreachable"`)
	world.SetStatus(0)
	time.Sleep(150 * time.Millisecond)
	if err := socket.Write(context.Background(), websocket.MessageBinary, []byte("x")); err != nil {
		t.Errorf("a session within the silence limit was cut: %v", err)
	}
}

func TestPersonalConnectionsPassTheMeshToo(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{mesh: meshWorld()}, testNetworks)
	if status, body := s.ticketAnswer("addr:100.64.0.20"); status != http.StatusOK {
		t.Errorf("a mesh server the device reaches: %d %v", status, body)
	}
	for address, reason := range map[string]string{"addr:100.64.0.21": "NOT_REACHABLE", "addr:192.0.2.10": "NOT_A_SERVER", "addr:100.64.0.30": "NOT_A_SERVER"} {
		if status, body := s.ticketAnswer(address); !refusedWith(status, body, reason) {
			t.Errorf("%s: %d %v; want %s", address, status, body, reason)
		}
	}
	// A listed server the host list shows still goes the listed way, as without a mesh; one the mesh hides is refused
	// as any other address the device may not reach (hidden_test.go).
	if status, body := s.ticketAnswer("addr:100.64.0.11"); status != http.StatusConflict || body["target"] != "peer-2" {
		t.Errorf("a listed server's address: %d %v", status, body)
	}
	if status, body := s.ticketAnswer("addr:100.64.0.12"); !refusedWith(status, body, "NOT_REACHABLE") {
		t.Errorf("a listed server the mesh hides: %d %v", status, body)
	}
}

// TestWithoutAMeshNothingIsAsked: the gate's absence leaves every decision as it was (the rest of the suite runs
// without one), and Run returns at once with neither a directory nor a mesh.
func TestWithoutAMeshNothingIsAsked(t *testing.T) {
	relay := NewRelay(newTestLogger(), nil, 0, nil)
	done := make(chan struct{})
	go func() {
		relay.Run(context.Background(), time.Second)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("Run waited without a directory or a mesh")
	}
	relay.access = &Access{Broken: true, Gate: newTestGate(t, meshWorld(), time.Now)}
	if relay.gate() != nil {
		t.Error("a broken configuration has no gate to ask: it refuses everything before")
	}
}

func TestTheMeshsLogLinesMatchDocsLOGS(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	world := meshWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, meshRecheck: 50 * time.Millisecond, meshSilence: 200 * time.Millisecond})
	logs := jsonLogs(s.relay)
	s.relay.personal = testNetworks
	_, _ = s.ticketAnswer("addr:100.64.0.21")
	_, _ = s.ticketAnswer("addr:100.64.0.12")
	_, _ = s.portTicket("peer-1", 22)
	socket := s.open("peer-1")
	world.Revoke(meshDevice, "nb-1", true)
	closeCode(t, socket)
	waitFor(t, logs, "relay sessions cut by the mesh")
	s.meshLater()
	_, _ = s.ticketAnswer("peer-1")
	_, _, _ = s.listed(s.issuer.Sign(withClaim(s.issuer.Claims(testUser, s.issuer.ClientID, time.Hour), "email", "bob@example.test")))
	socket = s.open("peer-2")
	world.SetStatus(http.StatusBadGateway)
	closeCode(t, socket)
	waitFor(t, logs, "the mesh has not answered")
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs.String(), seen) {
		t.Error(problem)
	}
	for _, missing := range doc.Missing(seen, "mesh refused", "mesh unreachable", "relay sessions cut by the mesh", "relay sessions ended: the mesh has not answered") {
		t.Errorf("no scenario produced %s", missing)
	}
	// A hidden server's address, an SSH_TARGETS entry on a chosen port and a hidden server's ID (peer-1 after the cut).
	if n := strings.Count(logs.String(), `"reason":"`+reasonListedHidden+`"`); n < 3 {
		t.Errorf("%d relay refused lines with reason=listed_hidden; want one per scenario:\n%s", n, logs)
	}
}

// TestOnePersonsLimitIsNoMeshAlert: a person past their own limit of the mesh's requests is refused (503), and the
// line says so at INFO, with who it was, not as "mesh unreachable", which is for the mesh itself.
func TestOnePersonsLimitIsNoMeshAlert(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	s := newSignedIn(t, signedInOptions{mesh: meshWorld()})
	logs := jsonLogs(s.relay)
	status, body := http.StatusOK, map[string]any{}
	// Each ticket asks anew (three requests), CheckReuse apart, while the limit gets back two and a half.
	for range 4 * mesh.PersonPerMinute {
		s.meshLater()
		if status, body = s.ticketAnswer("peer-1"); status != http.StatusOK {
			break
		}
	}
	if status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("past the person's limit: %d %v", status, body)
	}
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs.String(), seen) {
		t.Error(problem)
	}
	if missing := doc.Missing(seen, logMeshPersonal); len(missing) != 0 || strings.Contains(logs.String(), logMeshUnreachable) {
		t.Errorf("the lines:\n%s", logs)
	}
}

// meshLater moves the mesh gate's clock past mesh.CheckReuse: what a ticket or a session asks next is asked anew.
func (s *signedIn) meshLater() { s.meshAhead.Add(int64(mesh.CheckReuse)) }

func withClaim(claims map[string]any, name string, value any) map[string]any {
	claims[name] = value
	return claims
}

// The person the mesh is asked about is never told to the access service as more than before.
func TestTheIdentityIsNotSentToTheAccessService(t *testing.T) {
	body, _ := json.Marshal(accessapi.Person{Email: "a", ClientAddress: "b", Identity: "secret-identity"})
	if strings.Contains(string(body), "secret-identity") {
		t.Errorf("%s", body)
	}
}

// TestAnUntrustedProxyIsWarnedAboutOnce: X-Forwarded-For from an address TRUSTED_PROXIES does not name is not
// believed (the mesh is asked about the connection's own address) and is warned about once.
func TestAnUntrustedProxyIsWarnedAboutOnce(t *testing.T) {
	s := newSignedIn(t, signedInOptions{mesh: meshWorld()})
	for range 2 {
		if status, _, body := s.listed(s.issuer.UserToken()); status != http.StatusOK {
			t.Fatalf("%d %v", status, body)
		}
	}
	if strings.Contains(s.logs.String(), "TRUSTED_PROXIES does not name") {
		t.Errorf("warned without the header")
	}
	for range 2 {
		status, _ := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "", "X-Forwarded-For", "100.64.0.30")
		if status != http.StatusOK {
			t.Errorf("the header must change nothing: %d", status)
		}
	}
	if n := strings.Count(s.logs.String(), "TRUSTED_PROXIES does not name the proxy in front"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, s.logs)
	}
}
