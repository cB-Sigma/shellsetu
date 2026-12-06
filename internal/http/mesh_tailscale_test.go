package httpapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/logcontract"
	"github.com/cb-sigma/shellsetu/internal/mesh"
)

const tailnetCapability = "example.test/cap/shellsetu"

// tailnetWorld is the fake tailscaled the relay tests ask: Ada's laptop is the test client's address (127.0.0.1); the
// fake access service's peer-1 (100.64.0.10) is granted by its address and peer-2 (.11) by its tag; peer-3 (.12) is a node no
// grant names.
func tailnetWorld() *devauth.Tailscale {
	return &devauth.Tailscale{
		Capability: tailnetCapability,
		Nodes: []devauth.TailscaleNode{
			{ID: 1, StableID: "n-ada", Addresses: []string{"127.0.0.1"}, UserID: 10, Login: testUser, Targets: [][]string{{"100.64.0.10"}, {"tag:web"}}},
			{ID: 2, StableID: "n-1", Addresses: []string{"100.64.0.10"}, UserID: 99, Tags: []string{"tag:db"}},
			{ID: 3, StableID: "n-2", Addresses: []string{"100.64.0.11"}, UserID: 99, Tags: []string{"tag:web"}},
			{ID: 4, StableID: "n-3", Addresses: []string{"100.64.0.12"}, UserID: 99, Tags: []string{"tag:log"}},
		},
	}
}

// newTailscaleGate is the real Tailscale gate in front of fake, which it reads over a unix socket.
func newTailscaleGate(t *testing.T, fake *devauth.Tailscale) mesh.Gate {
	t.Helper()
	dir, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := fake.ListenUnix(filepath.Join(dir, "tailscaled.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	gate, err := mesh.NewTailscale(mesh.TailscaleOptions{Socket: listener.Addr().(*net.UnixAddr).Name, Capability: tailnetCapability})
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func TestTailscaleNarrowsTheListAndTheTickets(t *testing.T) {
	world := tailnetWorld()
	s := newSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world)})
	if status, ids, body := s.listed(s.issuer.UserToken()); status != http.StatusOK || strings.Join(ids, ",") != "peer-1,peer-2" {
		t.Errorf("%d %v %v; want the two servers the grant names", status, ids, body)
	}
	// A server no grant names is not shown: refused as the access service refuses an ID it does not know.
	if status, body := s.ticketAnswer("peer-3"); !refusedWith(status, body, "NOT_A_SERVER") {
		t.Errorf("a server no grant names: %d %v", status, body)
	}
	if !strings.Contains(s.logs.String(), `msg="relay refused" reason=listed_hidden target=db-1`) {
		t.Errorf("the refusal's line:\n%s", s.logs)
	}
	socket := s.open("peer-2")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	if status, _, body := s.listed(s.issuer.Sign(withClaim(s.issuer.Claims(testUser, s.issuer.ClientID, time.Hour), "email", "bob@example.test"))); !refusedWith(status, body, "IDENTITY_MISMATCH") {
		t.Errorf("someone else signed in on Ada's laptop: %d %v", status, body)
	}
	world.Nodes[0].Addresses = []string{"100.64.0.99"}
	if status, body := s.ticketAnswer("peer-1"); !refusedWith(status, body, "DEVICE_UNKNOWN") {
		t.Errorf("a device the tailnet does not know: %d %v", status, body)
	}
}

func TestWhileTailscaledCannotBeAskedNothingOpens(t *testing.T) {
	world := tailnetWorld()
	s := newSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world)})
	world.SetStatus(http.StatusForbidden)
	if status, _, body := s.listed(s.issuer.UserToken()); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("the list: %d %v; never an empty list", status, body)
	}
	if status, body := s.ticketAnswer("peer-1"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("a ticket: %d %v", status, body)
	}
	if !strings.Contains(s.logs.String(), `msg="mesh unreachable" provider=tailscale`) {
		t.Errorf("the line:\n%s", s.logs)
	}
}

// TestTailscaleCutsOnlyTheRevokedSession: a grant taken away ends that session (4004); the other one stays.
func TestTailscaleCutsOnlyTheRevokedSession(t *testing.T) {
	world := tailnetWorld()
	s := newSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world), meshRecheck: 50 * time.Millisecond, meshSilence: time.Hour, infoOnly: true, heartbeatEvery: 50 * time.Millisecond})
	kept := s.open("peer-2")
	cut := s.open("peer-1")
	world.Revoke("100.64.0.10", true)
	if code := closeCode(t, cut); code != closeAccessEnded {
		t.Errorf("close code %d, want 4004", code)
	}
	if err := kept.Write(context.Background(), websocket.MessageBinary, []byte("still here")); err != nil {
		t.Errorf("the other session was cut too: %v", err)
	}
	waitFor(t, s.logs, `msg="relay sessions cut by the mesh" provider=tailscale sessions=1`)
}

func TestTailscaleLogLinesMatchDocsLOGS(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	world := tailnetWorld()
	s := newSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world), meshRecheck: 50 * time.Millisecond, meshSilence: 200 * time.Millisecond})
	logs := jsonLogs(s.relay)
	socket := s.open("peer-1")
	world.Revoke("100.64.0.10", true)
	closeCode(t, socket)
	waitFor(t, logs, "relay sessions cut by the mesh")
	_, _ = s.ticketAnswer("peer-1")
	socket = s.open("peer-2")
	world.SetStatus(http.StatusBadGateway)
	closeCode(t, socket)
	waitFor(t, logs, "the mesh has not answered")
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs.String(), seen) {
		t.Error(problem)
	}
	for _, missing := range doc.Missing(seen, "relay sessions cut by the mesh", "relay sessions ended: the mesh has not answered") {
		t.Errorf("no scenario produced %s", missing)
	}
}

// dialFrom opens target with ticket as a browser at from would, through the trusted proxy (the test client).
func (s *signedIn) dialFrom(target, ticket, from string) *websocket.Conn {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := "ws" + strings.TrimPrefix(s.server.URL, "http") + "/api/v1/relay?target=" + target + "&ticket=" + ticket
	socket, _, err := dialRelay(ctx, address, &websocket.DialOptions{HTTPHeader: http.Header{"X-Forwarded-For": {from}}})
	if err != nil {
		s.t.Fatalf("open %s from %s: %v", target, from, err)
	}
	s.t.Cleanup(func() { _ = socket.CloseNow() })
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		s.t.Fatalf("greeting = %q, %v", greeting, err)
	}
	return socket
}

// TestTailscaleOneUnansweredSessionLeavesTheOthersConfirmed: Ada's and Bob's devices each have a session on the same
// server; then Bob's grant becomes unusable (a "ports" field). Bob's session is left unanswered and ends after the
// silence limit (4005); Ada's goes on being confirmed and stays open well past it.
func TestTailscaleOneUnansweredSessionLeavesTheOthersConfirmed(t *testing.T) {
	world := &devauth.Tailscale{
		Capability: tailnetCapability,
		Nodes: []devauth.TailscaleNode{
			{ID: 1, StableID: "n-ada", Addresses: []string{"100.64.1.2"}, UserID: 10, Login: testUser, Targets: [][]string{{"100.64.0.10"}}},
			{ID: 2, StableID: "n-bob", Addresses: []string{"100.64.1.3"}, UserID: 11, Login: "bob@example.test", Targets: [][]string{{"100.64.0.10"}}},
			{ID: 3, StableID: "n-1", Addresses: []string{"100.64.0.10"}, UserID: 99, Tags: []string{"tag:db"}},
		},
	}
	// Two devices from one test client: it stands in for a proxy, by X-Forwarded-For. (The configuration refuses a
	// loopback proxy with the Tailscale check on; the relay itself is given one directly here.)
	s := newSignedIn(t, signedInOptions{
		gate: newTailscaleGate(t, world), trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		meshRecheck: 50 * time.Millisecond, meshSilence: 400 * time.Millisecond, infoOnly: true, heartbeatEvery: 50 * time.Millisecond,
	})
	ada := s.dialFrom("peer-1", s.ticket("peer-1", "X-Forwarded-For", "100.64.1.2"), "100.64.1.2")
	bobToken := s.issuer.Sign(withClaim(s.issuer.Claims(testUser, s.issuer.ClientID, time.Hour), "email", "bob@example.test"))
	status, body := s.request(http.MethodPost, ticketsPath, bobToken, `{"target":"peer-1"}`, "X-Forwarded-For", "100.64.1.3")
	bobTicket, _ := body["ticket"].(string)
	if status != http.StatusOK || bobTicket == "" {
		t.Fatalf("Bob's ticket: %d %v", status, body)
	}
	bob := s.dialFrom("peer-1", bobTicket, "100.64.1.3")
	world.SetRaw("n-bob", json.RawMessage(`{"targets":["100.64.0.10"],"ports":[22]}`))
	started := time.Now()
	if code := closeCode(t, bob); code != closeAccessUnknown {
		t.Errorf("Bob's session: close code %d, want 4005", code)
	}
	if waited := time.Since(started); waited < 300*time.Millisecond {
		t.Errorf("Bob's session ended after %v, before the silence limit", waited)
	}
	time.Sleep(300 * time.Millisecond)
	if err := ada.Write(context.Background(), websocket.MessageBinary, []byte("still here")); err != nil {
		t.Errorf("Ada's session ended with Bob's: %v", err)
	}
	if !strings.Contains(s.logs.String(), "n-bob") {
		t.Errorf("no line names Bob's node:\n%s", s.logs)
	}
}

// TestTailscaleNotRunningCutsNobody: tailscaled losing its network map (here: logged out) is no answer: nothing new
// opens (503), and the running session is not cut as refused (4004) but ends at the silence limit (4005).
func TestTailscaleNotRunningCutsNobody(t *testing.T) {
	world := tailnetWorld()
	s := newSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world), meshRecheck: 50 * time.Millisecond, meshSilence: 300 * time.Millisecond, infoOnly: true})
	socket := s.open("peer-1")
	world.SetBackendState("NeedsLogin")
	if status, body := s.ticketAnswer("peer-2"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("a ticket: %d %v", status, body)
	}
	if code := closeCode(t, socket); code != closeAccessUnknown {
		t.Errorf("close code %d, want 4005 (never 4004: no refusal was given)", code)
	}
	waitFor(t, s.logs, `is not running (state \"NeedsLogin\")`)
}
