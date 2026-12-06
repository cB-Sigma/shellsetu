package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/mesh"
)

// The answers fakeGate's Recheck gives for a session, by its target's ID (anything else: allowed).
const (
	recheckCut        = "cut"
	recheckUnanswered = "unanswered"
)

// fakeGate answers every question the same way and counts them; a gate that says yes to everything shows that the
// relay's own decision still stands in front of it. Its Recheck answers each session as verdicts says for its target.
type fakeGate struct {
	mu       sync.Mutex
	err      error
	asked    map[string]int
	extras   []mesh.Target
	verdicts map[string]string
	slow     time.Duration // how long a recheck round takes
}

func (g *fakeGate) count(what string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.asked == nil {
		g.asked = map[string]int{}
	}
	g.asked[what]++
}

// times is how often the gate was asked what.
func (g *fakeGate) times(what string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.asked[what]
}

func (g *fakeGate) Name() string { return "fake" }

// Filter returns what it was given plus extras: a gate that tries to add servers.
func (g *fakeGate) Filter(_ context.Context, _ accessapi.Person, ts []mesh.Target) ([]mesh.Target, error) {
	g.count("filter")
	if g.err != nil {
		return nil, g.err
	}
	return append(append([]mesh.Target{}, ts...), g.extras...), nil
}

func (g *fakeGate) Check(context.Context, accessapi.Person, mesh.Target) error {
	g.count("check")
	return g.err
}

func (g *fakeGate) CheckDevice(context.Context, accessapi.Person) error {
	g.count("device")
	return g.err
}

func (g *fakeGate) Recheck(_ context.Context, live []mesh.LiveRef) mesh.RecheckResult {
	g.count("recheck")
	time.Sleep(g.slow)
	g.mu.Lock()
	defer g.mu.Unlock()
	var result mesh.RecheckResult
	for _, ref := range live {
		switch g.verdicts[ref.Target.ID] {
		case recheckCut:
			result.Cut = append(result.Cut, ref.ID)
		case recheckUnanswered:
			result.Err = fmt.Errorf("%w: no answer for %s", mesh.ErrUnavailable, ref.Target.ID)
		default:
			result.Allowed = append(result.Allowed, ref.ID)
		}
	}
	return result
}

// TestAGateThatSaysYesGrantsNothingNew: the gate runs after the relay's own decision. A server the access service
// refuses, an ID nobody lists, an address outside the allowed networks stay refused whatever the gate answers, and
// the gate is asked at the ticket, again at the session's opening, and about the running session.
func TestAGateThatSaysYesGrantsNothingNew(t *testing.T) {
	gate := &fakeGate{}
	s, _ := personalSignedIn(t, signedInOptions{gate: gate, meshRecheck: 20 * time.Millisecond, meshSilence: time.Hour}, testNetworks)
	if status, body := s.ticketAnswer("unknown-peer"); status != http.StatusForbidden || body["reason"] != "NOT_A_SERVER" {
		t.Errorf("the access service's no: %d %v", status, body)
	}
	if status, body := s.ticketAnswer("addr:203.0.113.5"); status != http.StatusForbidden || body["code"] != codeAddressNotAllowed {
		t.Errorf("an address outside the networks: %d %v", status, body)
	}
	if gate.times("check") != 0 {
		t.Errorf("the gate was asked about something already refused: %v", gate.asked)
	}
	socket := s.open("peer-1")
	if gate.times("check") != 2 {
		t.Errorf("a session: the gate asked %d times, want twice (ticket and opening)", gate.times("check"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for gate.times("recheck") == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gate.times("recheck") == 0 {
		t.Error("the running session was never asked about again")
	}
	_ = socket.CloseNow()
}

// TestAGateCannotAddToTheList: whatever a gate returns, the list holds only servers the relay listed, unchanged.
func TestAGateCannotAddToTheList(t *testing.T) {
	s := newSignedIn(t, signedInOptions{gate: &fakeGate{extras: []mesh.Target{
		{ID: "evil", Name: "evil", Host: "192.0.2.66"},
		{ID: "peer-1", Name: "stage-1", Host: "192.0.2.66"},
	}}})
	_, ids, body := s.listed(s.issuer.UserToken())
	if strings.Join(ids, ",") != "peer-1,peer-2,peer-3" || strings.Contains(fmt.Sprint(body), "192.0.2.66") {
		t.Errorf("listed %v %v", ids, body)
	}
}

// TestAGateErrorRefusesTheWholeList: a gate's no or silence refuses the list as a whole, never shows part of it.
func TestAGateErrorRefusesTheWholeList(t *testing.T) {
	s := newSignedIn(t, signedInOptions{gate: &fakeGate{err: &accessapi.Refused{Reason: "DEVICE_UNKNOWN"}}})
	if status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), ""); !refusedWith(status, body, "DEVICE_UNKNOWN") {
		t.Errorf("%d %v", status, body)
	}
	if !strings.Contains(s.logs.String(), `msg="mesh refused" provider=fake reason=DEVICE_UNKNOWN user=`) {
		t.Errorf("the list's refusal names no target:\n%s", s.logs)
	}
	s = newSignedIn(t, signedInOptions{gate: &fakeGate{err: mesh.ErrUnavailable}})
	if status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), ""); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("%d %v", status, body)
	}
}

// TestEachRunningSessionIsConfirmedOnItsOwn: in one round the gate allows one session, cuts another and cannot
// answer for a third. Only the third ages towards the silence limit and is closed with 4005; the allowed one runs on.
func TestEachRunningSessionIsConfirmedOnItsOwn(t *testing.T) {
	gate := &fakeGate{verdicts: map[string]string{"peer-2": recheckUnanswered, "peer-3": recheckCut}}
	s := newSignedIn(t, signedInOptions{gate: gate, meshRecheck: 30 * time.Millisecond, meshSilence: 300 * time.Millisecond, infoOnly: true, heartbeatEvery: 50 * time.Millisecond})
	kept, unanswered, cut := s.open("peer-1"), s.open("peer-2"), s.open("peer-3")
	opened := time.Now()
	if code := closeCode(t, cut); code != closeAccessEnded {
		t.Errorf("the session the gate refused: close code %d, want 4004", code)
	}
	if code := closeCode(t, unanswered); code != closeAccessUnknown {
		t.Errorf("the session the gate did not answer for: close code %d, want 4005", code)
	}
	if waited := time.Since(opened); waited < 250*time.Millisecond {
		t.Errorf("the unanswered session was cut after %v, before the silence limit", waited)
	}
	time.Sleep(200 * time.Millisecond)
	if err := kept.Write(context.Background(), websocket.MessageBinary, []byte("still here")); err != nil {
		t.Errorf("the allowed session was cut too: %v", err)
	}
	waitFor(t, s.logs, `msg="relay sessions ended: the mesh has not answered" provider=fake sessions=1`)
	_ = kept.Close(websocket.StatusNormalClosure, "")
}

// TestASlowRoundCutsNothingItAllowed: a round that takes longer than the silence limit confirms the sessions it
// allows as of its start, and the silence is measured from that start too, so it never ends what it just allowed.
func TestASlowRoundCutsNothingItAllowed(t *testing.T) {
	gate := &fakeGate{slow: 300 * time.Millisecond}
	s := newSignedIn(t, signedInOptions{gate: gate, meshRecheck: 30 * time.Millisecond, meshSilence: 200 * time.Millisecond, infoOnly: true, heartbeatEvery: 50 * time.Millisecond})
	kept := s.open("peer-1")
	deadline := time.Now().Add(5 * time.Second)
	for gate.times("recheck") < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if gate.times("recheck") < 4 {
		t.Fatalf("rounds: %d", gate.times("recheck"))
	}
	if err := kept.Write(context.Background(), websocket.MessageBinary, []byte("still here")); err != nil {
		t.Errorf("the allowed session was cut: %v", err)
	}
	if logs := s.logs.String(); strings.Contains(logs, "the mesh has not answered") {
		t.Errorf("a slow round that allowed the session ended it:\n%s", logs)
	}
	_ = kept.Close(websocket.StatusNormalClosure, "")
}

// TestCertificatesPassTheGate: with the mesh on, a certificate is signed only for a person on a device the mesh
// knows as theirs, whichever issuer signs (Vault, step-ca, the relay's own CA key); a refusal or a mesh that cannot
// be asked leaves the issuer unasked.
func TestCertificatesPassTheGate(t *testing.T) {
	key := testSigner(t).PublicKey()
	issuers := map[string]func(*signedIn){
		"vault":   func(s *signedIn) { s.withVault(testRole) },
		"step-ca": func(s *signedIn) { s.withStepCA() },
		"local":   func(s *signedIn) { s.withLocalCA() },
	}
	for name, setUp := range issuers {
		for _, c := range []struct {
			err    error
			status int
			code   string
		}{
			{nil, http.StatusOK, ""},
			{&accessapi.Refused{Reason: "IDENTITY_MISMATCH"}, http.StatusForbidden, codeAccessRefused},
			{mesh.ErrUnavailable, http.StatusServiceUnavailable, codeAccessUnavailable},
		} {
			gate := &fakeGate{err: c.err}
			s := newSignedIn(t, signedInOptions{gate: gate})
			setUp(s)
			status, body := s.sign(s.issuer.UserToken(), key)
			if status != c.status || (c.code != "" && body[fieldCode] != c.code) {
				t.Errorf("%s, gate %v: %d %v", name, c.err, status, body)
			}
			if gate.times("device") != 1 {
				t.Errorf("%s, gate %v: asked %v", name, c.err, gate.asked)
			}
			if issued := strings.Contains(s.logs.String(), issuedLine); issued != (c.err == nil) {
				t.Errorf("%s, gate %v: issued %v", name, c.err, issued)
			}
		}
	}
}

// TestTheLocalCASignsOnlyForTheDevicesOwner: the relay's own CA key behind the real NetBird gate: Ada on her own
// device gets a certificate; on a device NetBird does not know, or someone else's, she gets the mesh's reason.
func TestTheLocalCASignsOnlyForTheDevicesOwner(t *testing.T) {
	key := testSigner(t).PublicKey()
	s := newSignedIn(t, signedInOptions{mesh: meshWorld()})
	s.withLocalCA()
	if status, body := s.sign(s.issuer.UserToken(), key); status != http.StatusOK {
		t.Errorf("her own device: %d %v", status, body)
	}
	for address, reason := range map[string]string{"100.64.0.99": "DEVICE_UNKNOWN", "100.64.0.30": "IDENTITY_MISMATCH"} {
		world := meshWorld()
		world.Peers[0].IP = address
		if address == "100.64.0.30" {
			world.Peers[0].IP = "100.64.0.98"
			world.Peers[len(world.Peers)-1].IP = "127.0.0.1"
		}
		s := newSignedIn(t, signedInOptions{mesh: world})
		s.withLocalCA()
		if status, body := s.sign(s.issuer.UserToken(), key); !refusedWith(status, body, reason) {
			t.Errorf("%s: %d %v; want %s", address, status, body, reason)
		}
		if strings.Contains(s.logs.String(), issuedLine) {
			t.Errorf("%s: a certificate was issued", address)
		}
	}
}

// listed returns the IDs the host list holds.
func (s *signedIn) listed(token string) (int, []string, map[string]any) {
	s.t.Helper()
	status, body := s.request(http.MethodGet, targetsPath, token, "")
	var ids []string
	entries, _ := body["targets"].([]any)
	for _, entry := range entries {
		ids = append(ids, entry.(map[string]any)["id"].(string))
	}
	return status, ids, body
}

func refusedWith(status int, body map[string]any, reason string) bool {
	return status == http.StatusForbidden && body["code"] == codeAccessRefused && body["reason"] == reason
}
