package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/mesh"
)

// discoveryGroup is the NETBIRD_TARGET_GROUPS of the relay tests.
const discoveryGroup = "targets"

// discoveryWorld is meshWorld with a target group: nb-1 (a server Ada may reach, shown as web), nb-3 (a server she
// may not) and nb-stray (a peer she may reach that is in no server group). nb-2 is a server she may reach that is in
// no target group.
func discoveryWorld() *devauth.NetBird {
	world := meshWorld()
	for i, peer := range world.Peers {
		switch peer.ID {
		case "nb-1":
			world.Peers[i].Groups, world.Peers[i].DNSLabel = []string{meshGroup, discoveryGroup}, "web.netbird.cloud"
		case "nb-3":
			world.Peers[i].Groups = []string{meshGroup, discoveryGroup}
		}
	}
	world.Peers = append(world.Peers, devauth.NetBirdPeer{ID: "nb-stray", IP: "100.64.0.40", Groups: []string{discoveryGroup}})
	world.Reach[meshDevice] = append(world.Reach[meshDevice], "nb-stray")
	return world
}

func TestDiscoveryListsThePeersOfTheTargetGroupsThroughTheGate(t *testing.T) {
	world := discoveryWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, discovery: []string{discoveryGroup}})
	status, ids, body := s.listed(s.issuer.UserToken())
	if status != http.StatusOK || strings.Join(ids, ",") != "nb:nb-1" {
		t.Fatalf("%d %v %v; want only the server of the target group NetBird lets the device reach", status, ids, body)
	}
	entry := body["targets"].([]any)[0].(map[string]any)
	if entry["name"] != "web" || entry["host"] != "100.64.0.10" {
		t.Errorf("the entry: %v", entry)
	}
	socket := s.open("nb:nb-1")
	_ = socket.Close(websocket.StatusNormalClosure, "")

	// Only what the host list shows: a discovered server the device may not reach and one in no server group are
	// refused as an ID nobody lists (hidden_test.go), as SSH_TARGETS, a server outside the target groups and a
	// made-up ID are.
	for _, id := range []string{"nb:nb-3", "nb:nb-stray", "box", "nb:nb-2", "nb:nb-404", "ts:nb-1", "peer-1"} {
		if status, body := s.ticketAnswer(id); status != http.StatusNotFound || body["code"] != codeUnknownTarget {
			t.Errorf("%s: %d %v", id, status, body)
		}
	}
}

func TestDiscoveryAPeerTakenOutOfTheGroupIsRefusedAtItsTicket(t *testing.T) {
	world := discoveryWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, discovery: []string{discoveryGroup}})
	if _, ids, _ := s.listed(s.issuer.UserToken()); strings.Join(ids, ",") != "nb:nb-1" {
		t.Fatalf("listed %v", ids)
	}
	world.SetGroups("nb-1", meshGroup)
	s.meshLater()
	if status, body := s.ticketAnswer("nb:nb-1"); status != http.StatusNotFound || body["code"] != codeUnknownTarget {
		t.Errorf("a peer no longer in the target group: %d %v", status, body)
	}
	if status, ids, body := s.listed(s.issuer.UserToken()); status != http.StatusOK || len(ids) != 0 {
		t.Errorf("the list after: %d %v %v", status, ids, body)
	}
}

func TestDiscoveryThatCannotBeReadRefusesTheListAndTickets(t *testing.T) {
	world := discoveryWorld()
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, discovery: []string{discoveryGroup}})
	if status, ids, _ := s.listed(s.issuer.UserToken()); status != http.StatusOK || len(ids) != 1 {
		t.Fatalf("listed %d %v", status, ids)
	}
	world.SetStatus(http.StatusServiceUnavailable)
	s.meshLater()
	if status, ids, body := s.listed(s.issuer.UserToken()); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable || len(ids) != 0 {
		t.Errorf("the list while NetBird cannot be asked: %d %v %v", status, ids, body)
	}
	if status, body := s.ticketAnswer("nb:nb-1"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("a ticket while NetBird cannot be asked: %d %v", status, body)
	}
}

// TestDiscoveryWithAnotherSourceOrWithoutItsGateRefusesEverything: internal/config never builds these; if one were
// built all the same, nothing is listed or opened.
func TestDiscoveryWithAnotherSourceOrWithoutItsGateRefusesEverything(t *testing.T) {
	withDirectory := newSignedIn(t, signedInOptions{mesh: discoveryWorld(), discovery: []string{discoveryGroup}})
	withoutGate := newSignedIn(t, signedInOptions{mesh: discoveryWorld(), withoutDirectory: true, discovery: []string{discoveryGroup}, withoutGate: true})
	for name, s := range map[string]*signedIn{"with an access service": withDirectory, "without its gate": withoutGate} {
		if status, _, body := s.listed(s.issuer.UserToken()); status != http.StatusServiceUnavailable || body["code"] != codeMisconfigured {
			t.Errorf("%s: the list: %d %v", name, status, body)
		}
		if status, body := s.ticketAnswer("nb:nb-1"); status != http.StatusServiceUnavailable || body["code"] != codeMisconfigured {
			t.Errorf("%s: a ticket: %d %v", name, status, body)
		}
	}
}

// TestDiscoveryTellsNamesApartOnlyAmongWhatThePersonSees: two servers found under one name get their IDs added only
// when the person may reach both; one they may not reach does not change the other's name.
func TestDiscoveryTellsNamesApartOnlyAmongWhatThePersonSees(t *testing.T) {
	world := discoveryWorld()
	// nb-0 sorts before nb-1 under the same name, and the device may not reach it.
	world.Peers = append(world.Peers, devauth.NetBirdPeer{ID: "nb-0", IP: "100.64.0.13", Groups: []string{meshGroup, discoveryGroup}, DNSLabel: "web.netbird.cloud"})
	s := newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, discovery: []string{discoveryGroup}})
	if names := listedNames(s); names != "web" {
		t.Errorf("one of two webs reachable: %q", names)
	}
	world.Reach[meshDevice] = append(world.Reach[meshDevice], "nb-0")
	s = newSignedIn(t, signedInOptions{mesh: world, withoutDirectory: true, discovery: []string{discoveryGroup}})
	if names := listedNames(s); names != "web,web nb:nb-1" {
		t.Errorf("both webs reachable: %q", names)
	}
}

func listedNames(s *signedIn) string {
	s.t.Helper()
	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	if status != http.StatusOK {
		s.t.Fatalf("the list: %d %v", status, body)
	}
	var names []string
	for _, entry := range body["targets"].([]any) {
		names = append(names, entry.(map[string]any)["name"].(string))
	}
	return strings.Join(names, ",")
}

// tailnetDiscovery is the Tailscale gate in front of world, with its discovery of the nodes tagged db, web or log,
// from a status read for every list and ticket (MESH_CACHE_TTL 0).
func tailnetDiscovery(t *testing.T, world *devauth.Tailscale) signedInOptions {
	t.Helper()
	gate := newTailscaleGate(t, world).(*mesh.Tailscale)
	source, err := gate.Discover([]string{"tag:db", "tag:web", "tag:log"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return signedInOptions{gate: gate, source: source, withoutDirectory: true}
}

func TestTailscaleDiscoveryListsTheTaggedNodesThroughTheGate(t *testing.T) {
	world := tailnetWorld()
	s := newSignedIn(t, tailnetDiscovery(t, world))
	status, ids, body := s.listed(s.issuer.UserToken())
	if status != http.StatusOK || strings.Join(ids, ",") != "ts:n-1,ts:n-2" {
		t.Fatalf("%d %v %v; want the two tagged nodes the grant names", status, ids, body)
	}
	socket := s.open("ts:n-2")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	// A tagged node no grant names is not shown, so refused as an ID nobody lists.
	for _, id := range []string{"ts:n-3", "box", "peer-1", "nb:n-1", "ts:n-ada", "ts:n-404"} {
		if status, body := s.ticketAnswer(id); status != http.StatusNotFound || body["code"] != codeUnknownTarget {
			t.Errorf("%s: %d %v", id, status, body)
		}
	}
	// A tag taken away: the next ticket finds nothing, and the node leaves the list.
	world.SetTags("n-2")
	if status, body := s.ticketAnswer("ts:n-2"); status != http.StatusNotFound || body["code"] != codeUnknownTarget {
		t.Errorf("a node whose tag was taken away: %d %v", status, body)
	}
	if _, ids, _ := s.listed(s.issuer.UserToken()); strings.Join(ids, ",") != "ts:n-1" {
		t.Errorf("the list after: %v", ids)
	}
}

func TestTailscaleDiscoveryWithoutANetworkMapRefusesTheListAndTickets(t *testing.T) {
	world := tailnetWorld()
	s := newSignedIn(t, tailnetDiscovery(t, world))
	world.SetBackendState("NeedsLogin")
	if status, ids, body := s.listed(s.issuer.UserToken()); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable || len(ids) != 0 {
		t.Errorf("the list from a tailscaled that is not running: %d %v %v", status, ids, body)
	}
	if status, body := s.ticketAnswer("ts:n-1"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("a ticket: %d %v", status, body)
	}
}

// TestDiscoveryOfTheOtherMeshRefusesEverything: a NetBird source behind the Tailscale gate is never asked.
func TestDiscoveryOfTheOtherMeshRefusesEverything(t *testing.T) {
	netBird := newSignedIn(t, signedInOptions{mesh: discoveryWorld(), withoutDirectory: true, discovery: []string{discoveryGroup}})
	options := tailnetDiscovery(t, tailnetWorld())
	options.source = netBird.access.Discovery
	s := newSignedIn(t, options)
	if status, _, body := s.listed(s.issuer.UserToken()); status != http.StatusServiceUnavailable || body["code"] != codeMisconfigured {
		t.Errorf("the list: %d %v", status, body)
	}
}
