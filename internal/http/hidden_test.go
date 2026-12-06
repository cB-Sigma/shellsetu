package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/mesh"
)

// A server the mesh hides from a person's host list is, to that person, an address like any other they may not
// reach: typed as a connection of their own, or chosen as a port of a server they may open, it is refused with the
// very answer such an address gets, and neither its ID nor its name is said (docs/GUIDE.md, "Personal connections").

// hiddenNames are what the answers about peer-3 (100.64.0.12, "db-1") must not say.
var hiddenNames = []string{"peer-3", "listed"}

// sameRefusal fails the test unless hidden and other were answered alike (status and the whole body), and neither
// names a listed server.
func sameRefusal(t *testing.T, hiddenStatus int, hidden map[string]any, otherStatus int, other map[string]any) {
	t.Helper()
	if hiddenStatus != otherStatus || !reflect.DeepEqual(hidden, other) {
		t.Errorf("a hidden server: %d %v; another address: %d %v", hiddenStatus, hidden, otherStatus, other)
	}
	text, _ := json.Marshal(hidden)
	for _, name := range hiddenNames {
		if strings.Contains(string(text), name) {
			t.Errorf("the answer names %q: %s", name, text)
		}
	}
}

func TestNetBirdAHiddenServersAddressIsRefusedAsAnUnreachableOne(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{mesh: meshWorld()}, testNetworks)
	if _, ids, _ := s.listed(s.issuer.UserToken()); strings.Join(ids, ",") != "peer-1,peer-2" {
		t.Fatalf("listed %v; peer-3 must be hidden", ids)
	}
	hiddenStatus, hidden := s.ticketAnswer("addr:100.64.0.12")
	otherStatus, other := s.ticketAnswer("addr:100.64.0.21")
	sameRefusal(t, hiddenStatus, hidden, otherStatus, other)
	if !refusedWith(hiddenStatus, hidden, mesh.ReasonNotReachable) {
		t.Errorf("a hidden server: %d %v", hiddenStatus, hidden)
	}
	if status, body := s.ticketAnswer("addr:100.64.0.11"); status != http.StatusConflict || body["target"] != "peer-2" {
		t.Errorf("a server the host list shows: %d %v; want 409 naming it", status, body)
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %v", dials.all())
	}
}

func TestNetBirdAnAgentsHiddenAddressIsRefusedAsAnUnreachableOne(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{mesh: meshWorld()}, testNetworks)
	s.allowAgents().Networks = testNetworks
	ask := func(target string) (int, map[string]any) {
		return s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(target, fieldClientKind, kindAgent))
	}
	hiddenStatus, hidden := ask("addr:100.64.0.12")
	otherStatus, other := ask("addr:100.64.0.21")
	sameRefusal(t, hiddenStatus, hidden, otherStatus, other)
	if status, body := ask("addr:100.64.0.11"); status != http.StatusConflict || body["target"] != "peer-2" {
		t.Errorf("a server the host list shows: %d %v", status, body)
	}
}

// tailnetWithStranger is tailnetWorld with one more node no grant names and nobody lists (100.64.0.21).
func tailnetWithStranger() *devauth.Tailscale {
	world := tailnetWorld()
	world.Nodes = append(world.Nodes, devauth.TailscaleNode{ID: 5, StableID: "n-21", Addresses: []string{"100.64.0.21"}, UserID: 99, Tags: []string{"tag:log"}})
	return world
}

func TestTailscaleAHiddenServersAddressIsRefusedAsAnUnreachableOne(t *testing.T) {
	world := tailnetWithStranger()
	s, _ := personalSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world)}, testNetworks)
	if _, ids, _ := s.listed(s.issuer.UserToken()); strings.Join(ids, ",") != "peer-1,peer-2" {
		t.Fatalf("listed %v; peer-3 must be hidden", ids)
	}
	hiddenStatus, hidden := s.ticketAnswer("addr:100.64.0.12")
	otherStatus, other := s.ticketAnswer("addr:100.64.0.21")
	sameRefusal(t, hiddenStatus, hidden, otherStatus, other)
	if !refusedWith(hiddenStatus, hidden, mesh.ReasonNotReachable) {
		t.Errorf("a hidden server: %d %v", hiddenStatus, hidden)
	}
	if status, body := s.ticketAnswer("addr:100.64.0.10"); status != http.StatusConflict || body["target"] != "peer-1" {
		t.Errorf("a server the host list shows: %d %v; want 409 naming it", status, body)
	}
}

// hidingGate allows every ticket but leaves out of the host list the servers with the IDs in hide: a list read
// before the mesh changed its mind, or a gate that tells the two apart.
type hidingGate struct {
	fakeGate
	hide map[string]bool
}

func (g *hidingGate) Filter(_ context.Context, _ accessapi.Person, ts []mesh.Target) ([]mesh.Target, error) {
	g.count("filter")
	kept := make([]mesh.Target, 0, len(ts))
	for _, target := range ts {
		if !g.hide[target.ID] {
			kept = append(kept, target)
		}
	}
	return kept, nil
}

// asked is how often the gate was asked for a list and about a ticket.
func (g *hidingGate) asked() [2]int { return [2]int{g.times("filter"), g.times("check")} }

// TestAHiddenServerCostsTheGateWhatAnyAddressDoes: the gate's list is read and the ticket asked about for a hidden
// server's address exactly as for any other, and a gate that allows the ticket (its list was older) still does not
// open a server the person may not see: it is refused as one they may not reach.
func TestAHiddenServerCostsTheGateWhatAnyAddressDoes(t *testing.T) {
	gate := &hidingGate{hide: map[string]bool{"peer-3": true}}
	s, _ := personalSignedIn(t, signedInOptions{gate: gate}, testNetworks)
	before := gate.asked()
	if status, body := s.ticketAnswer("addr:100.64.0.21"); status != http.StatusOK {
		t.Fatalf("an address nobody lists: %d %v", status, body)
	}
	other := gate.asked()
	status, body := s.ticketAnswer("addr:100.64.0.12")
	hidden := gate.asked()
	if !refusedWith(status, body, mesh.ReasonNotReachable) || body["message"] != messageNotFromDevice {
		t.Errorf("a hidden server the gate allows: %d %v", status, body)
	}
	if hidden[0]-other[0] != other[0]-before[0] || hidden[1]-other[1] != other[1]-before[1] {
		t.Errorf("the gate was asked %v for an address and %v for a hidden server", other, hidden)
	}
}

// TestAChosenPortOnAHiddenServerIsRefusedWithoutNamingIt: peer-1's host on vault-ssh's port, vault-ssh hidden by the
// mesh, is refused as a server the person may not reach; shown, the same port is the helpful 409.
func TestAChosenPortOnAHiddenServerIsRefusedWithoutNamingIt(t *testing.T) {
	gate := &hidingGate{hide: map[string]bool{"vault-ssh": true}}
	s := newSignedIn(t, signedInOptions{gate: gate, infoOnly: true})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	s.accessService.Targets = append(s.accessService.Targets, vaultSSH)
	status, body := s.portTicket("peer-1", 2202)
	if !refusedWith(status, body, mesh.ReasonNotReachable) || strings.Contains(stringOf(body), "vault-ssh") {
		t.Errorf("a hidden server's port: %d %v", status, body)
	}
	if !strings.Contains(s.logs.String(), "reason="+reasonListedHidden) {
		t.Errorf("no listed_hidden line:\n%s", s.logs)
	}
	gate.hide = nil
	if status, body := s.portTicket("peer-1", 2202); status != http.StatusConflict || body["target"] != "vault-ssh" {
		t.Errorf("a shown server's port: %d %v; want 409 naming it", status, body)
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %v", dials.all())
	}
}

// TestNetBirdAChosenPortOnAHiddenServerIsRefusedWithoutNamingIt: through the NetBird fake, a listed server known by a
// name (which NetBird does not take for a server, so the host list leaves it out) that resolves to peer-1's address
// is, on its port, refused as a server the person may not reach.
func TestNetBirdAChosenPortOnAHiddenServerIsRefusedWithoutNamingIt(t *testing.T) {
	s := newSignedIn(t, signedInOptions{mesh: meshWorld()})
	s.accessService.Targets = append(s.accessService.Targets, devauth.AccessServiceTarget{ID: "named", Name: "named-1", Host: "named.example.test", Port: 2202, Kind: "PEER"})
	s.relay.SetResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "named.example.test" {
			return []netip.Addr{netip.MustParseAddr("100.64.0.10")}, nil
		}
		return []netip.Addr{netip.MustParseAddr(host)}, nil
	})
	if _, ids, _ := s.listed(s.issuer.UserToken()); strings.Join(ids, ",") != "peer-1,peer-2" {
		t.Fatalf("listed %v; the named server must be hidden", ids)
	}
	status, body := s.portTicket("peer-1", 2202)
	if !refusedWith(status, body, mesh.ReasonNotReachable) || strings.Contains(stringOf(body), "named") {
		t.Errorf("a hidden server's port: %d %v", status, body)
	}
	if status, body := s.portTicket("peer-1", 2203); status != http.StatusOK {
		t.Errorf("a port no server is on: %d %v", status, body)
	}
}

// TestAChosenPortOnAnUnlistedSSHTarget: with an access service and no mesh, an SSH_TARGETS entry the service does not
// list for the person is not shown to them, so not named either.
func TestAChosenPortOnAnUnlistedSSHTarget(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	hidden := Target{ID: "hidden-ssh", Name: "hidden-ssh", Host: "100.64.0.11", Port: 2202}
	s.relay.ordered = append(s.relay.ordered, hidden)
	s.relay.targets[hidden.ID] = hidden
	status, body := s.portTicket("peer-2", 2202)
	if !refusedWith(status, body, mesh.ReasonNotReachable) || strings.Contains(stringOf(body), "hidden-ssh") {
		t.Errorf("an unlisted SSH_TARGETS entry's port: %d %v", status, body)
	}
}

// stringOf is body as JSON text.
func stringOf(body map[string]any) string {
	text, _ := json.Marshal(body)
	return string(text)
}

// checkRefusingGate shows every server in the host list and refuses every ticket: the reach was taken away after
// the list was read.
type checkRefusingGate struct{ fakeGate }

func (g *checkRefusingGate) Filter(_ context.Context, _ accessapi.Person, ts []mesh.Target) ([]mesh.Target, error) {
	g.count("filter")
	return ts, nil
}

func (g *checkRefusingGate) Check(context.Context, accessapi.Person, mesh.Target) error {
	g.count("check")
	return &accessapi.Refused{Reason: mesh.ReasonNotReachable}
}

// TestAShownServerTheGateRefusesSaysWhy: a server the host list shows, refused by the ticket's own question, is
// refused with the gate's reason: the person knows of it already.
func TestAShownServerTheGateRefusesSaysWhy(t *testing.T) {
	s := newSignedIn(t, signedInOptions{gate: &checkRefusingGate{}})
	if status, body := s.ticketAnswer("peer-3"); !refusedWith(status, body, mesh.ReasonNotReachable) {
		t.Errorf("a shown server the gate refuses: %d %v", status, body)
	}
}

// idAnswers asks for a ticket for a hidden server's ID and for one nobody lists, with ask, and fails the test unless
// they were answered alike; a shown one must still be given a ticket.
func idAnswers(t *testing.T, ask func(id string) (int, map[string]any), hidden, unknown, shown string) {
	t.Helper()
	hiddenStatus, hiddenBody := ask(hidden)
	unknownStatus, unknownBody := ask(unknown)
	sameRefusal(t, hiddenStatus, hiddenBody, unknownStatus, unknownBody)
	if status, body := ask(shown); status != http.StatusOK {
		t.Errorf("%s, which the host list shows: %d %v", shown, status, body)
	}
}

// agentAsk asks for an agent's ticket on s, with agents allowed every server.
func agentAsk(s *signedIn) func(id string) (int, map[string]any) {
	s.allowAgents()
	return func(id string) (int, map[string]any) {
		return s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(id, fieldClientKind, kindAgent))
	}
}

// TestAHiddenServersIDIsRefusedAsAnUnknownOne: asking for tickets by guessed IDs tells a server the mesh hides from
// the person's host list nothing an ID nobody lists does not (the attack review's TestPoCHiddenIDOracle), for a
// person and for an agent, behind NetBird and Tailscale, with the access service's list.
func TestAHiddenServersIDIsRefusedAsAnUnknownOne(t *testing.T) {
	for name, options := range map[string]func() signedInOptions{
		"NetBird":   func() signedInOptions { return signedInOptions{mesh: meshWorld()} },
		"Tailscale": func() signedInOptions { return signedInOptions{gate: newTailscaleGate(t, tailnetWithStranger())} },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSignedIn(t, options())
			idAnswers(t, s.ticketAnswer, "peer-3", "peer-99", "peer-1")
			idAnswers(t, agentAsk(s), "peer-3", "peer-99", "peer-1")
		})
	}
}

// TestAHiddenDiscoveredServersIDIsRefusedAsAnUnknownOne: the same with the servers found in the mesh.
func TestAHiddenDiscoveredServersIDIsRefusedAsAnUnknownOne(t *testing.T) {
	netbird := newSignedIn(t, signedInOptions{mesh: discoveryWorld(), withoutDirectory: true, discovery: []string{discoveryGroup}})
	idAnswers(t, netbird.ticketAnswer, "nb:nb-3", "nb:nb-404", "nb:nb-1")
	idAnswers(t, agentAsk(netbird), "nb:nb-3", "nb:nb-404", "nb:nb-1")
	tailnet := newSignedIn(t, tailnetDiscovery(t, tailnetWorld()))
	idAnswers(t, tailnet.ticketAnswer, "ts:n-3", "ts:n-404", "ts:n-1")
	idAnswers(t, agentAsk(tailnet), "ts:n-3", "ts:n-404", "ts:n-1")
}

// TestAHiddenIDCostsWhatAnUnknownOneDoes: the access service and the gate are asked as often about a hidden
// server's ID as about one nobody lists (the list, its Filter and authorize; no Check for either).
func TestAHiddenIDCostsWhatAnUnknownOneDoes(t *testing.T) {
	gate := &hidingGate{hide: map[string]bool{"peer-3": true}}
	s := newSignedIn(t, signedInOptions{gate: gate})
	cost := func(id string) ([2]int, map[string]int) {
		gateBefore, serviceBefore := gate.asked(), s.accessService.Calls()
		_, _ = s.ticketAnswer(id)
		gateAfter, serviceAfter := gate.asked(), s.accessService.Calls()
		for name := range serviceAfter {
			serviceAfter[name] -= serviceBefore[name]
		}
		return [2]int{gateAfter[0] - gateBefore[0], gateAfter[1] - gateBefore[1]}, serviceAfter
	}
	hiddenGate, hiddenService := cost("peer-3")
	unknownGate, unknownService := cost("peer-99")
	if hiddenGate != unknownGate || !reflect.DeepEqual(hiddenService, unknownService) {
		t.Errorf("a hidden ID cost %v %v; an unknown one %v %v", hiddenGate, hiddenService, unknownGate, unknownService)
	}
}
