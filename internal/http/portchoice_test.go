package httpapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// portTicket asks for a ticket for target on port (any JSON value; nil: none) with the page's token.
func (s *signedIn) portTicket(target string, port any) (int, map[string]any) {
	s.t.Helper()
	fields := []any{}
	if port != nil {
		fields = append(fields, keyPort, port)
	}
	return s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(target, fields...))
}

// TestAChosenPortIsDialled: a listed server is dialled on the port the person chose, whatever port it was listed
// on (port 22 chosen for a server listed on 2200 included); the ticket says that port, the log and the access
// service's session report carry it, and the access check is asked exactly as without a port.
func TestAChosenPortIsDialled(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	s.accessService.Targets = append(s.accessService.Targets, devauth.AccessServiceTarget{ID: "peer-alt", Name: "alt-1", Host: "100.64.0.20", Port: 2200, Kind: "PEER"})

	status, body := s.portTicket("peer-1", 2201)
	if status != http.StatusOK || body[keyPort] != float64(2201) {
		t.Fatalf("a ticket on port 2201: %d %v", status, body)
	}
	socket := s.carried("peer-1", body["ticket"].(string), "")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForClosedLine(t, s.logs, `msg="relay closed" target=stage-1 port=2201`)

	status, body = s.portTicket("peer-alt", 22)
	if status != http.StatusOK || body[keyPort] != float64(22) {
		t.Fatalf("a ticket on port 22 for a server listed on 2200: %d %v", status, body)
	}
	s.carried("peer-alt", body["ticket"].(string), "")

	all := dials.all()
	if len(all) != 2 || all[0] != (Target{ID: "peer-1", Name: "stage-1", Host: "100.64.0.10", Port: 2201}) || all[1].port() != 22 {
		t.Errorf("dialled %+v", all)
	}
	sessions := s.recorded(func(got []devauth.AccessServiceSession) bool { return len(got) == 2 })
	if sessions[0].Port != 2201 || sessions[1].Port != 0 {
		t.Errorf("reported %+v; want port 2201, then none for port 22", sessions)
	}
	if calls := s.accessService.Calls(); calls["authorize"] != 2 {
		t.Errorf("the access service was asked %v", calls)
	}
}

// TestAChosenPortMustBeAPort: anything but a whole number from 1 to 65535, and a port sent with a personal
// connection's address, is refused with 400 before anyone is asked or anything counted or dialled.
func TestAChosenPortMustBeAPort(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	before := s.accessService.Calls()
	for _, port := range []any{0, -1, 65536, 22.5, "2222", true, []int{2222}, map[string]int{}} {
		if status, body := s.portTicket("peer-1", port); status != http.StatusBadRequest || body["code"] != codePortInvalid {
			t.Errorf("port %v: %d %v", port, status, body)
		}
	}
	if status, body := s.portTicket("addr:192.0.2.10", 2222); status != http.StatusBadRequest || body["code"] != codePortInvalid {
		t.Errorf("a port with a personal connection: %d %v", status, body)
	}
	if status, body := s.portTicket("peer-1", nil); status != http.StatusOK {
		t.Errorf("no port: %d %v", status, body)
	}
	if after := s.accessService.Calls(); after["authorize"] != before["authorize"]+1 || len(dials.all()) != 0 {
		t.Errorf("calls %v, dialled %v", after, dials.all())
	}
	s.relay.personalLimit.mu.Lock()
	defer s.relay.personalLimit.mu.Unlock()
	if len(s.relay.personalLimit.recent) != 0 {
		t.Errorf("a refused port was counted toward the personal limit: %v", s.relay.personalLimit.recent)
	}
}

// TestAChosenPortOpensNoServerThePersonMayNot: the access check is the same with a port; a server the access
// service refuses stays refused, and nothing is dialled.
func TestAChosenPortOpensNoServerThePersonMayNot(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	if status, body := s.portTicket("peer-9", 2222); status != http.StatusForbidden || body["code"] != codeAccessRefused {
		t.Errorf("a server not listed for the person, on a port: %d %v", status, body)
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %v", dials.all())
	}
}

// TestChosenPortsCountTowardThePersonalLimit: each ticket that chooses a port counts, as a personal connection does
// and in the same count; a ticket that chooses none is never counted nor refused for it.
func TestChosenPortsCountTowardThePersonalLimit(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
	for i := range personalPerMinute - 1 {
		if status, body := s.portTicket("peer-1", 2000+i); status != http.StatusOK {
			t.Fatalf("ticket %d: %d %v", i, status, body)
		}
	}
	if status, _ := s.ticketAnswer("addr:192.0.2.10:2222"); status != http.StatusOK {
		t.Fatalf("the last personal connection of the minute: %d", status)
	}
	for _, target := range []string{"peer-1", "peer-2"} {
		if status, body := s.portTicket(target, 2222); status != http.StatusTooManyRequests || body["code"] != codePersonalLimit {
			t.Errorf("%s on a port past the limit: %d %v", target, status, body)
		}
	}
	for range 3 {
		if status, body := s.portTicket("peer-1", nil); status != http.StatusOK {
			t.Errorf("a ticket without a port past the limit: %d %v", status, body)
		}
	}
}

// TestTheTicketBindsThePort: the WebSocket that redeems a ticket may name no port but the one the ticket is for;
// one that names another is refused with 401 and nothing is dialled.
func TestTheTicketBindsThePort(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	_, chosen := s.portTicket("peer-1", 2201)
	_, plain := s.portTicket("peer-1", nil)
	for what, ticket := range map[string]string{
		"a ticket for 2201 redeemed on 2202": chosen["ticket"].(string) + "&port=2202",
		"a ticket for 22 redeemed on 2201":   plain["ticket"].(string) + "&port=2201",
	} {
		socket, response, err := s.dial("peer-1", ticket)
		if err == nil {
			_ = socket.CloseNow()
		}
		if response == nil || response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %v %v", what, response, err)
		}
	}
	_, chosen = s.portTicket("peer-1", 2201)
	s.carried("peer-1", chosen["ticket"].(string), "&port=2201")
	if all := dials.all(); len(all) != 1 || all[0].Port != 2201 {
		t.Errorf("dialled %+v", all)
	}
}

// TestWithoutSignInThePortIsAQueryParameter: ?port= opens a configured target on that port; it must be written the
// one way, is refused with a personal connection's address, and only a WebSocket that names one counts toward the
// personal limit (never a probe, never a WebSocket without one).
func TestWithoutSignInThePortIsAQueryParameter(t *testing.T) {
	s, dials := personalTrial(t, testNetworks, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(s.server, "box&port=2222"), nil)
	if err != nil {
		t.Fatal(err)
	}
	greetsAndEchoes(t, socket)
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForClosedLine(t, s.logs, `msg="relay closed" target=box port=2222`)
	if all := dials.all(); len(all) != 1 || all[0] != (Target{ID: "box", Name: "box", Host: "100.64.0.10", Port: 2222}) {
		t.Errorf("dialled %+v", all)
	}
	for _, query := range []string{"box&port=", "box&port=0", "box&port=022", "box&port=65536", "box&port=ssh", "box&port=22&port=23", "addr:192.0.2.10&port=2222"} {
		for _, upgrade := range []bool{false, true} {
			if status, text := s.get(query, upgrade); status != http.StatusBadRequest || !strings.Contains(text, codePortInvalid) {
				t.Errorf("%s (upgrade %v): %d %s", query, upgrade, status, text)
			}
		}
	}
	if status, text := s.get("nothing&port=2222", false); status != http.StatusNotFound {
		t.Errorf("an unknown target on a port: %d %s", status, text)
	}
	s.trialCountsOnlyChosenPorts()
}

// trialCountsOnlyChosenPorts: probes and plain WebSockets are free; WebSockets on a chosen port count.
func (s *trial) trialCountsOnlyChosenPorts() {
	s.t.Helper()
	for i := range 3 * personalPerMinute {
		if status, text := s.get("box&port="+strconv.Itoa(2000+i), false); status != http.StatusOK {
			s.t.Fatalf("probe %d: %d %s", i, status, text)
		}
	}
	req := httptest.NewRequest(http.MethodGet, relayPath+"?target=box&port=2222", nil)
	req.RemoteAddr = "127.0.0.1:4000"
	// The session on port 2222 above counted once.
	for i := range personalPerMinute - 2 {
		if _, ok := s.relay.granted(httptest.NewRecorder(), req, true); !ok {
			s.t.Fatalf("session %d refused", i)
		}
	}
	if status, _ := s.get("box", true); status != http.StatusSwitchingProtocols {
		s.t.Errorf("a plain session: %d", status)
	}
	if _, ok := s.relay.granted(httptest.NewRecorder(), req, true); !ok {
		s.t.Error("the last session of the minute was refused")
	}
	if status, text := s.get("box&port=2222", true); status != http.StatusTooManyRequests || !strings.Contains(text, codePersonalLimit) {
		s.t.Errorf("past the limit: %d %s", status, text)
	}
	if status, _ := s.get("box", true); status != http.StatusSwitchingProtocols {
		s.t.Errorf("a plain session past the limit: %d", status)
	}
}

// TestAgentsMayChooseAPort: an agent may open a server its policy allows on a port of its choosing; the pinned
// addresses are dialled on that port, the personal limit counts it like a person's, and a server outside
// AGENT_TARGETS stays refused.
func TestAgentsMayChooseAPort(t *testing.T) {
	policy := testPolicy()
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	policy.TicketsPerMinute = 10 * personalPerMinute
	a := newAgentRelay(t, policy)
	ports := map[string]int{}
	dial := a.relay.dial
	a.relay.dial = func(ctx context.Context, target Target) (net.Conn, error) {
		a.mu.Lock()
		ports[target.Host] = target.port()
		a.mu.Unlock()
		return dial(ctx, target)
	}
	a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent, keyPort, 2201), "&port=2201")
	a.mu.Lock()
	if ports[insideC] != 2201 {
		t.Errorf("dialled %v; want the pinned %s on 2201", ports, insideC)
	}
	a.mu.Unlock()
	status, body := a.askTicket(a.agentToken(), serverB, kindAgent, keyPort, 2201)
	agentRefusedWith(t, "a server outside AGENT_TARGETS on a port", status, body, http.StatusForbidden, codeAgentTargetNotAllowed)
	for i := range personalPerMinute - 1 {
		if status, body := a.askTicket(a.agentToken(), serverC, kindAgent, keyPort, 3000+i); status != http.StatusOK {
			t.Fatalf("agent ticket %d: %d %v", i, status, body)
		}
	}
	status, body = a.askTicket(a.agentToken(), serverC, kindAgent, keyPort, 2222)
	if status != http.StatusTooManyRequests || body["code"] != codePersonalLimit {
		t.Errorf("an agent past the personal limit: %d %v", status, body)
	}
	if status, body := a.askTicket(a.agentToken(), serverC, kindAgent); status != http.StatusOK {
		t.Errorf("an agent without a port: %d %v", status, body)
	}
}

// vaultSSH is a server on the same host as peer-1 (100.64.0.10), on another port: another server.
var vaultSSH = devauth.AccessServiceTarget{ID: "vault-ssh", Name: "vault-ssh", Host: "100.64.0.10", Port: 2202, Kind: "PEER"}

// TestAChosenPortNeverOpensAnotherServer: authorization for peer-1 with peer-1's host and another server's port would
// reach that server. Listed for the person, the relay refuses it as it refuses that address as a personal connection
// (409, naming the server); refused to the person, so not listed and unknown to the relay, the access service refuses
// the session report, whose port is the one dialled, and nothing is carried.
func TestAChosenPortNeverOpensAnotherServer(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	s.accessService.Targets = append(s.accessService.Targets, vaultSSH)
	if status, body := s.portTicket("peer-1", 2202); status != http.StatusConflict || body["code"] != codeListedTarget || body["target"] != "vault-ssh" {
		t.Errorf("another listed server's port: %d %v", status, body)
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %v", dials.all())
	}

	s.accessService.Revoke("vault-ssh", true)
	if status, body := s.portTicket("vault-ssh", nil); status != http.StatusForbidden {
		t.Fatalf("vault-ssh itself: %d %v", status, body)
	}
	status, body := s.portTicket("peer-1", 2202)
	if status != http.StatusOK {
		t.Fatalf("a port of a server the relay does not know: %d %v", status, body)
	}
	socket, _, err := s.dial("peer-1", body["ticket"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socket.CloseNow() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := socket.Read(ctx); websocket.CloseStatus(err) != closeAccessEnded {
		t.Errorf("the session was not closed as refused: %v", err)
	}
	if sessions := s.accessService.Sessions(); len(sessions) != 0 {
		t.Errorf("the access service recorded %+v", sessions)
	}
}

// TestPersonalAndChosenPortsRefuseTheSameServer: the address and port of a listed server are refused the same way
// whether they are typed as a connection of the person's own or chosen as a port of another server on that host.
func TestPersonalAndChosenPortsRefuseTheSameServer(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	s.accessService.Targets = append(s.accessService.Targets, vaultSSH)
	status, personal := s.ticketAnswer("addr:100.64.0.10:2202")
	if status != http.StatusConflict || personal["code"] != codeListedTarget || personal["target"] != "vault-ssh" {
		t.Errorf("as a personal connection: %d %v", status, personal)
	}
	status, chosen := s.portTicket("peer-1", 2202)
	if status != http.StatusConflict || chosen["code"] != codeListedTarget || chosen["target"] != "vault-ssh" {
		t.Errorf("as a chosen port: %d %v", status, chosen)
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %v", dials.all())
	}
}

// TestWithoutSignInAChosenPortIsNeverAnotherTarget: SSH_TARGETS on one host, two ports: one cannot be opened on the
// other's port, probe and WebSocket alike, and nothing is dialled.
func TestWithoutSignInAChosenPortIsNeverAnotherTarget(t *testing.T) {
	logs := &lockedBuffer{}
	relay := NewRelay(newLogger(logs), []Target{{Name: "a", Host: "100.64.0.10"}, {Name: "b", Host: "100.64.0.10", Port: 2202}}, 4, nil)
	dials := recordDials(relay, echoServer(t).Addr().String())
	server := httptest.NewServer(NewRouter(Deps{Logger: newLogger(logs), Relay: relay}))
	t.Cleanup(server.Close)
	s := &trial{t: t, server: server, relay: relay, logs: logs}
	for _, upgrade := range []bool{false, true} {
		if status, text := s.get("a&port=2202", upgrade); status != http.StatusConflict || !strings.Contains(text, `"target":"b"`) {
			t.Errorf("a on b's port (upgrade %v): %d %s", upgrade, status, text)
		}
		if status, text := s.get("b&port=22", upgrade); status != http.StatusConflict || !strings.Contains(text, `"target":"a"`) {
			t.Errorf("b on a's port (upgrade %v): %d %s", upgrade, status, text)
		}
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %v", dials.all())
	}
	if !strings.Contains(logs.String(), `msg="relay refused" reason=listed target=a port=2202`) {
		t.Errorf("not logged:\n%s", logs.String())
	}
}

// TestAChosenPortNeverReachesTheRelaysOwnMachine: a listed server on loopback, on a link-local address, on one of the
// relay's own addresses or named by a host name that resolves to one is opened on its listed port only; a name that
// also resolves elsewhere is pinned to the addresses kept. The page's probe, which is not counted, resolves no name.
func TestAChosenPortNeverReachesTheRelaysOwnMachine(t *testing.T) {
	logs := &lockedBuffer{}
	relay := NewRelay(newLogger(logs), []Target{
		{Name: "local", Host: "127.0.0.1"}, {Name: "link", Host: "169.254.169.254"}, {Name: "self", Host: "100.64.0.99"},
		{Name: "named", Host: "loop.example"}, {Name: "mixed", Host: "mixed.example"},
	}, 4, nil)
	relay.ownAddresses = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("100.64.0.99")} }
	relay.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "mixed.example" {
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("100.64.0.12")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
	}
	dials := recordDials(relay, echoServer(t).Addr().String())
	server := httptest.NewServer(NewRouter(Deps{Logger: newLogger(logs), Relay: relay}))
	t.Cleanup(server.Close)
	s := &trial{t: t, server: server, relay: relay, logs: logs}
	for _, name := range []string{"local", "link", "self", "named"} {
		checkOwnMachineRefused(t, s, name)
	}
	if status, _ := s.get("mixed&port=2222", true); status != http.StatusSwitchingProtocols {
		t.Errorf("mixed on port 2222: %d", status)
	}
	// A session's dial follows the WebSocket's 101: wait until every handler has returned.
	waitForSessions(t, relay, 0)
	all := dials.all()
	// The dials come in whatever order the handlers reach them, after each 101.
	if len(all) != 5 || !slices.Contains(all, Target{ID: "mixed", Name: "mixed", Host: "100.64.0.12", Port: 2222}) {
		t.Errorf("dialled %+v", all)
	}
}

// TestAnAgentsChosenPortIsNeverAnotherServer: the same rule holds for an agent's session, on its pinned addresses.
func TestAnAgentsChosenPortIsNeverAnotherServer(t *testing.T) {
	policy := testPolicy()
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	a := newAgentRelay(t, policy)
	// c is named c.test, which resolves to insideC: a server listed at that address, on 2202, is another server.
	beside := Target{ID: "beside-c", Name: "beside-c", Host: insideC, Port: 2202}
	a.relay.ordered = append(a.relay.ordered, beside)
	a.relay.targets[beside.ID] = beside
	status, body := a.askTicket(a.agentToken(), serverC, kindAgent, keyPort, 2202)
	if status != http.StatusConflict || body["code"] != codeListedTarget || body["target"] != "beside-c" {
		t.Errorf("an agent on another server's port: %d %v", status, body)
	}
}

// TestOneHostUnderTwoNamesIsOneHost: a known server on the chosen port is another server whatever its host is called:
// an IP address or a name, two names for one address, a trailing dot, another letter case, an IPv4-mapped address.
// Only known servers on the chosen port are resolved, and one whose name does not resolve is compared by its spelling.
func TestOneHostUnderTwoNamesIsOneHost(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	for name, hosts := range map[string][2]string{
		"A by IP, B by name":             {"192.0.2.10", "tenant-b.internal"},
		"two names, one address":         {"docker1.internal", "tenant-b.internal"},
		"a trailing dot":                 {"docker1.internal", "docker1.internal."},
		"A by name, B by IP":             {"docker1.internal", "192.0.2.10"},
		"another letter case":            {"docker1.internal", "DOCKER1.internal"},
		"B an IPv4-mapped address":       {"docker1.internal", "::ffff:192.0.2.10"},
		"B unresolved, spelled the same": {"gone.internal", "GONE.internal."},
	} {
		t.Run(name, func(t *testing.T) {
			relay := NewRelay(newLogger(&lockedBuffer{}), []Target{{Name: "a", Host: hosts[0]}, {Name: "b", Host: hosts[1], Port: 2202}, {Name: "c", Host: "elsewhere.internal", Port: 2203}}, 4, nil)
			relay.ownAddresses = func() []netip.Addr { return nil }
			var asked []string
			relay.SetResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
				asked = append(asked, host)
				switch {
				case host == "gone.internal":
					// The target itself must resolve to be dialled; its twin's spelling does not.
					return []netip.Addr{netip.MustParseAddr("192.0.2.99")}, nil
				case strings.HasPrefix(strings.ToLower(host), "gone"):
					return nil, errors.New("no such host")
				}
				return []netip.Addr{ip}, nil
			})
			req := httptest.NewRequest(http.MethodGet, relayPath+"?target=a&port=2202", nil)
			recorder := httptest.NewRecorder()
			if _, ok := relay.granted(recorder, req, true); ok || recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), `"target":"b"`) {
				t.Errorf("a on b's port: %d %s", recorder.Code, recorder.Body)
			}
			if slices.Contains(asked, "elsewhere.internal") {
				t.Errorf("a server on another port was resolved: %v", asked)
			}
		})
	}
}

// TestAKnownServerThatCannotBeResolvedIsNotLetThrough: a known server on the chosen port whose name could not be
// resolved just now (SERVFAIL, a timeout) may be this host, so the port is refused for now (503); one whose name does
// not exist cannot be, and the port is granted. The names are resolved in parallel, each within its own wait, so a
// slow one does not take the others' time, and a server found to be this host is refused (409) whatever the others.
func TestAKnownServerThatCannotBeResolvedIsNotLetThrough(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	for mode, want := range map[string]int{
		"B's lookup fails (SERVFAIL)":       http.StatusServiceUnavailable,
		"a slow name besides B":             http.StatusServiceUnavailable,
		"B's lookup slow":                   http.StatusServiceUnavailable,
		"B does not exist (NXDOMAIN)":       http.StatusOK,
		"a slow name before B, B this host": http.StatusConflict,
	} {
		t.Run(mode, func(t *testing.T) {
			targets := []Target{{Name: "a", Host: "192.0.2.10"}}
			if strings.HasPrefix(mode, "a slow name") {
				targets = append(targets, Target{Name: "slow", Host: "slow.internal", Port: 2202})
			}
			targets = append(targets, Target{Name: "b", Host: "tenant-b.internal", Port: 2202})
			logs := &lockedBuffer{}
			relay := NewRelay(newLogger(logs), targets, 4, nil)
			relay.ownAddresses = func() []netip.Addr { return nil }
			relay.knownWait = 200 * time.Millisecond
			relay.SetResolver(unresolvedResolver(mode, ip))
			req := httptest.NewRequest(http.MethodGet, relayPath+"?target=a&port=2202", nil)
			recorder := httptest.NewRecorder()
			started := time.Now()
			_, ok := relay.granted(recorder, req, true)
			status := recorder.Code
			if ok {
				status = http.StatusOK
			}
			checkUnresolvedAnswer(t, status, recorder.Body.String(), want, time.Since(started), logs.String())
		})
	}
}

// checkOwnMachineRefused: name on a chosen port is refused (403 port_not_allowed), probe and WebSocket alike (but the
// probe of a host name, which resolves nothing, is answered 200), and name on its listed port opens.
func checkOwnMachineRefused(t *testing.T, s *trial, name string) {
	t.Helper()
	for _, upgrade := range []bool{false, true} {
		status, text := s.get(name+"&port=6379", upgrade)
		switch {
		case name == "named" && !upgrade:
			// The probe is not counted, so it resolves no name: the WebSocket, which is, refuses.
			if status != http.StatusOK {
				t.Errorf("the probe of named on port 6379: %d %s", status, text)
			}
		case status != http.StatusForbidden || !strings.Contains(text, codePortNotAllowed):
			t.Errorf("%s on port 6379 (upgrade %v): %d %s", name, upgrade, status, text)
		}
	}
	if status, _ := s.get(name, true); status != http.StatusSwitchingProtocols {
		t.Errorf("%s on its listed port: %d", name, status)
	}
}

// unresolvedResolver answers for TestAKnownServerThatCannotBeResolvedIsNotLetThrough's mode: slow names wait for their
// context, B fails, does not exist, is elsewhere or (by default) is this host, ip.
func unresolvedResolver(mode string, ip netip.Addr) func(context.Context, string) ([]netip.Addr, error) {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		isB := host == "tenant-b.internal"
		switch {
		case host == "slow.internal" || (mode == "B's lookup slow" && isB):
			<-ctx.Done()
			return nil, ctx.Err()
		case strings.HasPrefix(mode, "B's lookup fails") && isB:
			return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
		case strings.HasPrefix(mode, "B does not exist") && isB:
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		case isB && !strings.HasSuffix(mode, "B this host"):
			return []netip.Addr{netip.MustParseAddr("192.0.2.77")}, nil
		}
		return []netip.Addr{ip}, nil
	}
}

// checkUnresolvedAnswer: the status is want, a 503 says access_unavailable and is logged, and the answer came in time.
func checkUnresolvedAnswer(t *testing.T, status int, body string, want int, took time.Duration, logs string) {
	t.Helper()
	unavailable := want == http.StatusServiceUnavailable
	if status != want || (unavailable && !strings.Contains(body, codeAccessUnavailable)) {
		t.Errorf("%d %s; want %d", status, body, want)
	}
	if took > 2*time.Second {
		t.Errorf("took %v", took)
	}
	if unavailable && !strings.Contains(logs, `msg="chosen port known server unresolved" server_id=`) {
		t.Errorf("not logged:\n%s", logs)
	}
}
