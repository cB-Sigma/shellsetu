package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// TestAListedServerIsDialledOnItsPort: the production dialer dials the port the server was listed with (here the
// echo server's own loopback port), and the host list says which port that is.
func TestAListedServerIsDialledOnItsPort(t *testing.T) {
	echo := echoServer(t).Addr().(*net.TCPAddr)
	logs := &lockedBuffer{}
	relay := NewRelay(newLogger(logs), []Target{{Name: "alt", Host: "127.0.0.1", Port: echo.Port}, {Name: "plain", Host: "100.64.0.10"}}, 4, nil)
	server := newRelayHTTPServer(t, relay)

	rec := get(t, newTestRouter(Deps{Relay: relay}), targetsPath)
	var body TargetsBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := []TargetBody{{ID: "alt", Name: "alt", Host: "127.0.0.1", Port: echo.Port}, {ID: "plain", Name: "plain", Host: "100.64.0.10", Port: 22}}
	if len(body.Targets) != 2 || body.Targets[0] != want[0] || body.Targets[1] != want[1] {
		t.Errorf("targets = %+v, want %+v", body.Targets, want)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(server, "alt"), nil)
	if err != nil {
		t.Fatal(err)
	}
	greetsAndEchoes(t, socket)
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForClosedLine(t, logs, `msg="relay closed" target=alt port=`+strconv.Itoa(echo.Port))
	if !strings.Contains(logs.String(), `msg="relay opened" target=alt port=`+strconv.Itoa(echo.Port)+" ") {
		t.Errorf("log:\n%s", logs)
	}
}

// TestAnUnreachablePortIsNamed: the close message of an unreachable server names the port it was dialled on.
func TestAnUnreachablePortIsNamed(t *testing.T) {
	relay := NewRelay(newTestLogger(), []Target{{Name: "alt", Host: "100.64.0.10", Port: 2222}, {Name: "plain", Host: "100.64.0.11"}}, 4,
		func(context.Context, Target) (net.Conn, error) { return nil, net.ErrClosed })
	server := newRelayHTTPServer(t, relay)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for target, port := range map[string]string{"alt": "(2222)", "plain": "(22)"} {
		socket, _, err := websocket.Dial(ctx, relayURL(server, target), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = socket.Read(ctx)
		var closed websocket.CloseError
		if !errors.As(err, &closed) || closed.Code != closeTargetUnreachable || !strings.Contains(closed.Reason, port) {
			t.Errorf("%s: close %v; want %d naming %s", target, err, closeTargetUnreachable, port)
		}
		_ = socket.CloseNow()
	}
}

// TestAPersonalConnectionTakesAPort: addr:<IP>:<port> is dialled on that port, named with it in the log, and still
// judged by the address alone against the networks.
func TestAPersonalConnectionTakesAPort(t *testing.T) {
	s, dials := personalTrial(t, testNetworks, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for id, want := range map[string]Target{
		"addr:192.0.2.10:2222":       {ID: "addr:192.0.2.10:2222", Name: "192.0.2.10:2222", Host: "192.0.2.10", Port: 2222},
		"addr:[2001:db8::5]:65535":   {ID: "addr:[2001:db8::5]:65535", Name: "[2001:db8::5]:65535", Host: "2001:db8::5", Port: 65535},
		"addr:[::ffff:192.0.2.11]:1": {ID: "addr:[::ffff:192.0.2.11]:1", Name: "192.0.2.11:1", Host: "192.0.2.11", Port: 1},
	} {
		socket, _, err := dialRelay(ctx, relayURL(s.server, id), nil)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		greetsAndEchoes(t, socket)
		_ = socket.Close(websocket.StatusNormalClosure, "")
		waitForSessions(t, s.relay, 0)
		all := dials.all()
		if got := all[len(all)-1]; got != want {
			t.Errorf("%s: dialled %+v, want %+v", id, got, want)
		}
	}
	if status, text := s.get("addr:198.51.100.7:2222", false); status != http.StatusForbidden || !strings.Contains(text, codeAddressNotAllowed) {
		t.Errorf("outside the networks on another port: %d %s", status, text)
	}
	if lines := s.logs.String(); !strings.Contains(lines, `msg="relay opened" target=192.0.2.10:2222 port=2222`) {
		t.Errorf("log:\n%s", lines)
	}
}

// TestAListedServerIsItsAddressAndPort: an address that is a listed server is refused (409) only on that server's
// port; the same address on another port is another server, a personal connection like any other.
func TestAListedServerIsItsAddressAndPort(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	s.accessService.Targets = append(s.accessService.Targets, devauth.AccessServiceTarget{ID: "peer-alt", Name: "alt-1", Host: "100.64.0.20", Port: 2200, Kind: "PEER"})
	for id, listed := range map[string]string{
		"addr:100.64.0.10": "peer-1", "addr:100.64.0.20:2200": "peer-alt",
		"addr:100.64.0.10:2222": "", "addr:100.64.0.20": "", "addr:100.64.0.20:2201": "",
	} {
		status, body := s.ticketAnswer(id)
		switch {
		case listed != "" && (status != http.StatusConflict || body["target"] != listed):
			t.Errorf("%s: %d %v; want 409 naming %s", id, status, body, listed)
		case listed == "" && (status != http.StatusOK || body["ticket"] == nil):
			t.Errorf("%s: %d %v; want a ticket", id, status, body)
		}
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %+v", dials.all())
	}
}

// TestTheAccessServiceNamesThePort: a server listed with a port is offered with it and dialled on it, the session is
// reported with it, and one listed on a port that is not one is left out and never opened.
func TestTheAccessServiceNamesThePort(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	s.accessService.Targets = append(s.accessService.Targets,
		devauth.AccessServiceTarget{ID: "peer-alt", Name: "alt-1", Host: "100.64.0.20", Port: 2200, Kind: "PEER"},
		devauth.AccessServiceTarget{ID: "peer-bad", Name: "bad-1", Host: "100.64.0.21", Port: 70000, Kind: "PEER"},
	)
	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	listed, _ := json.Marshal(body["targets"])
	if status != http.StatusOK || !strings.Contains(string(listed), `{"host":"100.64.0.20","id":"peer-alt","name":"alt-1","port":2200}`) ||
		!strings.Contains(string(listed), `{"host":"100.64.0.10","id":"peer-1","name":"stage-1","port":22}`) || strings.Contains(string(listed), "peer-bad") {
		t.Errorf("targets: %d %s", status, listed)
	}
	if !strings.Contains(s.logs.String(), "port that is not 1 to 65535; left out") {
		t.Errorf("the bad port is not logged:\n%s", s.logs)
	}
	if status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"peer-bad"}`); status != http.StatusServiceUnavailable {
		t.Errorf("a ticket for a server on port 70000: %d %v", status, body)
	}

	socket := s.carried("peer-alt", s.ticket("peer-alt"), "")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	s.carried("peer-1", s.ticket("peer-1"), "")
	if all := dials.all(); len(all) != 2 || all[0].Port != 2200 || all[0].Host != "100.64.0.20" || all[1].port() != 22 {
		t.Errorf("dialled %+v", all)
	}
	sessions := s.accessService.Sessions()
	if len(sessions) != 2 || sessions[0].Port != 2200 || sessions[1].Port != 0 {
		t.Errorf("reported %+v; want port 2200, and no port for port 22", sessions)
	}
}

// TestAnAgentMayTypeAPortInsideItsNetworks: AGENT_ALLOWED_NETWORKS judges an addr: target by its address, whatever
// the port; a listed server's pinned addresses keep its port.
func TestAnAgentMayTypeAPortInsideItsNetworks(t *testing.T) {
	policy := testPolicy()
	policy.Targets = []string{"*"}
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	a := newAgentRelay(t, policy)
	a.relay.personal = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	status, body := a.askTicket(a.agentToken(), "addr:10.2.0.9:2222", kindAgent)
	agentRefusedWith(t, "outside the agent networks on another port", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)
	status, body = a.askTicket(a.agentToken(), "addr:10.1.0.9:022", kindAgent)
	agentRefusedWith(t, "a port with a leading zero", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)

	ports := map[string]int{}
	dial := a.relay.dial
	a.relay.dial = func(ctx context.Context, target Target) (net.Conn, error) {
		a.mu.Lock()
		ports[target.Host] = target.port()
		a.mu.Unlock()
		return dial(ctx, target)
	}
	a.carried("addr:10.1.0.9:2222", a.agentTicket(a.agentToken(), "addr:10.1.0.9:2222", kindAgent), "")
	alt := a.relay.targets[serverB]
	alt.Port = 2201
	a.relay.targets[serverB] = alt
	a.carried(serverB, a.agentTicket(a.agentToken(), serverB, kindAgent), "")
	a.mu.Lock()
	defer a.mu.Unlock()
	if ports["10.1.0.9"] != 2222 || ports["10.1.0.7"] != 2201 {
		t.Errorf("dialled ports %v", ports)
	}
}

// TestEventsGiveThePortOnlyWhenItIsNot22: an event of a session on port 22 reads as it always did.
func TestEventsGiveThePortOnlyWhenItIsNot22(t *testing.T) {
	relay := NewRelay(newTestLogger(), nil, 1, nil)
	for port, want := range map[int]string{0: `"host":"192.0.2.10"}`, 22: `"host":"192.0.2.10"}`, 2222: `"host":"192.0.2.10","port":2222}`} {
		live := &liveSession{target: Target{ID: "x", Name: "x", Host: "192.0.2.10", Port: port}}
		text, err := json.Marshal(relay.sessionEvent(grant{}, live, time.Now()).Target)
		if err != nil || !strings.HasSuffix(string(text), want) {
			t.Errorf("port %d: %s %v", port, text, err)
		}
	}
}

// TestPersonalConnectionsAreRateLimited: with sign-in each ticket for a personal connection counts, refused ones
// included, personalPerMinute a minute per person; then 429 with Retry-After. Listed servers are not counted.
func TestPersonalConnectionsAreRateLimited(t *testing.T) {
	signed, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	for i := range personalPerMinute {
		id := "addr:192.0.2.10:" + strconv.Itoa(2000+i)
		if i%2 == 1 {
			id = "addr:198.51.100.7" // refused, and counted all the same
		}
		if status, body := signed.ticketAnswer(id); status == http.StatusTooManyRequests {
			t.Fatalf("ticket %d: %v", i, body)
		}
	}
	status, body := signed.ticketAnswer("addr:192.0.2.10")
	if status != http.StatusTooManyRequests || body["code"] != codePersonalLimit {
		t.Errorf("a signed-in person past the limit: %d %v", status, body)
	}
	if status, _ := signed.ticketAnswer("peer-1"); status != http.StatusOK {
		t.Errorf("a listed server past the personal limit: %d", status)
	}
	if !strings.Contains(signed.logs.String(), "reason=personal_limit") || len(dials.all()) != 0 {
		t.Errorf("log:\n%s\ndialled %v", signed.logs, dials.all())
	}
}

// TestWithoutSignInOnlySessionsCount: without sign-in the page's probes are free, and only WebSockets count, per
// client network.
func TestWithoutSignInOnlySessionsCount(t *testing.T) {
	s, _ := personalTrial(t, testNetworks, 4)
	for i := range 3 * personalPerMinute {
		if status, text := s.get("addr:192.0.2.10:"+strconv.Itoa(2000+i), false); status != http.StatusOK {
			t.Fatalf("probe %d: %d %s", i, status, text)
		}
	}
	req := httptest.NewRequest(http.MethodGet, relayPath, nil)
	req.RemoteAddr = "192.0.2.200:4000"
	for i := range personalPerMinute {
		if !s.relay.personalAllowed(httptest.NewRecorder(), req, nil) {
			t.Fatalf("session %d refused", i)
		}
	}
	refused := httptest.NewRecorder()
	if s.relay.personalAllowed(refused, req, nil) || refused.Code != http.StatusTooManyRequests || refused.Header().Get("Retry-After") != "60" {
		t.Errorf("past the limit: %d %v", refused.Code, refused.Header())
	}
}

// TestPersonalLimitKeysIPv6ByNetwork (review PoC): addresses rotated within one IPv6 /64 are one client; another /64,
// or another IPv4 address, is another.
func TestPersonalLimitKeysIPv6ByNetwork(t *testing.T) {
	relay := NewRelay(newTestLogger(), nil, 4, nil)
	from := func(address string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, relayPath, nil)
		req.RemoteAddr = address
		return req
	}
	allowed := 0
	for i := range 100 {
		if relay.personalAllowed(httptest.NewRecorder(), from(fmt.Sprintf("[2001:db8:1:2::%x]:4000", 0x1000+i)), nil) {
			allowed++
		}
	}
	if allowed != personalPerMinute {
		t.Errorf("addresses rotated within one /64: %d allowed, want %d", allowed, personalPerMinute)
	}
	for _, other := range []string{"[2001:db8:1:3::1]:4000", "192.0.2.1:4000", "192.0.2.2:4000"} {
		if !relay.personalAllowed(httptest.NewRecorder(), from(other), nil) {
			t.Errorf("%s was refused for another client's requests", other)
		}
	}
	signed := accessapi.Person{Email: "ada@example.test", Principal: "sub-ada"}
	renamed := accessapi.Person{Email: "ada.renamed@example.test", Principal: "sub-ada"}
	if relay.personalKey(nil, &signed) != relay.personalKey(nil, &renamed) {
		t.Error("a signed-in person is not counted by their stable ID")
	}
}

// TestPersonalLimiterMakesRoom: a full limiter forgets the quiet and then the longest-idle key; a newcomer is never
// refused for room, and a key at its limit stays refused.
func TestPersonalLimiterMakesRoom(t *testing.T) {
	var limiter personalLimiter
	now := time.Now()
	for i := range maxPersonalKeys {
		limiter.allow("k"+strconv.Itoa(i), now.Add(time.Duration(i)*time.Microsecond))
	}
	for range personalPerMinute {
		limiter.allow("busy", now.Add(time.Second))
	}
	if !limiter.allow("newcomer", now.Add(2*time.Second)) || len(limiter.recent) > maxPersonalKeys {
		t.Fatalf("a newcomer to a full limiter was refused, or it grew past its bound: %d", len(limiter.recent))
	}
	if _, kept := limiter.recent["k0"]; kept {
		t.Error("the longest-idle key was kept")
	}
	if limiter.allow("busy", now.Add(3*time.Second)) {
		t.Error("a key at its limit was allowed")
	}
	if !limiter.allow("k5", now.Add(2*time.Minute)) || len(limiter.recent) == 0 {
		t.Error("a key was refused after its minute")
	}
}

// TestTheTicketSaysThePortAuthorized: the relay dials the port the access service's authorization names (22 when
// it names none), whatever its list said, and the ticket tells the page and the command-line client that port.
func TestTheTicketSaysThePortAuthorized(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true, wrap: func(d Directory) Directory { return portSwap{Directory: d, id: "peer-1", port: 2222} }})
	dials := recordDials(s.relay, echoServer(t).Addr().String())
	status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"peer-1"}`)
	if status != http.StatusOK || body["port"] != float64(2222) {
		t.Fatalf("listed on 22, allowed on 2222: %d %v", status, body)
	}
	if _, plain := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"peer-2"}`); plain["port"] != float64(22) {
		t.Errorf("a server allowed without a port: %v", plain)
	}
	socket := s.carried("peer-1", body["ticket"].(string), "")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	if all := dials.all(); len(all) != 1 || all[0].port() != 2222 {
		t.Errorf("dialled %+v", all)
	}
	if calls := s.accessService.Calls(); calls["targets"] != 0 {
		t.Errorf("the list was asked for a ticket: %v", calls)
	}
}

// portSwap is an access service that allows id on port while its list keeps id's own port.
type portSwap struct {
	Directory
	id   string
	port int
}

func (p portSwap) Authorize(ctx context.Context, who accessapi.Person, targetID string) (accessapi.Target, error) {
	allowed, err := p.Directory.Authorize(ctx, who, targetID)
	if targetID == p.id {
		allowed.Port = p.port
	}
	return allowed, err
}
