package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

func newLogger(out io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// The networks the tests allow: documentation ranges, plus the carrier-grade range the fake access service's servers are
// in, so that a listed server's address is one the networks would otherwise let through.
var testNetworks = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// everyAddress is what SSH_ALLOWED_NETWORKS=0.0.0.0/0,::/0 gives the relay.
var everyAddress = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// dialLog records what the relay dialled.
type dialLog struct {
	mu      sync.Mutex
	targets []Target
}

func (d *dialLog) add(target Target) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.targets = append(d.targets, target)
}

func (d *dialLog) all() []Target {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Target{}, d.targets...)
}

// recordDials makes relay note every target it dials, and send it to the echo server at addr.
func recordDials(relay *Relay, addr string) *dialLog {
	dials := &dialLog{}
	relay.dial = func(ctx context.Context, target Target) (net.Conn, error) {
		dials.add(target)
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", addr)
	}
	return dials
}

// personalSignedIn is the signed-in relay with personal connections to networks.
func personalSignedIn(t *testing.T, options signedInOptions, networks []netip.Prefix) (*signedIn, *dialLog) {
	t.Helper()
	options.infoOnly = true
	s := newSignedIn(t, options)
	s.relay.personal = networks
	return s, recordDials(s.relay, echoServer(t).Addr().String())
}

func (s *signedIn) ticketAnswer(target string) (int, map[string]any) {
	s.t.Helper()
	body, _ := json.Marshal(map[string]string{"target": target})
	return s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), string(body))
}

func sameCalls(a, b map[string]int) bool {
	return a["targets"] == b["targets"] && a["authorize"] == b["authorize"] && a["sessions"] == b["sessions"]
}

// TestPersonalConnectionsAreOffByDefault: without networks an "addr:" ID is a server like any other, which nobody
// lists: the access service is asked as for any ID and says no, SSH_TARGETS knows no such name, and the page is told
// of no personal connections.
func TestPersonalConnectionsAreOffByDefault(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	if status, body := s.ticketAnswer("addr:192.0.2.10"); status != http.StatusForbidden || body["code"] != codeAccessRefused || body["reason"] != "NOT_A_SERVER" {
		t.Errorf("with the access service: %d %v", status, body)
	}
	if calls := s.accessService.Calls(); calls["authorize"] != 1 || calls["targets"] != 0 {
		t.Errorf("calls = %v; the ID goes to authorize like any other", calls)
	}
	if _, body := s.request(http.MethodGet, "/api/v1/config", "", ""); body["personalConnections"] != nil {
		t.Errorf("config = %v", body)
	}

	plain := newSignedIn(t, signedInOptions{withoutDirectory: true})
	if status, body := plain.ticketAnswer("addr:192.0.2.10"); status != http.StatusNotFound || body["code"] != codeUnknownTarget {
		t.Errorf("with SSH_TARGETS: %d %v", status, body)
	}

	server := relayServer(t, echoServer(t).Addr().String(), 4)
	response, err := http.Get(server.URL + "/api/v1/relay?target=addr:192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusNotFound || !strings.Contains(string(text), codeUnknownTarget) {
		t.Errorf("without sign-in: %d %s", response.StatusCode, text)
	}
	if rec := get(t, newTestRouter(Deps{}), "/api/v1/config"); strings.Contains(rec.Body.String(), "personalConnections") {
		t.Errorf("config = %s", rec.Body)
	}
}

// TestThePageIsToldOnlyThatPersonalConnectionsExist: a boolean, never the networks; and not while the sign-in
// settings are broken.
func TestThePageIsToldOnlyThatPersonalConnectionsExist(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
	status, body := s.request(http.MethodGet, "/api/v1/config", "", "")
	raw, _ := json.Marshal(body)
	if status != http.StatusOK || body["personalConnections"] != true || strings.Contains(string(raw), "192.0.2") || strings.Contains(string(raw), "100.64") {
		t.Errorf("config = %d %s", status, raw)
	}
	rec := get(t, newTestRouter(Deps{PersonalNetworks: testNetworks}), "/api/v1/config")
	if !strings.Contains(rec.Body.String(), `"personalConnections":true`) || strings.Contains(rec.Body.String(), "192.0.2") {
		t.Errorf("without sign-in: %s", rec.Body)
	}
	rec = get(t, newTestRouter(Deps{PersonalNetworks: testNetworks, Access: &Access{Broken: true}}), "/api/v1/config")
	if strings.Contains(rec.Body.String(), "personalConnections") {
		t.Errorf("broken sign-in: %s", rec.Body)
	}
}

var sessionLine = regexp.MustCompile(`session=[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)

// TestAPersonalConnectionBypassesTheAccessService: an address in the allowed networks that is not a listed server is
// carried to exactly that address; the access service is asked for the person's servers (to know that it is not one
// of them) and for nothing else, records no session and hears of none in a heartbeat; and the relay's own log names
// the person, the device, the address and the session, with no token or ticket in it.
func TestAPersonalConnectionBypassesTheAccessService(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{heartbeatEvery: 20 * time.Millisecond}, testNetworks)
	before := s.accessService.Calls()
	token := s.issuer.UserToken()
	status, body := s.request(http.MethodPost, ticketsPath, token, `{"target":"addr:192.0.2.10"}`)
	ticket, _ := body["ticket"].(string)
	if status != http.StatusOK || ticket == "" {
		t.Fatalf("ticket: %d %v", status, body)
	}
	socket, _, err := s.dial("addr:192.0.2.10", ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	greetsAndEchoes(t, socket)
	if got := dials.all(); len(got) != 1 || got[0].Host != "192.0.2.10" || got[0].ID != "addr:192.0.2.10" {
		t.Errorf("dialled %+v, want exactly 192.0.2.10", got)
	}

	// Several heartbeats later the access service has heard of no session: a heartbeat with nothing to say is not even sent.
	time.Sleep(150 * time.Millisecond)
	s.hasHeardOfNoSession(before)

	// A listed session beside it is reported, and the personal one is still in no heartbeat.
	s.reportsOnlyAListedSession()

	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForClosedLine(t, s.logs, `msg="relay closed" target=192.0.2.10`)
	logs := s.logs.String()
	for _, line := range strings.Split(logs, "\n") {
		signedInLineNamesThePersonAndTheSession(t, line)
	}
	if !strings.Contains(logs, `msg="relay opened" target=192.0.2.10`) {
		t.Errorf("no opened line:\n%s", logs)
	}
	if strings.Contains(logs, token) || strings.Contains(logs, ticket) || strings.Contains(logs, testCredential) {
		t.Errorf("a token, ticket or credential is in the log:\n%s", logs)
	}
	if final := s.accessService.Calls(); final["sessions"] != before["sessions"]+1 || final["authorize"] != before["authorize"]+1 {
		t.Errorf("calls %v: only the listed session is authorized and recorded", final)
	}
}

// greetsAndEchoes reads the server's greeting through the relay, writes a line and reads it back.
func greetsAndEchoes(t *testing.T, socket *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		t.Fatalf("greeting = %q, %v", greeting, err)
	}
	if err := socket.Write(ctx, websocket.MessageBinary, []byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if _, echoed, err := socket.Read(ctx); err != nil || string(echoed) != "echo:hello\n" {
		t.Fatalf("echo = %q, %v", echoed, err)
	}
}

// hasHeardOfNoSession: since before, the access service was asked for the person's servers once and for nothing
// else, and neither it nor the relay's book holds a session.
func (s *signedIn) hasHeardOfNoSession(before map[string]int) {
	s.t.Helper()
	after := s.accessService.Calls()
	if after["targets"] != before["targets"]+1 || after["authorize"] != before["authorize"] || after["sessions"] != before["sessions"] {
		s.t.Errorf("calls before %v, after %v: want one more targets and nothing else", before, after)
	}
	if sessions := s.accessService.Sessions(); len(sessions) != 0 || s.accessService.Heartbeats() != 0 || s.relay.book.count() != 0 {
		s.t.Errorf("the access service holds %+v after %d heartbeats; the relay's book has %d", sessions, s.accessService.Heartbeats(), s.relay.book.count())
	}
}

// reportsOnlyAListedSession opens a listed session, waits for the access service to record it, checks it is the only
// one the relay reports, and closes it.
func (s *signedIn) reportsOnlyAListedSession() {
	s.t.Helper()
	listed := s.open("peer-1")
	s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })
	if open, _ := s.relay.book.snapshot(); len(open) != 1 {
		s.t.Errorf("the relay reports %v; want only the listed session", open)
	}
	_ = listed.Close(websocket.StatusNormalClosure, "")
}

// waitForClosedLine waits until logs holds line.
func waitForClosedLine(t *testing.T, logs *lockedBuffer, line string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), line) {
		if time.Now().After(deadline) {
			t.Fatalf("no closed line:\n%s", logs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// signedInLineNamesThePersonAndTheSession checks one line of the relay's log, where it is about the session to
// 192.0.2.10: the person, the device and the session are named, and the closed line carries the counts.
func signedInLineNamesThePersonAndTheSession(t *testing.T, line string) {
	t.Helper()
	if !strings.Contains(line, "target=192.0.2.10") || !strings.Contains(line, "msg=\"relay ") {
		return
	}
	for _, want := range []string{"personal=true", "user=" + testUser, "client=127.0.0.1"} {
		if !strings.Contains(line, want) {
			t.Errorf("line lacks %s: %s", want, line)
		}
	}
	if !sessionLine.MatchString(line) {
		t.Errorf("line names no session: %s", line)
	}
	if !strings.Contains(line, "relay closed") {
		return
	}
	for _, want := range []string{"duration_ms=", "bytes_to_server=" + strconv.Itoa(len(testClientBanner)+6), "bytes_to_browser=" + strconv.Itoa(len(testServerHello)+len("echo:hello\n")), "browser_silent=false"} {
		if !strings.Contains(line, want) {
			t.Errorf("closed line lacks %s: %s", want, line)
		}
	}
}

// TestPersonalAddressesOutsideTheRulesAreRefused: each class the relay never dials, whatever the networks say, and
// everything outside the networks. Nothing is dialled and no ticket is issued.
func TestPersonalAddressesOutsideTheRulesAreRefused(t *testing.T) {
	cases := []struct {
		name, id string
		networks []netip.Prefix
		status   int
		code     string
		says     string
	}{
		{"outside the networks", "addr:198.51.100.7", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "not in the networks"},
		{"IPv6 outside the networks", "addr:2001:db9::1", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "not in the networks"},
		{"just past the network", "addr:192.0.3.0", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "not in the networks"},
		{"loopback", "addr:127.0.0.1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "loopback"},
		{"loopback, another one", "addr:127.8.9.10", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "loopback"},
		{"IPv6 loopback", "addr:::1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "loopback"},
		{"IPv4-mapped loopback", "addr:::ffff:127.0.0.1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "loopback"},
		{"IPv4-mapped loopback in hex", "addr:::ffff:7f00:1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "loopback"},
		{"IPv4-mapped address outside the networks", "addr:::ffff:198.51.100.7", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "not in the networks"},
		{"IPv4-mapped address is not in an IPv6 network", "addr:::ffff:198.51.100.7", []netip.Prefix{netip.MustParsePrefix("::/0")}, http.StatusForbidden, codeAddressNotAllowed, "not in the networks"},
		{"link-local", "addr:169.254.169.254", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "link-local"},
		{"IPv4-mapped link-local", "addr:::ffff:169.254.169.254", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "link-local"},
		{"IPv6 link-local", "addr:fe80::1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "link-local"},
		{"multicast", "addr:224.0.0.1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "multicast"},
		{"IPv6 multicast", "addr:ff02::1", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "multicast"},
		{"broadcast", "addr:255.255.255.255", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "broadcast"},
		{"unspecified", "addr:0.0.0.0", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "unspecified"},
		{"IPv6 unspecified", "addr:::", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "unspecified"},
		{"the relay's own address", "addr:192.0.2.99", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "this service itself"},
		{"a zone", "addr:fe80::1%eth0", everyAddress, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a zone on a global address", "addr:2001:db8::1%eth0", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a host name", "addr:db-1.internal.example", everyAddress, http.StatusBadRequest, codeAddressInvalid, "not a host name"},
		{"port 22 written out", "addr:192.0.2.10:22", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a bracketed address on port 22", "addr:[2001:db8::1]:22", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"loopback on port 22", "addr:[::1]:22", everyAddress, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a port with a leading zero", "addr:192.0.2.10:022", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"port 0", "addr:192.0.2.10:0", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"port 65536", "addr:192.0.2.10:65536", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"an IPv6 address with a port and no brackets", "addr:::ffff:192.0.2.10:2222", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"an IPv4 address in brackets", "addr:[192.0.2.10]:2222", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a space before the port", "addr:192.0.2.10: 2222", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a range", "addr:192.0.2.10:2200-2299", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a mapped address with a port outside the networks", "addr:[::ffff:198.51.100.7]:2222", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "not in the networks"},
		{"loopback on another port", "addr:127.0.0.1:6379", everyAddress, http.StatusForbidden, codeAddressNotAllowed, "loopback"},
		{"the relay's own address on another port", "addr:192.0.2.99:8080", testNetworks, http.StatusForbidden, codeAddressNotAllowed, "this service itself"},
		{"a network", "addr:192.0.2.0/24", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"a number", "addr:3221225994", everyAddress, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"octal-looking octets", "addr:0300.0.02.012", everyAddress, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"nothing", "addr:", everyAddress, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
		{"spaces", "addr: 192.0.2.10", testNetworks, http.StatusBadRequest, codeAddressInvalid, "not an IP address"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, dials := personalSignedIn(t, signedInOptions{}, c.networks)
			s.relay.ownAddresses = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.99")} }
			status, body := s.ticketAnswer(c.id)
			message, _ := body["message"].(string)
			if status != c.status || body["code"] != c.code || !strings.Contains(message, c.says) || body["ticket"] != nil {
				t.Errorf("%s: %d %v; want %d %s saying %q", c.id, status, body, c.status, c.code, c.says)
			}
			if calls := s.accessService.Calls(); calls["targets"] != 0 || calls["authorize"] != 0 || calls["sessions"] != 0 {
				t.Errorf("the access service was asked about a refused address: %v", calls)
			}
			if len(dials.all()) != 0 {
				t.Errorf("dialled %+v", dials.all())
			}
		})
	}
}

// TestAnIPv4MappedAddressIsDialledAsTheIPv4AddressItIs: in the networks, the mapped form is judged and dialled as
// the IPv4 address, never as an IPv6 one.
func TestAnIPv4MappedAddressIsDialledAsTheIPv4AddressItIs(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	const id = "addr:::ffff:192.0.2.10"
	socket, _, err := s.dial("addr%3A%3A%3Affff%3A192.0.2.10", s.ticket(id))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	deadline := time.Now().Add(5 * time.Second)
	for len(dials.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := dials.all(); len(got) != 1 || got[0].Host != "192.0.2.10" || got[0].Name != "192.0.2.10" {
		t.Errorf("dialled %+v, want 192.0.2.10", got)
	}
	// A mapped form of a listed server's address is that listed server.
	if status, body := s.ticketAnswer("addr:::ffff:100.64.0.11"); status != http.StatusConflict || body["target"] != "peer-2" {
		t.Errorf("mapped listed address: %d %v", status, body)
	}
}

// TestAListedServersAddressIsRefusedOnThePersonalPath: with an access service the person's servers are read as for
// the host list, and an address among them is answered with the listed server's ID instead of a ticket.
func TestAListedServersAddressIsRefusedOnThePersonalPath(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	status, body := s.ticketAnswer("addr:100.64.0.11")
	if status != http.StatusConflict || body["code"] != codeListedTarget || body["target"] != "peer-2" || body["ticket"] != nil {
		t.Errorf("listed address: %d %v", status, body)
	}
	if calls := s.accessService.Calls(); calls["targets"] != 1 || calls["authorize"] != 0 || calls["sessions"] != 0 {
		t.Errorf("calls = %v; want the list read once", calls)
	}
	// The listed ID then goes the listed way: authorized and recorded.
	socket := s.open("peer-2")
	defer socket.CloseNow()
	sessions := s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })
	if sessions[0].TargetID != "peer-2" || len(dials.all()) != 1 || dials.all()[0].Host != "100.64.0.11" {
		t.Errorf("recorded %+v, dialled %+v", sessions, dials.all())
	}
	// A server the access service took away from the person is not in their list any more: its address is then an address like
	// any other inside the networks (docs/GUIDE.md, "what this means for security").
	s.accessService.Revoke("peer-2", true)
	if status, body := s.ticketAnswer("addr:100.64.0.11"); status != http.StatusOK {
		t.Errorf("after the server left the list: %d %v", status, body)
	}
}

// TestAListedServersAddressIsRefusedWithSSHTargets: the same without an access service, with sign-in and without.
func TestAListedServersAddressIsRefusedWithSSHTargets(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{withoutDirectory: true}, testNetworks)
	if status, body := s.ticketAnswer("addr:100.64.0.10"); status != http.StatusConflict || body["code"] != codeListedTarget || body["target"] != "box" {
		t.Errorf("signed in: %d %v", status, body)
	}
	socket, _, err := s.dial("addr:100.64.0.9", s.ticket("addr:100.64.0.9"))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	deadline := time.Now().Add(5 * time.Second)
	for len(dials.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := dials.all(); len(got) != 1 || got[0].Host != "100.64.0.9" {
		t.Errorf("dialled %+v", got)
	}

	trial, trialDials := personalTrial(t, testNetworks, 4)
	for _, upgrade := range []bool{false, true} {
		status, text := trial.get("addr:100.64.0.10", upgrade)
		if status != http.StatusConflict || !strings.Contains(text, `"code":"listed_target"`) || !strings.Contains(text, `"target":"box"`) {
			t.Errorf("without sign-in (upgrade %v): %d %s", upgrade, status, text)
		}
	}
	if len(trialDials.all()) != 0 {
		t.Errorf("dialled %+v", trialDials.all())
	}
}

// TestWithoutTheAccessServiceThePersonalPathIsClosed: when the person's servers cannot be read, the address may be
// one of them, so nothing is opened; and when the access service knows no such person or device, likewise.
func TestWithoutTheAccessServiceThePersonalPathIsClosed(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	s.accessServiceDown.Store(true)
	if status, body := s.ticketAnswer("addr:192.0.2.10"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable || body["ticket"] != nil {
		t.Errorf("the access service down: %d %v", status, body)
	}
	s.accessServiceDown.Store(false)
	s.accessService.SetUnavailable(true)
	if status, body := s.ticketAnswer("addr:192.0.2.10"); status != http.StatusServiceUnavailable || body["code"] != codeAccessUnavailable {
		t.Errorf("the access service cannot decide: %d %v", status, body)
	}
	s.accessService.SetUnavailable(false)
	s.accessService.Email = "someone-else@example.test"
	if status, body := s.ticketAnswer("addr:192.0.2.10"); status != http.StatusForbidden || body["code"] != codeAccessRefused || body["reason"] != "IDENTITY_MISMATCH" {
		t.Errorf("the access service does not know the person: %d %v", status, body)
	}
	if len(dials.all()) != 0 {
		t.Errorf("dialled %+v", dials.all())
	}
}

// TestAPersonalTicketFollowsTheTicketRules: the sign-in is required, and the ticket works once, for that address.
func TestAPersonalTicketFollowsTheTicketRules(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
	if status, body := s.request(http.MethodPost, ticketsPath, "", `{"target":"addr:192.0.2.10"}`); status != http.StatusUnauthorized || body["code"] != codeSignInRequired {
		t.Errorf("without a token: %d %v", status, body)
	}
	if status, _ := s.request(http.MethodPost, ticketsPath, "not-a-token", `{"target":"addr:192.0.2.10"}`); status != http.StatusUnauthorized {
		t.Errorf("with a bad token: %d", status)
	}
	if _, response, err := s.dial("addr:192.0.2.10", ""); err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a ticket: %v %v", response, err)
	}
	// For another address, and for a listed server, the ticket is worth nothing; and then it is used up.
	ticket := s.ticket("addr:192.0.2.10")
	if _, response, err := s.dial("addr:192.0.2.11", ticket); err == nil || response.StatusCode != http.StatusUnauthorized {
		t.Errorf("another address: %v", err)
	}
	if _, response, err := s.dial("addr:192.0.2.10", ticket); err == nil || response.StatusCode != http.StatusUnauthorized {
		t.Errorf("a used ticket: %v", err)
	}
	listed := s.ticket("peer-1")
	if _, response, err := s.dial("addr:192.0.2.10", listed); err == nil || response.StatusCode != http.StatusUnauthorized {
		t.Errorf("a listed server's ticket for an address: %v", err)
	}
	socket, _, err := s.dial("addr:192.0.2.10", s.ticket("addr:192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	_ = socket.CloseNow()
}

// TestAnAccessServiceCannotListAServerUnderAnAddressID: such an ID would never reach the access service again, so
// the server is not offered.
func TestAnAccessServiceCannotListAServerUnderAnAddressID(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
	s.accessService.Targets = append(s.accessService.Targets, devauth.AccessServiceTarget{ID: "addr:192.0.2.50", Name: "trick", Host: "192.0.2.50", Kind: "PEER"})
	_, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "trick") || !strings.Contains(string(raw), "stage-1") {
		t.Errorf("targets = %s", raw)
	}
}

// trial is the relay without sign-in and with personal connections.
type trial struct {
	t      *testing.T
	server *httptest.Server
	relay  *Relay
	logs   *lockedBuffer
}

func personalTrial(t *testing.T, networks []netip.Prefix, maxSessions int) (*trial, *dialLog) {
	t.Helper()
	logs := &lockedBuffer{}
	relay := NewRelay(newLogger(logs), []Target{{Name: "box", Host: "100.64.0.10"}, {Name: "named", Host: "db.internal.example"}}, maxSessions, nil)
	dials := recordDials(relay, echoServer(t).Addr().String())
	server := httptest.NewServer(NewRouter(Deps{Logger: newLogger(logs), Relay: relay, PersonalNetworks: networks}))
	t.Cleanup(server.Close)
	return &trial{t: t, server: server, relay: relay, logs: logs}, dials
}

// get asks the relay for target as a probe, or as a handshake that is expected to be refused.
func (s *trial) get(target string, upgrade bool) (int, string) {
	s.t.Helper()
	if upgrade {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		socket, response, err := dialRelay(ctx, relayURL(s.server, target), nil)
		if err == nil {
			_ = socket.CloseNow()
			return http.StatusSwitchingProtocols, ""
		}
		if response == nil {
			s.t.Fatalf("%s: %v", target, err)
		}
		text, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(text)
	}
	response, err := http.Get(s.server.URL + "/api/v1/relay?target=" + target)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	text, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(text)
}

// TestPersonalConnectionsWithoutSignIn: where an administrator set the networks on a service without sign-in, the
// same rules hold for the probe and for the session, the session cap applies, and the log names the address and the
// session (there is no person to name).
func TestPersonalConnectionsWithoutSignIn(t *testing.T) {
	s, dials := personalTrial(t, testNetworks, 1)
	if status, text := s.get("addr:192.0.2.10", false); status != http.StatusOK || !strings.Contains(text, `"available":true`) {
		t.Errorf("probe of an allowed address: %d %s", status, text)
	}
	s.refusesAddressesOutsideTheRules()
	if status, text := s.get("addr:db.internal.example", true); status != http.StatusBadRequest || !strings.Contains(text, codeAddressInvalid) {
		t.Errorf("a name: %d %s", status, text)
	}
	if len(dials.all()) != 0 {
		t.Fatalf("a probe or a refusal dialled %+v", dials.all())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(s.server, "addr:2001:db8::7"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		t.Fatalf("greeting = %q, %v", greeting, err)
	}
	if got := dials.all(); len(got) != 1 || got[0].Host != "2001:db8::7" {
		t.Errorf("dialled %+v", got)
	}
	// The one slot is taken: the cap counts a personal connection like any other.
	s.isOverTheCap()
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForSessions(t, s.relay, 0)
	waitForClosedLine(t, s.logs, `msg="relay closed" target=2001:db8::7`)
	for _, line := range strings.Split(s.logs.String(), "\n") {
		trialLineNamesTheSessionAndNoPerson(t, line)
	}
	// Listed servers are what they were.
	s.knowsItsListedServers()
}

// refusesAddressesOutsideTheRules: the probe and the handshake both refuse an address outside the networks and the
// classes the relay never dials.
func (s *trial) refusesAddressesOutsideTheRules() {
	s.t.Helper()
	for _, target := range []string{"addr:198.51.100.7", "addr:127.0.0.1", "addr:%3A%3Affff%3A127.0.0.1", "addr:169.254.169.254"} {
		for _, upgrade := range []bool{false, true} {
			if status, text := s.get(target, upgrade); status != http.StatusForbidden || !strings.Contains(text, codeAddressNotAllowed) {
				s.t.Errorf("%s (upgrade %v): %d %s", target, upgrade, status, text)
			}
		}
	}
}

// isOverTheCap: with every slot taken, neither another personal connection nor the probe of a listed server gets in.
func (s *trial) isOverTheCap() {
	s.t.Helper()
	if status, text := s.get("addr:192.0.2.10", true); status != http.StatusServiceUnavailable || !strings.Contains(text, codeRelayBusy) {
		s.t.Errorf("over the cap: %d %s", status, text)
	}
	if status, _ := s.get("box", false); status != http.StatusServiceUnavailable {
		s.t.Errorf("probe of a listed server over the cap: %d", status)
	}
}

// trialLineNamesTheSessionAndNoPerson checks one line of the relay's log, where it says a session opened or closed.
func trialLineNamesTheSessionAndNoPerson(t *testing.T, line string) {
	t.Helper()
	if !strings.Contains(line, `msg="relay opened"`) && !strings.Contains(line, `msg="relay closed"`) {
		return
	}
	if !strings.Contains(line, "personal=true") || !sessionLine.MatchString(line) || strings.Contains(line, "user=") {
		t.Errorf("line: %s", line)
	}
}

// knowsItsListedServers: a listed server is probed as before, and a name nobody lists is unknown.
func (s *trial) knowsItsListedServers() {
	s.t.Helper()
	if status, _ := s.get("box", false); status != http.StatusOK {
		s.t.Errorf("probe of a listed server: %d", status)
	}
	if status, text := s.get("nope", false); status != http.StatusNotFound || !strings.Contains(text, codeUnknownTarget) {
		s.t.Errorf("an unknown name: %d %s", status, text)
	}
}

// TestAPersonalConnectionIsPingedLikeAnyOther: a browser that stops answering is dropped with the usual close code.
func TestAPersonalConnectionIsPingedLikeAnyOther(t *testing.T) {
	s, _ := personalTrial(t, testNetworks, 4)
	s.relay.pingEvery, s.relay.pongWait = 20*time.Millisecond, 60*time.Millisecond
	s.relay.dial = func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", silentServer(t).Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(s.server, "addr:192.0.2.10"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	// A WebSocket client answers pings only while it reads. This one does not read until the relay has given up.
	time.Sleep(300 * time.Millisecond)
	if err = readUntilClosed(ctx, socket); websocket.CloseStatus(err) != closeBrowserSilent {
		t.Errorf("close = %v, want code %d", err, closeBrowserSilent)
	}
	waitForSessions(t, s.relay, 0)
}

// TestAnUnreachablePersonalAddressClosesWithTheUsualCode: 4001, as for a listed server.
func TestAnUnreachablePersonalAddressClosesWithTheUsualCode(t *testing.T) {
	s, _ := personalTrial(t, testNetworks, 4)
	s.relay.dial = func(context.Context, Target) (net.Conn, error) { return nil, io.ErrUnexpectedEOF }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, relayURL(s.server, "addr:192.0.2.10"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if code := closeCode(t, socket); code != closeTargetUnreachable {
		t.Errorf("close code = %d", code)
	}
}

// TestTheRelaysOwnAddressesAreKnown: the default reads the machine's interfaces, loopback among them.
func TestTheRelaysOwnAddressesAreKnown(t *testing.T) {
	own := localAddresses()
	found := false
	for _, addr := range own {
		found = found || addr.IsLoopback()
		if addr.Is4In6() {
			t.Errorf("%v is not unmapped", addr)
		}
	}
	if !found {
		t.Skipf("no loopback interface among %v", own)
	}
}

// TestListedAtComparesAddressesNotText: a listed host written another way is still that address; a DNS name never
// matches.
func TestListedAtComparesAddressesNotText(t *testing.T) {
	listed := []Target{{ID: "name", Host: "db.internal.example"}, {ID: "six", Host: "2001:DB8:0:0::7"}, {ID: "mapped", Host: "::ffff:192.0.2.5"}}
	for address, want := range map[string]string{"2001:db8::7": "six", "192.0.2.5": "mapped", "192.0.2.6": ""} {
		if got := listedAt(listed, netip.AddrPortFrom(netip.MustParseAddr(address), 22)); got != want {
			t.Errorf("listedAt(%s) = %q, want %q", address, got, want)
		}
	}
}

// TestListedAtComparesPortsToo: a listed server is its address and its port; the same address on another port is
// another server, and a listed server on another port is found only on that port.
func TestListedAtComparesPortsToo(t *testing.T) {
	listed := []Target{{ID: "plain", Host: "192.0.2.5"}, {ID: "alt", Host: "192.0.2.6", Port: 2222}, {ID: "six", Host: "2001:db8::7", Port: 22}}
	cases := map[string]string{
		"192.0.2.5:22": "plain", "192.0.2.5:2222": "", "192.0.2.6:2222": "alt", "192.0.2.6:22": "",
		"[2001:db8::7]:22": "six", "[2001:db8::7]:2200": "",
	}
	for endpoint, want := range cases {
		if got := listedAt(listed, netip.MustParseAddrPort(endpoint)); got != want {
			t.Errorf("listedAt(%s) = %q, want %q", endpoint, got, want)
		}
	}
}
