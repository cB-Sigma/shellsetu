package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/logcontract"
)

// The relay's lines whose every documented field these scenarios produce (relay refused: all but err, which only a
// broken WebSocket handshake writes).
var coveredLines = []string{
	"relay opened", "relay closed", "relay target unreachable", "certificate issued", "access refused", "access service unreachable",
	logAgentRefused, "agent addresses dropped", "agent target unresolved",
}

// TestTheRelaysLogLinesMatchDocsLOGS: the relay's own lines, as it writes them in real sessions (signed in, with and
// without an access service, listed and personal, with a certificate it issued, refused, unreachable), against
// docs/LOGS.md: each line at its documented level, each field documented and of its documented type, and every
// documented field of the lines above produced at least once. A field renamed, dropped or retyped fails here.
func TestTheRelaysLogLinesMatchDocsLOGS(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := logcontract.Seen{}
	for name, scenario := range map[string]func(*testing.T) string{
		"without an access service": loggedWithoutDirectory, "with an access service": loggedWithDirectory, "with agents": loggedWithAgents,
		"on other ports": loggedOnOtherPorts, "with agents of the relay's": loggedWithRelayAgents, "with people via clients": loggedWithPeopleViaClients,
	} {
		for _, problem := range doc.Check(scenario(t), seen) {
			t.Errorf("%s: %s", name, problem)
		}
	}
	for _, missing := range doc.Missing(seen, coveredLines...) {
		t.Errorf("no scenario produced %s: dropped from the code, or a scenario is missing", missing)
	}
	for _, missing := range doc.Missing(seen, logRefused) {
		if missing != logRefused+": err" {
			t.Errorf("no scenario produced %s", missing)
		}
	}
}

// jsonLogs makes the relay log JSON lines, as in production, into a buffer of the test.
func jsonLogs(relay *Relay) *lockedBuffer {
	logs := &lockedBuffer{}
	relay.logger = slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	return logs
}

// loggedWithoutDirectory: sign-in without an access service and with personal connections, where the log names
// the person. A certificate is issued and a session claims it; a personal session; refusals; a server that is down.
func loggedWithoutDirectory(t *testing.T) string {
	s, _ := personalSignedIn(t, signedInOptions{withoutDirectory: true}, testNetworks)
	logs := jsonLogs(s.relay)
	s.withVault(testRole)
	_, certificate := s.signed(s.issuer.UserToken())

	listed := s.carried(configured, s.claimedTicket(configured, claimFor(certificate)...), "")
	_ = listed.Close(websocket.StatusNormalClosure, "")
	personal, _, err := s.dial("addr:192.0.2.10", s.ticket("addr:192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	greetsAndEchoes(t, personal)
	_ = personal.Close(websocket.StatusNormalClosure, "")
	waitForSessions(t, s.relay, 0)

	s.ticketAnswer("addr:198.51.100.7")
	if _, _, err := s.dial(configured, "not-a-ticket"); err == nil {
		t.Error("a session opened without a ticket")
	}
	s.request(http.MethodGet, relayPath+"?target=box", "", "", "Origin", "https://elsewhere.example.com")

	s.relay.dial = func(context.Context, Target) (net.Conn, error) { return nil, errors.New("connection refused") }
	down, _, err := s.dial(configured, s.ticket(configured))
	if err != nil {
		t.Fatal(err)
	}
	closeCode(t, down)
	waitForSessions(t, s.relay, 0)
	return logs.String()
}

// loggedWithDirectory: with an access service the opened line names its session; it refuses a server, and then
// cannot be reached.
func loggedWithDirectory(t *testing.T) string {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	logs := jsonLogs(s.relay)
	listed := s.open(listedOne)
	_ = listed.Close(websocket.StatusNormalClosure, "")
	waitForSessions(t, s.relay, 0)
	s.accessService.Revoke(listedTwo, true)
	if status, _ := s.ticketAnswer(listedTwo); status != http.StatusForbidden {
		t.Errorf("a revoked server: %d", status)
	}
	s.accessServiceDown.Store(true)
	if status, _ := s.ticketAnswer(listedOne); status != http.StatusServiceUnavailable {
		t.Errorf("the access service down: %d", status)
	}
	return logs.String()
}

// loggedWithAgents: an agent refused, an agent session whose name resolved partly outside the agent networks, ended
// at its limit, and a name that does not resolve.
func loggedWithAgents(t *testing.T) string {
	policy := testPolicy()
	policy.Networks, policy.MaxSession = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}, 200*time.Millisecond
	a := newAgentRelay(t, policy)
	logs := jsonLogs(a.relay)
	a.askTicket(a.agentToken(), serverB, kindAgent)
	a.resolve(insideC, outsideC)
	socket := a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent), "")
	closeCode(t, socket)
	waitForSessions(t, a.relay, 0)
	a.resolve()
	a.askTicket(a.agentToken(), serverC, kindAgent)
	return logs.String()
}

// loggedOnOtherPorts: a personal session on another port than 22, a client that does not speak SSH, and a port that
// cannot be reached.
func loggedOnOtherPorts(t *testing.T) string {
	s, _ := personalSignedIn(t, signedInOptions{withoutDirectory: true}, testNetworks)
	logs := jsonLogs(s.relay)
	const alt = "addr:192.0.2.10:2222"
	personal, _, err := s.dial(alt, s.ticket(alt))
	if err != nil {
		t.Fatal(err)
	}
	greetsAndEchoes(t, personal)
	_ = personal.Close(websocket.StatusNormalClosure, "")
	waitForSessions(t, s.relay, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := "ws" + strings.TrimPrefix(s.server.URL, "http") + relayPath + "?target=" + alt + "&ticket=" + s.ticket(alt)
	notSSH, _, err := websocket.Dial(ctx, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = notSSH.Write(ctx, websocket.MessageBinary, []byte("GET / HTTP/1.1\r\n"))
	if code := closeCode(t, notSSH); code != closeNotSSHClient {
		t.Errorf("a client that is not SSH: %d", code)
	}
	waitForSessions(t, s.relay, 0)

	s.relay.dial = func(context.Context, Target) (net.Conn, error) { return nil, errors.New("connection refused") }
	down, _, err := s.dial(alt, s.ticket(alt))
	if err != nil {
		t.Fatal(err)
	}
	closeCode(t, down)
	waitForSessions(t, s.relay, 0)
	return logs.String()
}
