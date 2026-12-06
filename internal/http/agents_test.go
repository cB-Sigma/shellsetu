package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/events"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// The core agent tests (S1-S11, S15 of the agent-access design) against the relay: SSH_TARGETS c and b, sign-in with
// the command-line client and an agent app, and AGENT_TARGETS=c.
const (
	agentClient  = "shellsetu-agent"
	agentRole    = "ShellSetu.Agent"
	serverC      = "c"
	serverB      = "b"
	agentNetwork = "10.1.0.0/24"
	insideC      = "10.1.0.5"
	outsideC     = "10.2.0.5"
	publicV6     = "2001:db8:99::5"
)

// agentRelay is the signed-in relay with agents: its dials and its resolver are the test's, and its events recorded.
type agentRelay struct {
	*signedIn
	events *recordedEvents

	mu       sync.Mutex
	dialled  []string
	dead     map[string]bool
	resolved map[string][]netip.Addr
}

// testPolicy is AGENT_ACCESS=on with AGENT_TARGETS=c and the default limits, and a session limit no test reaches.
func testPolicy() *AgentPolicy {
	return &AgentPolicy{
		Targets: []string{serverC}, MaxSession: time.Hour, MaxPerPerson: 4, MaxSessions: 16, TicketsPerMinute: 30,
		CertificatesPerMinute: 6, RequireAccessPolicy: true,
	}
}

// newAgentRelay starts the relay with policy (nil: agent access off); c is the name c.test, b the address 10.1.0.7.
func newAgentRelay(t *testing.T, policy *AgentPolicy) *agentRelay {
	t.Helper()
	s := newSignedIn(t, signedInOptions{withoutDirectory: true, infoOnly: true})
	s.access.Verifier = oidc.New(oidc.Options{
		Issuer: s.issuer.URL, Audience: s.issuer.ClientID, ClientID: s.issuer.ClientID, UserClaim: "preferred_username",
		CLIAudience: cliResource, CLIClientID: cliClient, AgentClientID: agentClient, AgentRole: agentRole,
	})
	s.access.Agents = policy
	a := &agentRelay{signedIn: s, events: &recordedEvents{}, dead: map[string]bool{}, resolved: map[string][]netip.Addr{
		"c.test": {netip.MustParseAddr(insideC)},
	}}
	targets := []Target{{ID: serverC, Name: serverC, Host: "c.test"}, {ID: serverB, Name: serverB, Host: "10.1.0.7"}}
	s.relay.ordered, s.relay.targets = targets, map[string]Target{serverC: targets[0], serverB: targets[1]}
	s.relay.events, s.relay.maxSessions = a.events, 64
	echo := echoServer(t).Addr().String()
	s.relay.dial = func(ctx context.Context, target Target) (net.Conn, error) {
		a.mu.Lock()
		a.dialled = append(a.dialled, target.Host)
		dead := a.dead[target.Host]
		a.mu.Unlock()
		if dead {
			return nil, errors.New("connection refused")
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", echo)
	}
	s.relay.SetResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.resolved[host], nil
	})
	return a
}

// resolve makes c.test resolve to addresses from now on.
func (a *agentRelay) resolve(addresses ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	parsed := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		parsed = append(parsed, netip.MustParseAddr(address))
	}
	a.resolved["c.test"] = parsed
}

func (a *agentRelay) dials() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string{}, a.dialled...)
}

// The tokens of the test person: the page's, the command-line client's, and the agent app's (with its role unless
// told otherwise).
func (a *agentRelay) pageToken() string  { return a.issuer.UserToken() }
func (a *agentRelay) humanToken() string { return a.tokenFor(cliResource, "azp", cliClient) }
func (a *agentRelay) agentToken(extra ...string) string {
	if len(extra) == 0 {
		extra = []string{"roles", agentRole}
	}
	return a.tokenFor(cliResource, append([]string{"azp", agentClient}, extra...)...)
}

// askTicket asks for a ticket for target with token, saying kind (nil: nothing) and the extra fields given.
func (a *agentRelay) askTicket(token, target string, kind any, extra ...any) (int, map[string]any) {
	a.t.Helper()
	fields := extra
	if kind != nil {
		fields = append(fields, fieldClientKind, kind)
	}
	return a.request(http.MethodPost, ticketsPath, token, ticketRequest(target, fields...))
}

// agentTicket gets a ticket for target with token, saying kind; the test fails without one.
func (a *agentRelay) agentTicket(token, target string, kind any, extra ...any) string {
	a.t.Helper()
	status, body := a.askTicket(token, target, kind, extra...)
	value, _ := body["ticket"].(string)
	if status != http.StatusOK || value == "" {
		a.t.Fatalf("ticket for %s: %d %v", target, status, body)
	}
	return value
}

// refusedWith checks a refusal's status and code.
func agentRefusedWith(t *testing.T, what string, status int, body map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus || body[fieldCode] != wantCode {
		t.Errorf("%s: %d %v, want %d %s", what, status, body, wantStatus, wantCode)
	}
}

// S1: agent access off. Both the agent app's token and a person's token whose client says it is an agent are refused,
// before any server is looked at.
func TestS1AgentAccessOffRefusesEveryAgent(t *testing.T) {
	a := newAgentRelay(t, nil)
	status, body := a.askTicket(a.agentToken(), serverC, kindAgent)
	agentRefusedWith(t, "the agent app", status, body, http.StatusForbidden, codeAgentAccessOff)
	status, body = a.askTicket(a.humanToken(), serverC, kindAgent)
	agentRefusedWith(t, "a person's token saying agent", status, body, http.StatusForbidden, codeAgentAccessOff)
	status, body = a.askTicket(a.agentToken(), serverC, kindCLI)
	agentRefusedWith(t, "the agent app saying cli", status, body, http.StatusForbidden, codeAgentAccessOff)
	if status, body := a.askTicket(a.humanToken(), serverC, kindCLI); status != http.StatusOK {
		t.Errorf("a person's command-line ticket: %d %v", status, body)
	}
	if !strings.Contains(a.logs.String(), `msg="agent refused" reason=agent_access_off`) {
		t.Errorf("log:\n%s", a.logs)
	}
}

// S2, S3: a listed server outside AGENT_TARGETS is refused; c is carried.
func TestS2S3AgentTargetsBoundTheListedServers(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	status, body := a.askTicket(a.agentToken(), serverB, kindAgent)
	agentRefusedWith(t, "b", status, body, http.StatusForbidden, codeAgentTargetNotAllowed)
	socket := a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent), "")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	line := nthOpenedLine(t, a.logs, 0)
	if !strings.Contains(line, "client_kind=agent credential_kind=agent") {
		t.Errorf("opened line: %s", line)
	}
}

// S5: the agent app's credential binds the policy whatever its client says: cli is still an agent (b refused), and
// browser is refused outright. A pattern in AGENT_TARGETS matches IDs only.
func TestS5TheAgentCredentialBindsThePolicy(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	status, body := a.askTicket(a.agentToken(), serverB, kindCLI)
	agentRefusedWith(t, "the agent app saying cli, for b", status, body, http.StatusForbidden, codeAgentTargetNotAllowed)
	status, body = a.askTicket(a.agentToken(), serverC, "browser")
	agentRefusedWith(t, "the agent app saying browser", status, body, http.StatusBadRequest, codeClientKindInvalid)
	status, body = a.askTicket(a.agentToken(), serverC, nil)
	agentRefusedWith(t, "the agent app saying nothing (a browser)", status, body, http.StatusBadRequest, codeClientKindInvalid)
	a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindCLI), "")
	if line := nthOpenedLine(t, a.logs, 0); !strings.Contains(line, "client_kind=cli credential_kind=agent") {
		t.Errorf("opened line: %s", line)
	}
}

// S6: a person's own command-line token that says cli is not held to the agent policy (the documented limit: without
// the agent app the kind is the client's word).
func TestS6APersonsCommandLineIsNotAnAgent(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	a.carried(serverB, a.agentTicket(a.humanToken(), serverB, kindCLI), "")
	a.carried(serverB, a.agentTicket(a.pageToken(), serverB, nil), "")
	if line := nthOpenedLine(t, a.logs, 0); !strings.Contains(line, "client_kind=cli credential_kind=person") {
		t.Errorf("opened line: %s", line)
	}
}

// An agent app token without OIDC_AGENT_ROLE, or from an unconfigured client, is not a token of this relay.
func TestAnAgentTokenWithoutItsRoleIsRefused(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	cases := map[string]string{
		"no role":          a.agentToken("name", "x"),
		"another role":     a.agentToken("roles", "Reader"),
		"another client":   a.tokenFor(cliResource, "azp", "someone-else"),
		"the role, groups": a.agentToken("groups", agentRole),
	}
	for name, token := range cases {
		status, _ := a.askTicket(token, serverC, kindAgent)
		want := http.StatusUnauthorized
		if name == "the role, groups" {
			want = http.StatusOK
		}
		if status != want {
			t.Errorf("%s: %d, want %d", name, status, want)
		}
	}
}

// S7, S7b: an addr: target only inside AGENT_ALLOWED_NETWORKS; AGENT_TARGETS=* plays no part for it.
func TestS7AnAddressTargetOnlyInsideTheAgentNetworks(t *testing.T) {
	policy := testPolicy()
	policy.Targets = []string{"*"}
	a := newAgentRelay(t, policy)
	a.relay.personal = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	status, body := a.askTicket(a.agentToken(), "addr:10.2.0.9", kindAgent)
	agentRefusedWith(t, "no agent networks", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	status, body = a.askTicket(a.agentToken(), "addr:10.2.0.9", kindAgent)
	agentRefusedWith(t, "outside the agent networks", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)
	status, body = a.askTicket(a.humanToken(), "addr:10.2.0.9", kindAgent)
	agentRefusedWith(t, "a person's token saying agent", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)
	a.carried("addr:10.1.0.9", a.agentTicket(a.agentToken(), "addr:10.1.0.9", kindAgent), "")
	if dials := a.dials(); len(dials) != 1 || dials[0] != "10.1.0.9" {
		t.Errorf("dialled %v", dials)
	}
	// Without personal connections an addr: ID is no listed server either.
	a.relay.personal = nil
	status, body = a.askTicket(a.agentToken(), "addr:10.1.0.9", kindAgent)
	agentRefusedWith(t, "personal connections off", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)
}

// S7c (a): a name that resolves only outside the networks is refused, and nothing is dialled.
func TestS7cANameOutsideTheNetworksIsRefused(t *testing.T) {
	policy := testPolicy()
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	a := newAgentRelay(t, policy)
	a.resolve(outsideC)
	status, body := a.askTicket(a.agentToken(), serverC, kindAgent)
	agentRefusedWith(t, "c.test outside", status, body, http.StatusForbidden, codeAgentNetworkNotAllowed)
	a.resolve()
	status, body = a.askTicket(a.agentToken(), serverC, kindAgent)
	agentRefusedWith(t, "c.test unresolved", status, body, http.StatusBadGateway, codeTargetUnresolved)
	// A person is not held to it: names are dialled as for people.
	a.carried(serverC, a.agentTicket(a.humanToken(), serverC, kindCLI), "")
	if dials := a.dials(); len(dials) != 1 || dials[0] != "c.test" {
		t.Errorf("dialled %v", dials)
	}
}

// S7c (b), (c): of a name's addresses only those inside are kept and dialled, the others dropped and logged; a name
// that changes between the ticket and the WebSocket changes nothing.
func TestS7cOnlyTheAddressesInsideAreDialled(t *testing.T) {
	policy := testPolicy()
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	a := newAgentRelay(t, policy)
	for _, second := range []string{outsideC, publicV6} {
		a.resolve(second, insideC)
		ticket := a.agentTicket(a.agentToken(), serverC, kindAgent)
		a.resolve(outsideC)
		_ = a.carried(serverC, ticket, "").Close(websocket.StatusNormalClosure, "")
	}
	if dials := a.dials(); len(dials) != 2 || dials[0] != insideC || dials[1] != insideC {
		t.Errorf("dialled %v", dials)
	}
	logged := a.logs.String()
	if !strings.Contains(logged, "dial_address="+insideC) || !strings.Contains(logged, "dropped_addresses=["+outsideC+"]") ||
		!strings.Contains(logged, "dropped_addresses=["+publicV6+"]") {
		t.Errorf("log:\n%s", logged)
	}
}

// S7c (d): with nothing listening on the kept address the session fails, and the dropped one is never dialled.
func TestS7cADroppedAddressIsNeverDialled(t *testing.T) {
	policy := testPolicy()
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	a := newAgentRelay(t, policy)
	a.resolve(insideC, outsideC, publicV6, "10.1.0.6")
	a.dead[insideC], a.dead["10.1.0.6"] = true, true
	socket, _, err := a.dial(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent))
	if err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, socket); code != closeTargetUnreachable {
		t.Errorf("close code %d", code)
	}
	if dials := a.dials(); strings.Join(dials, ",") != insideC+",10.1.0.6" {
		t.Errorf("dialled %v", dials)
	}
}

// S4: the relay ends an agent session at AGENT_MAX_SESSION with 4006, and says so in the log and the event; a
// person's session is not limited.
func TestS4AnAgentSessionEndsAtItsLimit(t *testing.T) {
	policy := testPolicy()
	policy.MaxSession = 300 * time.Millisecond
	a := newAgentRelay(t, policy)
	person := a.carried(serverC, a.agentTicket(a.humanToken(), serverC, kindCLI), "")
	socket := a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent), "")
	if code := closeCode(t, socket); code != closeAgentLimit {
		t.Errorf("close code %d", code)
	}
	waitForSessions(t, a.relay, 1)
	greets := person.Write(context.Background(), websocket.MessageBinary, []byte("still here\n"))
	if greets != nil {
		t.Errorf("the person's session: %v", greets)
	}
	seen := a.events.wait(t, 3)
	closed := seen[2].Session
	if seen[2].Type != events.TypeSessionClosed || closed.EndReason != endAgentMaxSession || closed.CloseCode != int(closeAgentLimit) || closed.CredentialKind != kindAgent {
		t.Errorf("closed event: %s %+v", seen[2].Type, closed)
	}
	waitForClosedLine(t, a.logs, "agent_max_session=true")
}

// S9: the fifth concurrent agent session of a person, and the 31st ticket in a minute, are refused with 429.
func TestS9AgentLimits(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	for range 4 {
		a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent), "")
	}
	status, body := a.askTicket(a.agentToken(), serverC, kindAgent)
	agentRefusedWith(t, "a fifth session", status, body, http.StatusTooManyRequests, codeAgentLimit)
	// Tickets taken within the limit, redeemed at once, are held to it too.
	b := newAgentRelay(t, testPolicy())
	tickets := []string{}
	for range 5 {
		tickets = append(tickets, b.agentTicket(b.agentToken(), serverC, kindAgent))
	}
	for _, ticket := range tickets[:4] {
		b.carried(serverC, ticket, "")
	}
	if _, response, err := b.dial(serverC, tickets[4]); err == nil || response == nil || response.StatusCode != http.StatusTooManyRequests {
		t.Errorf("a fifth session from a ticket: %v %v", response, err)
	}
	c := newAgentRelay(t, testPolicy())
	for range 30 {
		c.agentTicket(c.agentToken(), serverC, kindAgent)
	}
	status, body = c.askTicket(c.agentToken(), serverC, kindAgent)
	agentRefusedWith(t, "a 31st ticket", status, body, http.StatusTooManyRequests, codeAgentLimit)
}

// With an access service configured that states no agent policy, AGENT_REQUIRE_ACCESS_POLICY (the default) refuses
// agents, and the service is never asked; off, the service is asked as for a person.
func TestAnAccessServiceWithoutAnAgentPolicy(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	s.allowAgents().RequireAccessPolicy = true
	before := s.accessService.Calls()[callAuthorize]
	status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(listedOne, fieldClientKind, kindAgent))
	agentRefusedWith(t, "required", status, body, http.StatusForbidden, codeAgentPolicyRequired)
	if calls := s.accessService.Calls()[callAuthorize]; calls != before {
		t.Errorf("the access service was asked %d times", calls-before)
	}
	s.access.Agents.RequireAccessPolicy = false
	s.carried(listedOne, s.kindTicket(listedOne, kindAgent), "")
}

// S10: the webhook receives session.opened and session.closed with credentialKind "agent", signed.
func TestS10TheWebhookSaysAnAgentsSessionIsOne(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	const secret = "a-webhook-secret-of-at-least-32-characters"
	received := make(chan *http.Request, 4)
	bodies := make(chan []byte, 4)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		received <- req
		bodies <- body
	}))
	t.Cleanup(receiver.Close)
	webhook := events.New(events.Options{URL: receiver.URL, Secret: secret})
	t.Cleanup(func() { webhook.Close(context.Background()) })
	a.relay.events = webhook
	socket := a.carried(serverC, a.agentTicket(a.agentToken(), serverC, kindAgent), "")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	for _, want := range []string{events.TypeSessionOpened, events.TypeSessionClosed} {
		checkSignedAgentEvent(t, <-received, <-bodies, secret, want)
	}
}

func checkSignedAgentEvent(t *testing.T, req *http.Request, body []byte, secret, want string) {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(req.Header.Get(events.HeaderTimestamp) + "."))
	mac.Write(body)
	if req.Header.Get(events.HeaderSignature) != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("%s: the signature does not verify", want)
	}
	var event events.Event
	if json.Unmarshal(body, &event) != nil || event.Type != want || event.Session == nil ||
		event.Session.CredentialKind != kindAgent || event.Session.ClientKind != kindAgent {
		t.Errorf("event: %s", body)
	}
}

// S15: with OIDC_MAX_AUTH_AGE, a command-line token whose sign-in is older is refused, and so is one without
// auth_time; a fresh one is taken.
func TestS15AnOldSignInIsRefused(t *testing.T) {
	a := newAgentRelay(t, testPolicy())
	a.access.Verifier = oidc.New(oidc.Options{
		Issuer: a.issuer.URL, Audience: a.issuer.ClientID, ClientID: a.issuer.ClientID, UserClaim: "preferred_username",
		CLIAudience: cliResource, CLIClientID: cliClient, MaxAuthAge: time.Hour,
	})
	old := a.tokenFor(cliResource, "azp", cliClient)
	fresh := a.signedWith(map[string]any{"aud": cliResource, "azp": cliClient, "auth_time": time.Now().Add(-time.Minute).Unix()})
	stale := a.signedWith(map[string]any{"aud": cliResource, "azp": cliClient, "auth_time": time.Now().Add(-2 * time.Hour).Unix()})
	for name, token := range map[string]string{"no auth_time": old, "older than an hour": stale} {
		status, body := a.askTicket(token, serverB, kindCLI)
		if message, _ := body["message"].(string); status != http.StatusUnauthorized || !strings.Contains(message, "auth_time") {
			t.Errorf("%s: %d %v (the refusal must say why)", name, status, body)
		}
	}
	if status, body := a.askTicket(fresh, serverB, kindCLI); status != http.StatusOK {
		t.Errorf("a fresh sign-in: %d %v", status, body)
	}
	// The limit is published, so that the page and the command-line client ask for a sign-in no older (max_age).
	a.access.Page.MaxAuthAge = time.Hour
	if _, body := a.request(http.MethodGet, "/api/v1/config", "", ""); body["signIn"].(map[string]any)["maxAuthAge"] != float64(3600) {
		t.Errorf("config: %v", body["signIn"])
	}
}

// signedWith is a token of the test person with these claims on top.
func (a *agentRelay) signedWith(extra map[string]any) string {
	claims := a.issuer.Claims(testUser, "", time.Hour)
	for name, value := range extra {
		claims[name] = value
	}
	return a.issuer.Sign(claims)
}

// The agent policy applies to certificates too: off refused; on, the rate per person; and without an issuer path for
// agents no certificate at all, the person's never.
func TestAnAgentsCertificateRequest(t *testing.T) {
	a := newAgentRelay(t, nil)
	a.withVault(testRole)
	status, body := a.request(http.MethodPost, certificatesPath, a.agentToken(), certificateRequest(t, kindAgent))
	agentRefusedWith(t, "off", status, body, http.StatusForbidden, codeAgentAccessOff)
	a.access.Agents = testPolicy()
	status, body = a.request(http.MethodPost, certificatesPath, a.agentToken(), certificateRequest(t, kindCLI))
	agentRefusedWith(t, "no agent path", status, body, http.StatusForbidden, codeAgentCertificatesOff)
	// The person's Vault stands in for an agent path here; it takes the page's token, whose client says agent.
	a.access.AgentCertificates = a.access.Certificates
	for range 5 {
		if status, body := a.request(http.MethodPost, certificatesPath, a.pageToken(), certificateRequest(t, kindAgent)); status != http.StatusOK {
			t.Fatalf("on the agent path: %d %v", status, body)
		}
	}
	status, body = a.request(http.MethodPost, certificatesPath, a.pageToken(), certificateRequest(t, kindAgent))
	agentRefusedWith(t, "a seventh in a minute", status, body, http.StatusTooManyRequests, codeAgentLimit)
}

// Attack review S1: an agent app's token whose client says cli is reported to the access service as an agent's
// session: the service can apply its rules for agents whatever the client said.
func TestAnAgentCredentialIsReportedAsAnAgentToTheAccessService(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	s.access.Verifier = oidc.New(oidc.Options{
		Issuer: s.issuer.URL, Audience: s.issuer.ClientID, ClientID: s.issuer.ClientID, UserClaim: "preferred_username",
		CLIAudience: cliResource, CLIClientID: cliClient, AgentClientID: agentClient, AgentRole: agentRole,
	})
	s.allowAgents().RequireAccessPolicy = false
	token := s.tokenFor(cliResource, "azp", agentClient, "roles", agentRole)
	status, body := s.request(http.MethodPost, ticketsPath, token, ticketRequest(listedOne, fieldClientKind, kindCLI))
	ticket, _ := body["ticket"].(string)
	if status != http.StatusOK {
		t.Fatalf("ticket %d %v", status, body)
	}
	s.carried(listedOne, ticket, "")
	if got := s.sessionsWith(1)[0].ClientKind; got != kindAgent {
		t.Errorf("the access service was told clientKind=%q for the agent app's credential", got)
	}
}

// Attack review S3: agent limits are kept per the person's stable ID at the issuer, not per the sign-in address: a
// changed (or reused) preferred_username neither escapes them nor shares them, and the subject is in the log and the
// events.
func TestAgentLimitsArePerStableSubject(t *testing.T) {
	policy := testPolicy()
	policy.MaxPerPerson = 1
	a := newAgentRelay(t, policy)
	token := func(user, subject string) string {
		return a.tokenFor(cliResource, "azp", agentClient, "roles", agentRole, "preferred_username", user, "sub", subject)
	}
	a.carried(serverC, a.agentTicket(token("ada@example.test", "sub-ada"), serverC, kindAgent), "")
	status, body := a.askTicket(token("ada.renamed@example.test", "sub-ada"), serverC, kindAgent)
	agentRefusedWith(t, "the same subject under another address", status, body, http.StatusTooManyRequests, codeAgentLimit)
	a.carried(serverC, a.agentTicket(token("ada@example.test", "sub-eve"), serverC, kindAgent), "")
	if logged := a.logs.String(); !strings.Contains(logged, "subject=sub-ada") || !strings.Contains(logged, "subject=sub-eve") {
		t.Errorf("log:\n%s", logged)
	}
	if opened := a.events.wait(t, 2); opened[0].Session.Subject != "sub-ada" || opened[1].Session.Subject != "sub-eve" {
		t.Errorf("events: %+v %+v", opened[0].Session, opened[1].Session)
	}
}

// AGENT_MAX_SESSIONS bounds the agent sessions of everyone together on this relay.
func TestTheRelaysAgentSessionLimit(t *testing.T) {
	policy := testPolicy()
	policy.MaxSessions = 2
	a := newAgentRelay(t, policy)
	for _, subject := range []string{"sub-1", "sub-2"} {
		a.carried(serverC, a.agentTicket(a.agentToken("roles", agentRole, "sub", subject), serverC, kindAgent), "")
	}
	status, body := a.askTicket(a.agentToken("roles", agentRole, "sub", "sub-3"), serverC, kindAgent)
	agentRefusedWith(t, "a third person's agent", status, body, http.StatusTooManyRequests, codeAgentLimit)
	a.carried(serverC, a.agentTicket(a.humanToken(), serverC, kindCLI), "")
}

// S7c (c): c.test resolves to 10.1.0.5 at the ticket and to 10.2.0.5 by the time the WebSocket opens: the ticket is
// good, and the relay connects to 10.1.0.5, the address it checked.
func TestS7cANameThatChangesAfterTheTicket(t *testing.T) {
	policy := testPolicy()
	policy.Networks = []netip.Prefix{netip.MustParsePrefix(agentNetwork)}
	a := newAgentRelay(t, policy)
	a.resolve(insideC)
	ticket := a.agentTicket(a.agentToken(), serverC, kindAgent)
	a.resolve(outsideC)
	_ = a.carried(serverC, ticket, "").Close(websocket.StatusNormalClosure, "")
	if dials := a.dials(); len(dials) != 1 || dials[0] != insideC {
		t.Errorf("dialled %v", dials)
	}
}
