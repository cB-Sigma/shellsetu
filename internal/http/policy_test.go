package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/policy"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
)

// testSubjectKey is the policy subject key of the router's tests.
const testSubjectKey = "0123456789abcdef0123456789abcdef"

// policyFake is a stand-in decision point for protocol, that answers 500 while down.
type policyFake struct {
	*devauth.PolicyPoint
	down  atomic.Bool
	point *policy.Point
	logs  *syncBuffer
}

func newPolicyFake(t *testing.T, protocol string) *policyFake {
	t.Helper()
	fake := &policyFake{PolicyPoint: devauth.NewPolicyPoint("pdp-token"), logs: &syncBuffer{}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if fake.down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fake.Handler().ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	path := devauth.PolicyAuthZENPath
	if protocol == config.PolicyOPA {
		path = devauth.PolicyOPAPath
	}
	fake.point = policy.New(&config.Policy{Protocol: protocol, URL: server.URL + path, Timeout: time.Second, Token: "pdp-token",
		SubjectKey: []byte(testSubjectKey)}, policy.Options{Client: server.Client(), Logger: newLogger(fake.logs)})
	return fake
}

// last is the last question the point was asked.
func (f *policyFake) last(t *testing.T) devauth.PolicyQuestion {
	t.Helper()
	asked := f.Asked()
	if len(asked) == 0 {
		t.Fatal("the decision point was never asked")
	}
	return asked[len(asked)-1]
}

// personKeyBody is a person's own certificate request (the page's).
func personKeyBody(t *testing.T) map[string]any {
	body := agentKeyBody(t)
	delete(body, "clientKind")
	delete(body, "principals")
	return body
}

func TestThePolicyIsAskedAtEveryPointForAnAgent(t *testing.T) {
	for _, protocol := range []string{config.PolicyAuthZEN, config.PolicyOPA} {
		fake := newPolicyFake(t, protocol)
		w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, policy: fake.point})
		token := agentAskedAtEveryPoint(t, w, fake)
		fake.Deny(devauth.PolicyMatch{Subject: "wag:deploy", Action: policy.ActionConnect, Resource: "web-1"})
		fake.Deny(devauth.PolicyMatch{Subject: "wag:deploy", Action: policy.ActionIssueCertificate})
		if status, body := w.ticket(t, token, "web-1"); status != http.StatusForbidden || body["code"] != codePolicyDenied {
			t.Errorf("%s: denied ticket: %d %v", protocol, status, body)
		}
		if status, body := w.ticket(t, token, "web-2"); status != http.StatusOK {
			t.Errorf("%s: another server: %d %v", protocol, status, body)
		}
		if status, body := w.call(t, http.MethodPost, certificatesPath, token, agentKeyBody(t)); status != http.StatusForbidden || body["code"] != codePolicyDenied {
			t.Errorf("%s: denied certificate: %d %v", protocol, status, body)
		}
		fake.down.Store(true)
		if status, body := w.ticket(t, token, "web-2"); status != http.StatusServiceUnavailable || body["code"] != codePolicyUnavailable {
			t.Errorf("%s: no answer: %d %v", protocol, status, body)
		}
	}
}

// agentAskedAtEveryPoint has the agent deploy get a token, a ticket and a certificate, each asked about, and answers
// its token.
func agentAskedAtEveryPoint(t *testing.T, w *agentWorld, fake *policyFake) string {
	t.Helper()
	token := w.tokenFor(t, "agent-1")
	if q := fake.last(t); q.Action.Name != policy.ActionIssueToken || q.Subject.ID != "wag:deploy" || q.Subject.Type != policy.SubjectAgent {
		t.Errorf("the token: %+v", q)
	}
	if status, body := w.ticket(t, token, "web-1"); status != http.StatusOK {
		t.Fatalf("allowed ticket: %d %v", status, body)
	}
	if q := fake.last(t); q.Action.Name != policy.ActionConnect || q.Resource.Type != policy.ResourceTarget || q.Resource.ID != "web-1" ||
		q.Context["registration"] != "agents" {
		t.Errorf("the ticket: %+v", q)
	}
	if principals := w.signedFor(t, token); len(principals) != 1 {
		t.Fatalf("allowed certificate: %v", principals)
	}
	// The agent asked for root (agentKeyBody): the policy is told the one principal it is signed for.
	if q := fake.last(t); q.Action.Name != policy.ActionIssueCertificate || q.Resource.Type != policy.ResourceCertificateIssuer ||
		fmt.Sprint(q.Context["principals"]) != "[agent-deploy]" {
		t.Errorf("the certificate: %+v", q)
	}
	return token
}

func TestThePolicyCanRefuseATokenWithoutSpendingTheGrant(t *testing.T) {
	fake := newPolicyFake(t, config.PolicyAuthZEN)
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, policy: fake.point})
	fake.Deny(devauth.PolicyMatch{Action: policy.ActionIssueToken})
	grant := w.issuer.Mint(devauth.Grant{Claims: map[string]any{"agent_id": "agent-1"}})
	status, body := postGrant(t, w, grant)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" || !strings.Contains(body["error_description"].(string), "access policy") {
		t.Errorf("denied: %d %v", status, body)
	}
	fake.Allow()
	fake.down.Store(true)
	status, body = postGrant(t, w, grant)
	if status != http.StatusServiceUnavailable || body["error"] != "temporarily_unavailable" {
		t.Errorf("no answer: %d %v", status, body)
	}
	fake.down.Store(false)
	// Neither refusal spent the grant.
	if status, body := postGrant(t, w, grant); status != http.StatusOK {
		t.Errorf("the same grant, allowed: %d %v", status, body)
	}
}

// postGrant asks w's token endpoint for a token for grant, and answers the status and body.
func postGrant(t *testing.T, w *agentWorld, grant string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "resource": {testResource}, "assertion": {grant}}
	response, err := http.PostForm(w.server.URL+config.WAGTokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(response.Body).Decode(&body)
	return response.StatusCode, body
}

func TestThePolicyIsAskedAboutAPersonViaAClient(t *testing.T) {
	fake := newPolicyFake(t, config.PolicyOPA)
	w := newClientWorldWith(t, func(options *agentWorldOptions) { options.policy = fake.point })
	token := w.tokenVia(t, testBasic, testBasicValue)
	hashed := policy.SubjectHMAC([]byte(testSubjectKey), "ada")
	if q := fake.last(t); q.Subject.Type != policy.SubjectUserViaClient || q.Subject.ID != hashed || q.Context["client_id"] != testBasic {
		t.Errorf("the token: %+v", q)
	}
	fake.Deny(devauth.PolicyMatch{Subject: hashed, Action: policy.ActionConnect})
	if status, body := w.ticket(t, token, "web-1"); status != http.StatusForbidden || body["code"] != codePolicyDenied {
		t.Errorf("denied ticket: %d %v", status, body)
	}
	if q := fake.last(t); q.Subject.Type != policy.SubjectUserViaClient || q.Context["client_id"] != testBasic {
		t.Errorf("the ticket: %+v", q)
	}
	if lines := policyLines(fake.logs.String()); !strings.Contains(lines, "subject="+hashed) || !strings.Contains(lines, "outcome=deny") {
		t.Errorf("the refusal's line: %s", lines)
	}
}

func TestThePolicyIsAskedAboutAPersonSignedInThemselves(t *testing.T) {
	fake := newPolicyFake(t, config.PolicyAuthZEN)
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, policy: fake.point})
	w.access.Verifier = personNamed{user: "alice@example.com"}
	if status, body := w.call(t, http.MethodPost, relayPath+"/tickets", "a-person's-token", map[string]string{"target": "web-1"}); status != http.StatusOK {
		t.Fatalf("allowed ticket: %d %v", status, body)
	}
	hashed := policy.SubjectHMAC([]byte(testSubjectKey), "alice@example.com")
	q := fake.last(t)
	if q.Subject.Type != policy.SubjectUser || q.Subject.ID != hashed || q.Context["client_kind"] != nil || q.Context["port"] != float64(22) || q.Resource.ID != "web-1" {
		t.Errorf("the ticket: %+v", q)
	}
	if status, body := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", personKeyBody(t)); status != http.StatusOK {
		t.Fatalf("allowed certificate: %d %v", status, body)
	}
	fake.Deny(devauth.PolicyMatch{Subject: hashed})
	if status, body := w.call(t, http.MethodPost, relayPath+"/tickets", "a-person's-token", map[string]string{"target": "web-1"}); status != http.StatusForbidden || body["code"] != codePolicyDenied {
		t.Errorf("denied ticket: %d %v", status, body)
	}
	if status, body := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", personKeyBody(t)); status != http.StatusForbidden || body["code"] != codePolicyDenied {
		t.Errorf("denied certificate: %d %v", status, body)
	}
	if lines := policyLines(fake.logs.String()); lines == "" || strings.Contains(lines, "alice@example.com") {
		t.Errorf("the policy lines name the person's address, or there are none: %s", lines)
	}
}

// policyLines are the log's policy decision lines.
func policyLines(logs string) string {
	var lines []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "policy decision") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// TestAPersonalConnectionIsAskedAboutAsItIsDialled: every spelling of an address is asked about as the one address
// and port the relay dials, so a no for one spelling is a no for all; and what is dialled is what was asked about.
func TestAPersonalConnectionIsAskedAboutAsItIsDialled(t *testing.T) {
	s, dials := personalSignedIn(t, signedInOptions{}, testNetworks)
	fake := newPolicyFake(t, config.PolicyAuthZEN)
	s.access.Policy = fake.point
	spellings := map[string]string{
		"addr:192.0.2.10": "addr:192.0.2.10", "addr:::ffff:192.0.2.10": "addr:192.0.2.10", "addr:::FFFF:c000:20a": "addr:192.0.2.10",
		"addr:2001:0DB8:0:0::1": "addr:2001:db8::1", "addr:[2001:0db8::1]:2222": "addr:[2001:db8::1]:2222", "addr:[2001:db8::1]:2222": "addr:[2001:db8::1]:2222",
	}
	for _, asked := range []string{"addr:192.0.2.10", "addr:2001:db8::1", "addr:[2001:db8::1]:2222"} {
		fake.Deny(devauth.PolicyMatch{Resource: asked})
	}
	for spelling, want := range spellings {
		if status, body := s.ticketAnswer(spelling); status != http.StatusForbidden || body["code"] != codePolicyDenied {
			t.Errorf("%s, denied as %s: %d %v", spelling, want, status, body)
		}
		if q := fake.last(t); q.Resource.ID != want || q.Context["personal"] != true {
			t.Errorf("%s was asked about as %+v", spelling, q)
		}
	}
	fake.Allow()
	for spelling := range spellings {
		before := len(dials.all())
		socket, _, err := s.dial(url.QueryEscape(spelling), s.ticket(spelling))
		if err != nil {
			t.Fatalf("%s: %v", spelling, err)
		}
		q := fake.last(t)
		dialled := waitForDial(t, dials, before)
		_ = socket.CloseNow()
		endpoint := netip.AddrPortFrom(netip.MustParseAddr(dialled.Host), uint16(dialled.port()))
		if q.Resource.ID != personalPrefix+sshaddr.PersonalText(endpoint) || q.Context["port"] != float64(dialled.port()) {
			t.Errorf("%s: asked about %s on port %v, dialled %s", spelling, q.Resource.ID, q.Context["port"], endpoint)
		}
	}
}

// waitForDial waits for dials to record more than before, and answers the last.
func waitForDial(t *testing.T, dials *dialLog, before int) Target {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(dials.all()) == before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	all := dials.all()
	if len(all) == before {
		t.Fatal("nothing was dialled")
	}
	return all[len(all)-1]
}

func TestThePolicyIsToldOnlyPrincipalsTheIssuerSignsExactly(t *testing.T) {
	fake := newPolicyFake(t, config.PolicyAuthZEN)
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, policy: fake.point})
	w.access.Verifier = personNamed{user: "alice@example.com"}
	// The local CA signs exactly what is asked: told so; asked for none, it signs what its policy grants: not told.
	for asked, want := range map[string]string{"someone": "[someone]", "": "<nil>"} {
		body := personKeyBody(t)
		if asked != "" {
			body["principals"] = []string{asked}
		}
		if status, answer := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", body); status != http.StatusOK {
			t.Fatalf("asked %q: %d %v", asked, status, answer)
		}
		if got := fmt.Sprint(fake.last(t).Context["principals"]); got != want {
			t.Errorf("asked %q: told %s", asked, got)
		}
	}
	// Vault, OpenBao and step-ca sign what their role grants: never told what was asked.
	r := &Relay{}
	if got := r.signedPrincipals(t.Context(), "vault", certs.Request{Principals: []string{"root"}}); got != nil {
		t.Errorf("vault: %v", got)
	}
}

// TestOnlyThePointsOwnFailuresGiveSigningsBack: a certificate refused because the point could not answer (it failed)
// does not use up the person's signings; one it refused, like any signing, does: refusals are not to be asked for
// faster than certificates.
func TestOnlyThePointsOwnFailuresGiveSigningsBack(t *testing.T) {
	fake := newPolicyFake(t, config.PolicyAuthZEN)
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, policy: fake.point})
	w.access.Verifier = personNamed{user: "alice@example.com"}
	fake.down.Store(true)
	for range signingsPerWindow + 2 {
		if status, body := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", personKeyBody(t)); status != http.StatusServiceUnavailable {
			t.Fatalf("the point down: %d %v", status, body)
		}
	}
	fake.down.Store(false)
	fake.Deny(devauth.PolicyMatch{Action: policy.ActionIssueCertificate})
	for range signingsPerWindow {
		if status, body := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", personKeyBody(t)); status != http.StatusForbidden {
			t.Fatalf("refused: %d %v", status, body)
		}
	}
	fake.Allow()
	if status, body := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", personKeyBody(t)); status != http.StatusTooManyRequests {
		t.Errorf("after %d refusals: %d %v", signingsPerWindow, status, body)
	}
}

func TestBrokenPolicySettingsRefuseEverythingWith503(t *testing.T) {
	broken := policy.New(&config.Policy{Protocol: config.PolicyAuthZEN, Broken: true, Problems: []string{"POLICY_TIMEOUT"}}, policy.Options{})
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, policy: broken})
	grant := w.issuer.Mint(devauth.Grant{Claims: map[string]any{"agent_id": "agent-1"}})
	form := url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "resource": {testResource}, "assertion": {grant}}
	response, err := http.PostForm(w.server.URL+config.WAGTokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") == "" {
		t.Errorf("the token endpoint: %d %q", response.StatusCode, response.Header.Get("Retry-After"))
	}
	w.access.Verifier = personNamed{user: "alice@example.com"}
	if status, body := w.call(t, http.MethodPost, relayPath+"/tickets", "a-person's-token", map[string]string{"target": "web-1"}); status != http.StatusServiceUnavailable || body["code"] != codePolicyUnavailable {
		t.Errorf("a ticket: %d %v", status, body)
	}
	if status, body := w.call(t, http.MethodPost, certificatesPath, "a-person's-token", personKeyBody(t)); status != http.StatusServiceUnavailable || body["code"] != codePolicyUnavailable {
		t.Errorf("a certificate: %d %v", status, body)
	}
}
