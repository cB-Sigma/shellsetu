package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/policy"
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
	if q := fake.last(t); q.Action.Name != policy.ActionIssueCertificate || q.Resource.Type != policy.ResourceCertificateIssuer || q.Context["principals"] == nil {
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
	if q.Subject.Type != policy.SubjectUser || q.Subject.ID != hashed || q.Context["client_kind"] != "browser" || q.Resource.ID != "web-1" {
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

func TestAPersonalConnectionIsAskedAboutAsOne(t *testing.T) {
	r := &Relay{}
	ask := r.connectAsk(accessapi.Person{Email: "alice@example.com"}, sessionKind{claimed: clientCLI}, personalPrefix+"192.0.2.10:22")
	if ask.SubjectType != policy.SubjectUser || ask.Name != "alice@example.com" || !ask.Context.Personal || ask.Context.ClientKind != "cli" ||
		ask.Resource.ID != personalPrefix+"192.0.2.10:22" {
		t.Errorf("%+v", ask)
	}
	listed := r.connectAsk(accessapi.Person{Email: "alice@example.com"}, sessionKind{credential: true}, "web-1")
	if listed.Context.Personal || listed.Context.ClientKind != "agent" {
		t.Errorf("the agent app on a listed server: %+v", listed)
	}
}
