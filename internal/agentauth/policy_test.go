package agentauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// policyPoint is a stand-in decision point (AuthZEN) that can also be made to fail, and the Point that asks it.
func policyPoint(t *testing.T) (*devauth.PolicyPoint, *atomic.Bool, *policy.Point) {
	t.Helper()
	fake := devauth.NewPolicyPoint("")
	var down atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fake.Handler().ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	cfg := &config.Policy{Protocol: config.PolicyAuthZEN, URL: server.URL + devauth.PolicyAuthZENPath, Timeout: time.Second,
		CacheTTL: time.Minute, SubjectKey: []byte("0123456789abcdef0123456789abcdef")}
	return fake, &down, policy.New(cfg, policy.Options{Client: server.Client()})
}

// isRefusal reports whether err is an OAuth refusal of code for reason.
func isRefusal(err error, code string, reason wag.Reason) bool {
	refusal := wag.AsError(err)
	return refusal != nil && refusal.Code == code && refusal.Reason == reason
}

func TestThePolicyIsAskedBeforeAGrantIsSpent(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	a := testAuthority(t, issuer, nil, &now, deployAgent)
	fake, down, point := policyPoint(t)
	a.policy = point
	grant := issuer.Mint(devauth.Grant{})
	fake.Deny(devauth.PolicyMatch{Subject: "wag:deploy"})
	if _, err := a.Exchange(context.Background(), grant, testResource, nil); !isRefusal(err, wag.CodeInvalidGrant, ReasonPolicyDenied) {
		t.Fatalf("denied: %v", err)
	}
	fake.Allow()
	down.Store(true)
	_, err := a.Exchange(context.Background(), grant, testResource, nil)
	if !isRefusal(err, ErrorTemporarilyUnavailable, ReasonPolicyUnavailable) || wag.AsError(err).StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("no answer: %v", err)
	}
	down.Store(false)
	// Neither refusal spent the grant: the same one is taken now, and only once.
	if _, err := a.Exchange(context.Background(), grant, testResource, nil); err != nil {
		t.Fatalf("the same grant, allowed: %v", err)
	}
	if _, err := a.Exchange(context.Background(), grant, testResource, nil); err == nil {
		t.Error("a grant was taken twice")
	}
	q := fake.Asked()[0]
	if q.Subject.Type != policy.SubjectAgent || q.Subject.ID != "wag:deploy" || q.Action.Name != policy.ActionIssueToken ||
		q.Resource.Type != policy.ResourceMCP || q.Resource.ID != testResource || q.Context["client_id"] != "agents" || q.Context["registration"] != "agents" {
		t.Errorf("asked %+v", q)
	}
}

func TestAGrantThePolicyNeverSeesIsNotSpentEither(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	a := testAuthority(t, issuer, nil, &now)
	fake, _, point := policyPoint(t)
	a.policy = point
	grant := issuer.Mint(devauth.Grant{})
	if _, err := a.Exchange(context.Background(), grant, testResource, nil); !isRefusal(err, wag.CodeInvalidGrant, ReasonAgentNotMapped) || len(fake.Asked()) != 0 {
		t.Fatalf("an unmapped agent: %v, asked %d", err, len(fake.Asked()))
	}
	a.agents = []config.WAGAgent{deployAgent}
	if _, err := a.Exchange(context.Background(), grant, testResource, nil); err != nil {
		t.Errorf("the same grant once mapped: %v", err)
	}
}

func TestThePolicyIsAskedBeforeAnIDJAGIsSpent(t *testing.T) {
	w := newPersonWorld(t, nil)
	fake, down, point := policyPoint(t)
	w.authority.policy = point
	grant := w.grant(t, "u-ada", testBasicApp, idjag.WithScope("ssh read"))
	fake.Deny(devauth.PolicyMatch{Action: policy.ActionIssueToken})
	if _, err := w.authority.ExchangeForPerson(context.Background(), basicRequest(grant, testSecret)); !isRefusal(err, wag.CodeInvalidGrant, ReasonPolicyDenied) {
		t.Fatalf("denied: %v", err)
	}
	fake.Allow()
	down.Store(true)
	if _, err := w.authority.ExchangeForPerson(context.Background(), basicRequest(grant, testSecret)); !isRefusal(err, ErrorTemporarilyUnavailable, ReasonPolicyUnavailable) {
		t.Fatalf("no answer: %v", err)
	}
	down.Store(false)
	if _, err := w.authority.ExchangeForPerson(context.Background(), basicRequest(grant, testSecret)); err != nil {
		t.Fatalf("the same grant, allowed: %v", err)
	}
	q := fake.Asked()[0]
	if q.Subject.Type != policy.SubjectUserViaClient || q.Subject.ID != policy.SubjectHMAC([]byte("0123456789abcdef0123456789abcdef"), "ada") ||
		q.Resource.ID != testResource || q.Context["client_id"] != testBasicApp || q.Context["registration"] != "corp" ||
		fmt.Sprint(q.Context["scopes"]) != "[ssh read]" {
		t.Errorf("asked %+v", q)
	}
}

func TestThePolicyIsToldTheScopesGrantedNotThoseAsserted(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	registration, _ := json.Marshal(map[string]any{
		"id": "agents", "issuer": testWIP, "jwks": issuer.JWKS(),
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{testResource}, "scopes": []string{"ssh"}},
	})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, err := New(&config.WAG{Issuer: testIssuer, TokenEndpoint: testIssuer + config.WAGTokenPath, TokenLifetime: 5 * time.Minute,
		Registrations: []json.RawMessage{registration}, Agents: []config.WAGAgent{deployAgent}, RelayResources: []string{testResource},
		SigningKey: config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}}, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	fake, _, point := policyPoint(t)
	a.policy = point
	// The grant asserts two scopes; the registration allows one: the token, and the question, carry that one.
	token, err := a.Exchange(context.Background(), issuer.Mint(devauth.Grant{Claims: map[string]any{"scope": "ssh admin"}}), testResource, nil)
	if err != nil || token.Scope != "ssh" {
		t.Fatalf("%+v %v", token, err)
	}
	if q := fake.Asked()[0]; fmt.Sprint(q.Context["scopes"]) != "[ssh]" {
		t.Errorf("the policy was told the scopes %v", q.Context["scopes"])
	}
}
