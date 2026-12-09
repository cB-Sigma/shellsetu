package agentauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/wag"
	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

const (
	testIdP      = "https://idp.example.test"
	testKeyApp   = "agent-app"
	testBasicApp = "basic-app"
	testSecret   = "a-client-secret-that-is-long-enough-1"
)

// personWorld is an authority with ID-JAG: one identity provider, a private_key_jwt client and a client_secret_basic
// one, and ada linked to the provider's user u-ada.
type personWorld struct {
	authority *Authority
	idp       *devauth.IDJAGIssuer
	app       *devauth.IDJAGClient
	key       *ecdsa.PrivateKey
}

func newPersonWorld(t *testing.T, change func(*config.IDJAG)) *personWorld {
	t.Helper()
	idp, err := devauth.NewIDJAGIssuer(testIdP, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	app, _ := devauth.NewIDJAGClient(testKeyApp)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w := &personWorld{idp: idp, app: app, key: key}
	w.authority = w.with(t, change)
	return w
}

// with is another authority with the world's key, identity provider and clients, and change to its settings.
func (w *personWorld) with(t *testing.T, change func(*config.IDJAG)) *Authority {
	t.Helper()
	hash, _ := secrethash.Hash(testSecret)
	registration, _ := json.Marshal(map[string]any{"id": "corp", "issuer": testIdP, "jwks": w.idp.JWKS(), "policy": map[string]any{}})
	settings := &config.IDJAG{
		Verifier:      json.RawMessage(`{"issuer": "` + testIssuer + `", "resources": ["` + testResource + `"]}`),
		Registrations: []json.RawMessage{registration}, Resources: []string{testResource},
		Clients: []config.IDJAGClient{{ClientID: testKeyApp, Auth: config.ClientAuthPrivateKeyJWT, JWKS: w.app.JWKS()},
			{ClientID: testBasicApp, Auth: config.ClientAuthSecretBasic, SecretHash: hash}},
		Links: []config.IDJAGLink{{Registration: "corp", Subject: "u-ada", User: "ada"}},
	}
	if change != nil {
		change(settings)
	}
	registrationWAG, _ := json.Marshal(map[string]any{"id": "agents", "issuer": testWIP, "jwks": newIssuer(t).JWKS(),
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{testResource}}})
	cfg := &config.WAG{Issuer: testIssuer, TokenEndpoint: testIssuer + config.WAGTokenPath, TokenLifetime: 5 * time.Minute,
		Registrations: []json.RawMessage{registrationWAG}, Agents: []config.WAGAgent{deployAgent}, RelayResources: []string{testResource},
		SigningKey: config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(w.key)}}
	a, err := New(cfg, Options{IDJAG: settings})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// keyRequest is a request by the private_key_jwt client with grant and a fresh assertion.
func (w *personWorld) keyRequest(t *testing.T, grant string) PersonRequest {
	t.Helper()
	assertion, err := w.app.Assertion(testIssuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"client_id": {testKeyApp}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {assertion}}
	return PersonRequest{Assertion: grant, Form: form, Resource: testResource}
}

// basicRequest is a request by the client_secret_basic client with grant and secret.
func basicRequest(grant, secret string) PersonRequest {
	return PersonRequest{Assertion: grant, Form: url.Values{}, Authorization: "Basic", BasicGiven: true, BasicUser: testBasicApp,
		BasicSecret: secret, Resource: testResource}
}

// grant is an ID-JAG for the provider's user sub, to client.
func (w *personWorld) grant(t *testing.T, sub, client string, options ...idjag.SignOption) string {
	t.Helper()
	grant, err := w.idp.Mint(sub, client, append([]idjag.SignOption{idjag.WithResource(testResource)}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func TestAClientGetsATokenForItsPerson(t *testing.T) {
	w := newPersonWorld(t, nil)
	for name, request := range map[string]PersonRequest{
		"private_key_jwt":     w.keyRequest(t, w.grant(t, "u-ada", testKeyApp)),
		"client_secret_basic": basicRequest(w.grant(t, "u-ada", testBasicApp), testSecret),
	} {
		token, err := w.authority.ExchangeForPerson(context.Background(), request)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		person, err := w.authority.VerifyPersonToken(token.AccessToken)
		if err != nil || person.User != "ada" || person.Registration != "corp" || token.ExpiresIn <= 0 || token.ExpiresIn > int((5*time.Minute+accessTokenSkew).Seconds()) {
			t.Errorf("%s: %+v %v (expires in %d)", name, person, err, token.ExpiresIn)
		}
		if _, err := w.authority.VerifyAccessToken(token.AccessToken); err == nil {
			t.Errorf("%s: a person's token passes for an agent's", name)
		}
	}
}

// refusedWith checks that request is refused with reason.
func refusedWith(t *testing.T, a *Authority, name string, request PersonRequest, reason wag.Reason) {
	t.Helper()
	_, err := a.ExchangeForPerson(context.Background(), request)
	if refusal := wag.AsError(err); refusal == nil || refusal.Reason != reason {
		t.Errorf("%s: %v, want %s", name, err, reason)
	}
}

func TestAClientMustBeAuthenticatedAsItself(t *testing.T) {
	w := newPersonWorld(t, nil)
	grant := func() string { return w.grant(t, "u-ada", testBasicApp) }
	none := basicRequest(grant(), "")
	none.BasicGiven, none.Authorization = false, ""
	refusedWith(t, w.authority, "no client authentication", none, idjag.ReasonClientAuthRequired)
	post := none
	post.Assertion, post.Form = grant(), url.Values{"client_id": {testBasicApp}, "client_secret": {testSecret}}
	refusedWith(t, w.authority, "client_secret_post", post, ReasonClientAuthMethod)
	refusedWith(t, w.authority, "a wrong secret", basicRequest(grant(), testSecret+"x"), ReasonClientSecretInvalid)
	unknown := basicRequest(grant(), testSecret)
	unknown.BasicUser = "someone"
	refusedWith(t, w.authority, "an unknown client", unknown, ReasonClientUnknown)
	both := w.keyRequest(t, grant())
	both.BasicGiven, both.Authorization, both.BasicUser, both.BasicSecret = true, "Basic", testBasicApp, testSecret
	refusedWith(t, w.authority, "two methods", both, ReasonClientAuthMethod)
	refusedWith(t, w.authority, "a grant for another client", w.keyRequest(t, w.grant(t, "u-ada", testBasicApp)), idjag.ReasonClientMismatch)
	replayed := w.keyRequest(t, w.grant(t, "u-ada", testKeyApp))
	if _, err := w.authority.ExchangeForPerson(context.Background(), replayed); err != nil {
		t.Fatal(err)
	}
	replayed.Assertion = w.grant(t, "u-ada", testKeyApp)
	refusedWith(t, w.authority, "a client assertion used twice", replayed, "client_assertion_replay")
}

func TestOnlyALinkedPersonForAResourceOfTheRelaysGetsAToken(t *testing.T) {
	w := newPersonWorld(t, nil)
	refusedWith(t, w.authority, "an unlinked user", w.keyRequest(t, w.grant(t, "u-bob", testKeyApp)), idjag.ReasonUserUnknown)
	other := w.keyRequest(t, w.grant(t, "u-ada", testKeyApp))
	other.Resource = "https://elsewhere.example.test/mcp"
	if _, err := w.authority.ExchangeForPerson(context.Background(), other); err == nil {
		t.Error("a token for a resource the relay does not serve")
	}
	actor := w.keyRequest(t, w.grant(t, "u-ada", testKeyApp))
	actor.Form.Set("actor_token", "x")
	refusedWith(t, w.authority, "an actor token", actor, idjag.ReasonActorTokenUnsupported)
	dpop := w.keyRequest(t, w.grant(t, "u-ada", testKeyApp))
	dpop.DPoP = true
	refusedWith(t, w.authority, "DPoP", dpop, idjag.ReasonDPoPUnsupported)
	refusedWith(t, w.authority, "a tenant claim at a single-tenant registration", w.keyRequest(t, w.grant(t, "u-ada", testKeyApp, idjag.WithTenant("t-1"))), "tenant_unknown")
	off := testAuthority(t, newIssuer(t), nil, new(time.Time), deployAgent)
	refusedWith(t, off, "ID-JAG off", w.keyRequest(t, w.grant(t, "u-ada", testKeyApp)), ReasonIDJAGOff)
}

func TestAPersonsTokenHoldsOnlyWhileItsLinkAndClientDo(t *testing.T) {
	w := newPersonWorld(t, nil)
	token, err := w.authority.ExchangeForPerson(context.Background(), w.keyRequest(t, w.grant(t, "u-ada", testKeyApp)))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*config.IDJAG){
		"the link removed": func(s *config.IDJAG) {
			s.Links = []config.IDJAGLink{{Registration: "corp", Subject: "u-bob", User: "bob"}}
		},
		"linked to someone else": func(s *config.IDJAG) { s.Links[0].User = "eve" },
		"the client removed":     func(s *config.IDJAG) { s.Clients = s.Clients[1:] },
	} {
		if _, err := w.with(t, change).VerifyPersonToken(token.AccessToken); err == nil {
			t.Errorf("%s: the token still holds", name)
		}
	}
	if _, err := w.with(t, nil).VerifyPersonToken(token.AccessToken); err != nil {
		t.Errorf("the same configuration: %v", err)
	}
	if !w.authority.ActsForPerson(token.AccessToken) {
		t.Error("a person's token is not told apart")
	}
}

func TestAMultiTenantRegistrationTakesItsTenantOnly(t *testing.T) {
	w := newPersonWorld(t, nil)
	a := w.with(t, func(s *config.IDJAG) {
		registration, _ := json.Marshal(map[string]any{"id": "corp", "issuer": testIdP, "jwks": w.idp.JWKS(), "multi_tenant": true, "tenant": "t-1",
			"policy": map[string]any{}})
		s.Registrations = []json.RawMessage{registration}
		s.Links[0].Tenant = "t-1"
	})
	refusedWith(t, a, "another tenant", w.keyRequest(t, w.grant(t, "u-ada", testKeyApp, idjag.WithTenant("t-2"))), "tenant_unknown")
	refusedWith(t, a, "no tenant", w.keyRequest(t, w.grant(t, "u-ada", testKeyApp)), "tenant_unknown")
	if _, err := a.ExchangeForPerson(context.Background(), w.keyRequest(t, w.grant(t, "u-ada", testKeyApp, idjag.WithTenant("t-1")))); err != nil {
		t.Errorf("its tenant: %v", err)
	}
}

func TestThePersonsLoginTokenNamesThePersonAndTheClient(t *testing.T) {
	w := newPersonWorld(t, nil)
	token, err := w.authority.PersonLoginToken(context.Background(), PersonViaClient{User: "ada", ClientID: testKeyApp, Registration: "corp"},
		"shellsetu-people-via-clients", []string{"ops", "ada"})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	_ = decodePart(strings.Split(token, ".")[1], &claims)
	act, _ := claims["act"].(map[string]any)
	if claims["sub"] != "ada" || act["sub"] != testKeyApp || claims["token_use"] != IssuerTokenUsePerson || claims["principals"] != "ops,ada" ||
		claims["aud"] != "shellsetu-people-via-clients" || claims["exp"].(float64)-claims["iat"].(float64) != 60 {
		t.Errorf("%v", claims)
	}
	if w.authority.IsAccessToken(token) {
		t.Error("a login token passes for an access token")
	}
}

// cimdClient serves a Client ID Metadata Document for a private_key_jwt client on loopback, and answers the client
// (its ID is the document's URL) and the server.
func cimdClient(t *testing.T, method string) (*devauth.IDJAGClient, *httptest.Server) {
	t.Helper()
	var app *devauth.IDJAGClient
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": app.ID, "client_name": "a CIMD client", "token_endpoint_auth_method": method,
			"jwks": json.RawMessage(app.JWKS()), "grant_types": []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}})
	}))
	t.Cleanup(server.Close)
	app, _ = devauth.NewIDJAGClient(server.URL + "/client")
	return app, server
}

func TestACIMDClientAuthenticatesWithItsKeyOnly(t *testing.T) {
	w := newPersonWorld(t, nil)
	app, _ := cimdClient(t, "private_key_jwt")
	a := w.with(t, func(settings *config.IDJAG) {
		settings.CIMD = json.RawMessage(`{"issuer": "` + testIssuer + `", "auth_methods": ["private_key_jwt"], "allow_loopback": true}`)
	})
	assertion, _ := app.Assertion(testIssuer, nil)
	request := PersonRequest{Assertion: w.grant(t, "u-ada", app.ID), Resource: testResource, Form: url.Values{"client_id": {app.ID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}}
	token, err := a.ExchangeForPerson(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if person, err := a.VerifyPersonToken(token.AccessToken); err != nil || person.ClientID != app.ID {
		t.Errorf("%+v %v", person, err)
	}
	// A CIMD client that does not authenticate is no client at all.
	none := PersonRequest{Assertion: w.grant(t, "u-ada", app.ID), Resource: testResource, Form: url.Values{"client_id": {app.ID}}}
	refusedWith(t, a, "a CIMD client without authentication", none, idjag.ReasonClientAuthRequired)
	// Without cimd settings, a URL is no client this relay knows.
	assertion, _ = app.Assertion(testIssuer, nil)
	request.Assertion, request.Form = w.grant(t, "u-ada", app.ID), url.Values{"client_id": {app.ID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	refusedWith(t, w.authority, "a URL without cimd settings", request, ReasonClientUnknown)
}

func TestThePathForPeopleViaClientsSignsOnlyForTheTokensPersonAndClient(t *testing.T) {
	w := newPersonWorld(t, nil)
	token, err := w.authority.ExchangeForPerson(context.Background(), basicRequest(w.grant(t, "u-ada", testBasicApp), testSecret))
	if err != nil {
		t.Fatal(err)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	issuer := NewPersonCertificateIssuer(w.authority, "", nil, certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: time.Minute, Principals: []string{"ops"}}))
	good := certs.Request{IDToken: token.AccessToken, PublicKey: key, User: "ada", Client: testBasicApp}
	certificate, err := issuer.Sign(context.Background(), good)
	if err != nil || !strings.Contains(certificate.KeyId, "client="+testBasicApp) {
		t.Fatalf("%v %v", certificate, err)
	}
	for name, change := range map[string]func(*certs.Request){
		"another person": func(r *certs.Request) { r.User = "bob" },
		"another client": func(r *certs.Request) { r.Client = testKeyApp },
		"no client":      func(r *certs.Request) { r.Client = "" },
		"an agent":       func(r *certs.Request) { r.Agent = &certs.Agent{Name: "deploy"} },
		"another token":  func(r *certs.Request) { r.IDToken = "x.y.z" },
	} {
		request := good
		change(&request)
		if _, err := issuer.Sign(context.Background(), request); err == nil {
			t.Errorf("%s was signed", name)
		}
	}
	// The login token names the person policy's principals; an issuer that signs others is refused.
	wide := NewPersonCertificateIssuer(w.authority, "aud", []string{"ops"}, certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: time.Minute, Principals: []string{"root"}}))
	if _, err := wide.Sign(context.Background(), good); err == nil {
		t.Error("a certificate for principals the policy does not give was passed on")
	}
}

func TestEmailLinksMatchOnlyTheSameASCIIAddress(t *testing.T) {
	w := newPersonWorld(t, nil)
	a := w.with(t, func(settings *config.IDJAG) {
		registration, _ := json.Marshal(map[string]any{"id": "corp", "issuer": testIdP, "jwks": w.idp.JWKS(), "policy": map[string]any{}, "trust_email": true})
		settings.Registrations = []json.RawMessage{registration}
		settings.Links = []config.IDJAGLink{{Registration: "corp", ByEmail: true, Email: "kate.sam@example.com", User: "kate"}}
	})
	grantFor := func(email string) PersonRequest {
		return basicRequest(w.grant(t, "u-other", testBasicApp, idjag.WithEmail(email), idjag.WithClaims(map[string]any{"email_verified": true})), testSecret)
	}
	token, err := a.ExchangeForPerson(context.Background(), grantFor("KATE.Sam@Example.COM"))
	if err != nil {
		t.Fatalf("ASCII case: %v", err)
	}
	if person, err := a.VerifyPersonToken(token.AccessToken); err != nil || person.User != "kate" {
		t.Errorf("%+v %v", person, err)
	}
	for name, email := range map[string]string{"the Kelvin sign": "Kate.sam@example.com", "the long s": "kate.ſam@example.com"} {
		refusedWith(t, a, name, grantFor(email), idjag.ReasonUserUnknown)
	}
}

func TestEveryClientAuthenticationFailureSaysTheSame(t *testing.T) {
	w := newPersonWorld(t, nil)
	unknown := basicRequest(w.grant(t, "u-ada", testBasicApp), testSecret)
	unknown.BasicUser = "no-such-app"
	wrongMethod := basicRequest(w.grant(t, "u-ada", testKeyApp), testSecret)
	wrongMethod.BasicUser = testKeyApp
	badAssertion := w.keyRequest(t, w.grant(t, "u-ada", testKeyApp))
	badAssertion.Form.Set("client_assertion", badAssertion.Form.Get("client_assertion")[:20]+"x.y.z")
	noAuth := PersonRequest{Assertion: w.grant(t, "u-ada", testKeyApp), Form: url.Values{"client_id": {testKeyApp}}, Resource: testResource}
	refusedWith(t, w.authority, "client_id in the form but no authentication", noAuth, idjag.ReasonClientAuthRequired)
	noAuth.Assertion = w.grant(t, "u-ada", testKeyApp)
	for name, request := range map[string]PersonRequest{
		"an unknown client": unknown, "a wrong secret": basicRequest(w.grant(t, "u-ada", testBasicApp), testSecret+"x"),
		"the wrong method": wrongMethod, "a bad assertion": badAssertion, "client_id without authentication": noAuth,
	} {
		_, err := w.authority.ExchangeForPerson(context.Background(), request)
		refusal := wag.AsError(err)
		if refusal == nil || refusal.Code != wag.CodeInvalidClient || refusal.ErrorDescription() != "client authentication failed (the client must correct the request)" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSecretChecksAreBoundedNotQueued(t *testing.T) {
	w := newPersonWorld(t, nil)
	checks := w.authority.persons.checks
	for i := 0; i < cap(checks); i++ {
		checks <- struct{}{}
	}
	_, err := w.authority.ExchangeForPerson(context.Background(), basicRequest(w.grant(t, "u-ada", testBasicApp), testSecret))
	if refusal := wag.AsError(err); refusal == nil || refusal.Reason != ReasonClientAuthBusy || refusal.StatusCode() != 503 {
		t.Fatalf("all checks busy: %v", err)
	}
	<-checks
	if _, err := w.authority.ExchangeForPerson(context.Background(), basicRequest(w.grant(t, "u-ada", testBasicApp), testSecret)); err != nil {
		t.Errorf("a check free: %v", err)
	}
}

func TestTheAccessTokenNeverOutlivesTheGrant(t *testing.T) {
	w := newPersonWorld(t, nil)
	short := basicRequest(w.grant(t, "u-ada", testBasicApp, idjag.WithTTL(20*time.Second)), testSecret)
	token, err := w.authority.ExchangeForPerson(context.Background(), short)
	if err != nil || token.ExpiresIn > 20 || token.ExpiresIn <= 0 {
		t.Errorf("a grant with 20 s left: %d %v", token.ExpiresIn, err)
	}
	spent := basicRequest(w.grant(t, "u-ada", testBasicApp, idjag.WithNow(time.Now().Add(-70*time.Second)), idjag.WithTTL(time.Minute)), testSecret)
	refusedWith(t, w.authority, "a grant that expired within the clock skew", spent, wag.ReasonExpired)
}

func TestSecretChecksAtOnceFollowGOMAXPROCSUpToACap(t *testing.T) {
	before := runtime.GOMAXPROCS(64)
	defer runtime.GOMAXPROCS(before)
	if n := secretChecks(); n != maxSecretChecks {
		t.Errorf("64 processors: %d at once", n)
	}
	runtime.GOMAXPROCS(1)
	if n := secretChecks(); n != 1 {
		t.Errorf("one processor (a one-CPU container): %d at once", n)
	}
	if w := newPersonWorld(t, nil); cap(w.authority.persons.checks) != 1 {
		t.Errorf("the authority checks %d at once on one processor", cap(w.authority.persons.checks))
	}
}

func TestAnIDJAGIsUsedOnce(t *testing.T) {
	w := newPersonWorld(t, nil)
	grant := w.grant(t, "u-ada", testKeyApp)
	if _, err := w.authority.ExchangeForPerson(context.Background(), w.keyRequest(t, grant)); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, w.authority, "the same ID-JAG with a fresh client assertion", w.keyRequest(t, grant), wag.ReasonReplay)
}

// emailWorld is the authority with a registration that trusts email and ada linked by her address.
func emailWorld(t *testing.T, w *personWorld, links ...config.IDJAGLink) *Authority {
	t.Helper()
	return w.with(t, func(settings *config.IDJAG) {
		registration, _ := json.Marshal(map[string]any{"id": "corp", "issuer": testIdP, "jwks": w.idp.JWKS(), "policy": map[string]any{}, "trust_email": true})
		settings.Registrations, settings.Links = []json.RawMessage{registration}, links
	})
}

func TestAnEmailLinkNeedsAVerifiedEmail(t *testing.T) {
	w := newPersonWorld(t, nil)
	a := emailWorld(t, w, config.IDJAGLink{Registration: "corp", ByEmail: true, Email: "ada@example.com", User: "ada"})
	for name, claims := range map[string]map[string]any{"email_verified false": {"email_verified": false}, "no email_verified": {}} {
		request := basicRequest(w.grant(t, "u-x", testBasicApp, idjag.WithEmail("ada@example.com"), idjag.WithClaims(claims)), testSecret)
		refusedWith(t, a, name, request, idjag.ReasonUserUnknown)
	}
}

func TestASubLinkWinsOverAnEmailLink(t *testing.T) {
	w := newPersonWorld(t, nil)
	email := config.IDJAGLink{Registration: "corp", ByEmail: true, Email: "ada@example.com", User: "ada"}
	sub := config.IDJAGLink{Registration: "corp", Subject: "u-1", User: "bob"}
	for name, links := range map[string][]config.IDJAGLink{"email link first": {email, sub}, "sub link first": {sub, email}} {
		a := emailWorld(t, w, links...)
		request := basicRequest(w.grant(t, "u-1", testBasicApp, idjag.WithEmail("ada@example.com"), idjag.WithClaims(map[string]any{"email_verified": true})), testSecret)
		token, err := a.ExchangeForPerson(context.Background(), request)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if person, err := a.VerifyPersonToken(token.AccessToken); err != nil || person.User != "bob" {
			t.Errorf("%s: %+v %v", name, person, err)
		}
	}
	// A token issued by an email link stops working once a sub link makes the same user someone else.
	emailOnly := emailWorld(t, w, email)
	token, err := emailOnly.ExchangeForPerson(context.Background(),
		basicRequest(w.grant(t, "u-1", testBasicApp, idjag.WithEmail("ada@example.com"), idjag.WithClaims(map[string]any{"email_verified": true})), testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := emailWorld(t, w, email, sub).VerifyPersonToken(token.AccessToken); err == nil {
		t.Error("ada's token held although a sub link now makes that user bob")
	}
}
