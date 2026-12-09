package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

const (
	testPeopleIdP  = "https://idp.example.test"
	testKeyClient  = "key-app"
	testBasic      = "basic-app"
	testBasicValue = "a-client-secret-that-is-long-enough-1"
)

// clientWorld is the agent world with ID-JAG: an identity provider whose user u-ada is ada, a private_key_jwt client
// and a client_secret_basic one, and people via clients' certificates from the relay's own CA (principal ops).
type clientWorld struct {
	*agentWorld
	idp *devauth.IDJAGIssuer
	app *devauth.IDJAGClient
}

func newClientWorld(t *testing.T, certificates bool) *clientWorld {
	t.Helper()
	if !certificates {
		return newClientWorldWith(t, nil)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	return newClientWorldWith(t, func(options *agentWorldOptions) {
		options.clients = func(authority *agentauth.Authority) *certs.Service {
			local := certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: 5 * time.Minute, Principals: []string{"ops"}})
			return certs.NewService(agentauth.NewPersonCertificateIssuer(authority, "", nil, local), nil)
		}
	})
}

// newClientWorldWith starts the client world with change to how it starts.
func newClientWorldWith(t *testing.T, change func(*agentWorldOptions)) *clientWorld {
	t.Helper()
	w := &clientWorld{}
	w.app, _ = devauth.NewIDJAGClient(testKeyClient)
	options := agentWorldOptions{settings: agentSettings, people: func(relay string) *config.IDJAG {
		var err error
		if w.idp, err = devauth.NewIDJAGIssuer(testPeopleIdP, relay); err != nil {
			t.Fatal(err)
		}
		hash, _ := secrethash.Hash(testBasicValue)
		registration, _ := json.Marshal(map[string]any{"id": "corp", "issuer": testPeopleIdP, "jwks": w.idp.JWKS(), "policy": map[string]any{}})
		return &config.IDJAG{
			Verifier:      json.RawMessage(`{"issuer": "` + relay + `", "resources": ["` + testResource + `"]}`),
			Registrations: []json.RawMessage{registration}, RegistrationNames: []string{"corp"}, Resources: []string{testResource},
			Clients: []config.IDJAGClient{{ClientID: testKeyClient, Auth: config.ClientAuthPrivateKeyJWT, JWKS: w.app.JWKS()},
				{ClientID: testBasic, Auth: config.ClientAuthSecretBasic, SecretHash: hash}},
			Links: []config.IDJAGLink{{Registration: "corp", Subject: "u-ada", User: "ada"}},
		}
	}}
	if change != nil {
		change(&options)
	}
	w.agentWorld = startAgentWorld(t, options)
	return w
}

// grant is an ID-JAG for the provider's user u-ada, to client.
func (w *clientWorld) grant(t *testing.T, client string) string {
	t.Helper()
	grant, err := w.idp.Mint("u-ada", client, idjag.WithResource(testResource))
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

// exchange posts a token request with grant, as client with secret (Basic) or else with a private_key_jwt assertion.
func (w *clientWorld) exchange(t *testing.T, client, secret string) *http.Response {
	t.Helper()
	form := url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "resource": {testResource}, "assertion": {w.grant(t, client)}}
	if secret == "" {
		assertion, err := w.app.Assertion(w.relay, nil)
		if err != nil {
			t.Fatal(err)
		}
		form.Set("client_id", client)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	}
	req, _ := http.NewRequest(http.MethodPost, w.server.URL+config.WAGTokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(client), url.QueryEscape(secret))
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

// tokenVia is an access token for ada via client (the Basic one when secret is set).
func (w *clientWorld) tokenVia(t *testing.T, client, secret string) string {
	t.Helper()
	response := w.exchange(t, client, secret)
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&body) != nil || body.RefreshToken != "" {
		t.Fatalf("no token via %s: %d", client, response.StatusCode)
	}
	return body.AccessToken
}

func TestBothKindsOfClientGetATokenForTheirPerson(t *testing.T) {
	w := newClientWorld(t, false)
	for client, token := range map[string]string{testKeyClient: w.tokenVia(t, testKeyClient, ""), testBasic: w.tokenVia(t, testBasic, testBasicValue)} {
		person, err := w.authority.VerifyPersonToken(token)
		if err != nil || person.User != "ada" || person.ClientID != client {
			t.Errorf("%s: %+v %v", client, person, err)
		}
	}
	if !strings.Contains(w.logs.String(), `msg="ID-JAG accepted"`) {
		t.Errorf("log: %s", w.logs)
	}
}

func TestAClientWithTheWrongSecretIsChallenged(t *testing.T) {
	w := newClientWorld(t, false)
	response := w.exchange(t, testBasic, testBasicValue+"x")
	var body map[string]any
	_ = json.NewDecoder(response.Body).Decode(&body)
	if response.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" ||
		response.Header.Get("WWW-Authenticate") != `Basic realm="shellsetu"` {
		t.Errorf("%d %v %q", response.StatusCode, body, response.Header.Get("WWW-Authenticate"))
	}
	// Without Basic, no challenge: the private_key_jwt client's grant presented by no client at all.
	form := url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "resource": {testResource}, "assertion": {w.grant(t, testKeyClient)}}
	plain, err := http.PostForm(w.server.URL+config.WAGTokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Body.Close()
	if plain.StatusCode == http.StatusOK || plain.Header.Get("WWW-Authenticate") != "" {
		t.Errorf("no client authentication: %d %q", plain.StatusCode, plain.Header.Get("WWW-Authenticate"))
	}
	// Naming the client in the form is no authentication either.
	form = url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "resource": {testResource}, "assertion": {w.grant(t, testKeyClient)},
		"client_id": {testKeyClient}}
	named, err := http.PostForm(w.server.URL+config.WAGTokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	defer named.Body.Close()
	var refused map[string]any
	_ = json.NewDecoder(named.Body).Decode(&refused)
	if named.StatusCode != http.StatusUnauthorized || refused["error"] != "invalid_client" ||
		!strings.HasPrefix(refused["error_description"].(string), "client authentication failed") {
		t.Errorf("client_id without authentication: %d %v", named.StatusCode, refused)
	}
}

func TestTheMetadataAdvertisesBothProfilesWithIDJAG(t *testing.T) {
	w := newClientWorld(t, false)
	status, body := w.call(t, http.MethodGet, "/.well-known/oauth-authorization-server", "", nil)
	encoded, _ := json.Marshal(body)
	for _, want := range []string{agentauth.GrantProfileWAG, "urn:ietf:params:oauth:grant-profile:id-jag", "client_secret_basic", "private_key_jwt", `"none"`} {
		if status != http.StatusOK || !strings.Contains(string(encoded), want) {
			t.Errorf("%d: %s lacks %s", status, encoded, want)
		}
	}
}

func TestAPersonViaAClientIsHeldToTheAgentPolicyAsThemselves(t *testing.T) {
	w := newClientWorld(t, false)
	token := w.tokenVia(t, testBasic, testBasicValue)
	if status, body := w.ticket(t, token, "web-1"); status != http.StatusOK || body["ticket"] == nil {
		t.Fatalf("web-1: %d %v", status, body)
	}
	if status, body := w.ticket(t, token, "api-1"); status != http.StatusForbidden || body["code"] != codeAgentTargetNotAllowed {
		t.Errorf("api-1 (not in AGENT_TARGETS): %d %v", status, body)
	}
	if status, body := w.ticket(t, token, "addr:192.0.2.10:22"); status != http.StatusForbidden || body["code"] != codeViaClientNotAllowed {
		t.Errorf("a personal connection: %d %v", status, body)
	}
	if !strings.Contains(w.logs.String(), "user=ada via_client="+testBasic) {
		t.Errorf("the refusals do not name the person and the client: %s", w.logs)
	}
	// A person via a client is never the relay's agent: the agents' paths do not take the token.
	if _, err := w.authority.VerifyAccessToken(token); err == nil {
		t.Error("the token passed for an agent's")
	}
}

// meshOn is a mesh gate that must never be asked: a person via a client is refused before.
type meshOn struct{ mesh.Gate }

func TestAPersonViaAClientIsRefusedWhereTheMeshChecksTheirDevice(t *testing.T) {
	w := newClientWorld(t, true)
	token := w.tokenVia(t, testKeyClient, "")
	w.access.Gate = meshOn{}
	if status, body := w.ticket(t, token, "web-1"); status != http.StatusForbidden || body["code"] != codeViaClientNotAllowed {
		t.Errorf("ticket: %d %v", status, body)
	}
	if status, body := w.call(t, http.MethodPost, certificatesPath, token, agentKeyBody(t)); status != http.StatusForbidden || body["code"] != codeViaClientNotAllowed {
		t.Errorf("certificate: %d %v", status, body)
	}
}

func TestAPersonViaAClientsCertificateIsThePersonsNamingTheClient(t *testing.T) {
	w := newClientWorld(t, true)
	token := w.tokenVia(t, testBasic, testBasicValue)
	body := agentKeyBody(t)
	delete(body, "principals")
	status, answer := w.call(t, http.MethodPost, certificatesPath, token, body)
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, answer)
	}
	parsed, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(answer["certificate"].(string)))
	certificate := parsed.(*ssh.Certificate)
	if !strings.Contains(certificate.KeyId, "user=ada") || !strings.Contains(certificate.KeyId, "client="+testBasic) ||
		strings.Join(certificate.ValidPrincipals, ",") != "ops" {
		t.Errorf("key ID %q, principals %v", certificate.KeyId, certificate.ValidPrincipals)
	}
	if !strings.Contains(w.logs.String(), "via_client="+testBasic) {
		t.Errorf("log: %s", w.logs)
	}
	// Without a path for people via clients there is no certificate, and never one from the agents' path.
	none := newClientWorld(t, false)
	if status, answer := none.call(t, http.MethodPost, certificatesPath, none.tokenVia(t, testBasic, testBasicValue), agentKeyBody(t)); status != http.StatusForbidden || answer["code"] != codeClientCertificatesOff {
		t.Errorf("no path: %d %v", status, answer)
	}
}

func TestAPersonViaAClientHasNoAISuggestions(t *testing.T) {
	relay := NewRelay(newLogger(&syncBuffer{}), nil, 8, nil)
	recorder := httptest.NewRecorder()
	if !relay.refuseRelayAgent(recorder, accessapi.Person{Email: "ada", ViaClient: testBasic}, "AI suggestions") || recorder.Code != http.StatusForbidden {
		t.Errorf("%d %s", recorder.Code, recorder.Body)
	}
}

// loggedWithPeopleViaClients: a person via a client has a certificate signed, is refused a server outside
// AGENT_TARGETS, and opens a session: every line names the client.
func loggedWithPeopleViaClients(t *testing.T) string {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	echo := echoServer(t).Addr().String()
	w := newClientWorldWith(t, func(options *agentWorldOptions) {
		options.jsonLines = true
		options.relay = func(relay *Relay) { recordDials(relay, echo) }
		options.clients = func(authority *agentauth.Authority) *certs.Service {
			local := certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: 5 * time.Minute, Principals: []string{"ops"}})
			return certs.NewService(agentauth.NewPersonCertificateIssuer(authority, "", nil, local), nil)
		}
	})
	token := w.tokenVia(t, testBasic, testBasicValue)
	key := agentKeyBody(t)
	delete(key, "principals")
	if status, body := w.call(t, http.MethodPost, certificatesPath, token, key); status != http.StatusOK {
		t.Fatalf("certificate: %d %v", status, body)
	}
	w.ticket(t, token, "api-1")
	status, body := w.ticket(t, token, "web-1")
	ticket, _ := body["ticket"].(string)
	if status != http.StatusOK || ticket == "" {
		t.Fatalf("ticket: %d %v", status, body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket, _, err := dialRelay(ctx, "ws"+strings.TrimPrefix(w.server.URL, "http")+relayPath+"?target=web-1&ticket="+ticket, nil)
	if err != nil {
		t.Fatal(err)
	}
	greetsAndEchoes(t, socket)
	_ = socket.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(w.logs.String(), `"msg":"relay closed"`) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	return w.logs.String()
}

func TestACertificateSignedThroughAClientVouchesOnlyForThatClient(t *testing.T) {
	now := time.Now()
	book := &issuedBook{}
	book.remember(issuedCertificate{serial: "7", fingerprint: "f", user: "ada", client: testBasic, validBefore: now.Add(time.Hour)}, now)
	claim := certificateClaim{serial: "7", fingerprint: "f"}
	for who, want := range map[accessapi.Person]bool{
		{Email: "ada", ViaClient: testBasic}: true, {Email: "ada"}: false, {Email: "ada", ViaClient: testKeyClient}: false,
	} {
		if book.vouches(claim, who, now) != want {
			t.Errorf("%+v: want %v", who, want)
		}
	}
}

// exchangedToken is an identity provider's access token from RFC 8693 token exchange: typ at+jwt and act, as
// Keycloak, ZITADEL and Okta make them (unsigned: the test's sign-in takes any token).
func exchangedToken(issuer string) string {
	part := func(v any) string {
		raw, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	return part(map[string]string{"alg": "ES256", "typ": "at+jwt"}) + "." +
		part(map[string]any{"iss": issuer, "sub": "alice", "act": map[string]string{"sub": "some-service"}}) + ".c2ln"
}

func TestAPersonsOwnTokenWithActStillSignsIn(t *testing.T) {
	for name, w := range map[string]*agentWorld{"WAG on": newAgentWorld(t, agentSettings, nil, ""), "ID-JAG on": newClientWorld(t, false).agentWorld} {
		w.access.Verifier = personNamed{user: "alice"}
		if status, body := w.call(t, http.MethodGet, "/api/v1/targets", exchangedToken("https://login.example.test"), nil); status != http.StatusOK {
			t.Errorf("%s: %d %v", name, status, body)
		}
		// Only the relay's own access token with act is a person via a client: one that is not good is refused.
		if status, _ := w.call(t, http.MethodGet, "/api/v1/targets", exchangedToken(w.relay), nil); status != http.StatusUnauthorized {
			t.Errorf("%s: a forged token of the relay's with act: %d", name, status)
		}
	}
}
