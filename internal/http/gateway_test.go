package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// gatewayRelay is a relay in gateway mode: a stand-in gateway over TLS, its agent agent-1 of registration managed
// mapped to deploy (web-*), its user ada-gw linked to ada, and both certificate paths on the relay's own CA.
type gatewayRelay struct {
	*agentWorld
	gateway       *devauth.Gateway
	gatewayServer *httptest.Server
}

func newGatewayRelay(t *testing.T) *gatewayRelay {
	t.Helper()
	gatewayServer := httptest.NewUnstartedServer(nil)
	gatewayServer.StartTLS()
	t.Cleanup(gatewayServer.Close)
	gateway, err := devauth.NewGateway(gatewayServer.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer.Config.Handler = gateway.Handler()
	logs := &syncBuffer{}
	settings := &config.WAGGateway{Issuer: gatewayServer.URL, JWKSURL: gatewayServer.URL + "/jwks.json", Audiences: []string{testResource},
		RelayIssuer: testRelayIssuer,
		Agents:      []config.WAGAgent{{Name: "deploy", Registration: "managed", AgentID: "agent-1", Principal: "agent-deploy", Targets: []string{"web-*"}}},
		People:      []config.GatewayPerson{{User: "ada-gw", RelayUser: "ada"}}}
	authority, err := agentauth.NewGateway(settings, gatewayServer.Client(), agentauth.Options{Logger: newLogger(logs)})
	if err != nil {
		t.Fatal(err)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	perAgent := func(principal string) certs.Issuer {
		var principals []string
		if principal != "" {
			principals = []string{principal}
		}
		return certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: 5 * time.Minute, Principals: principals})
	}
	targets := []Target{{ID: "web-1", Name: "web-1", Host: "192.0.2.10"}, {ID: "db-1", Name: "db-1", Host: "192.0.2.12"}}
	access := &Access{
		Verifier:                 personNamed{user: "alice"},
		Agents:                   &AgentPolicy{Targets: []string{"web-*", "db-1"}, MaxSession: time.Minute, MaxPerPerson: 4, MaxSessions: 10, TicketsPerMinute: 4, CertificatesPerMinute: 6},
		Certificates:             certs.NewService(perAgent("someone"), newLogger(logs)),
		AgentCertificates:        certs.NewService(agentauth.NewCertificateIssuer(authority, "", perAgent(""), perAgent), newLogger(logs)),
		AgentCertificatesWAGOnly: true,
		ClientCertificates:       certs.NewService(agentauth.NewPersonCertificateIssuer(authority, "", nil, perAgent("ops")), newLogger(logs)),
	}
	server := httptest.NewServer(NewRouter(Deps{Logger: newLogger(logs), Relay: NewRelay(newLogger(logs), targets, 8, nil), Access: access, WAG: authority, Web: testWeb()}))
	t.Cleanup(server.Close)
	return &gatewayRelay{agentWorld: &agentWorld{relay: testRelayIssuer, authority: authority, access: access, server: server, logs: logs}, gateway: gateway,
		gatewayServer: gatewayServer}
}

func (g *gatewayRelay) agentToken(t *testing.T, changes map[string]any) string {
	t.Helper()
	token, err := g.gateway.AgentToken("managed", "wimse://agent-1", map[string]any{"agent_id": "agent-1"},
		devauth.GatewayToken{Audience: testResource, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (g *gatewayRelay) personToken(t *testing.T, changes map[string]any) string {
	t.Helper()
	token, err := g.gateway.PersonToken("ada-gw", "app-1", "corp", devauth.GatewayToken{Audience: testResource, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestAGatewayAgentIsTheRelaysAgent(t *testing.T) {
	g := newGatewayRelay(t)
	token := g.agentToken(t, nil)
	status, body := g.call(t, http.MethodGet, "/api/v1/targets", token, nil)
	if listed, _ := body["targets"].([]any); status != http.StatusOK || len(listed) != 1 {
		t.Errorf("targets: %d %v", status, body)
	}
	if status, body := g.ticket(t, token, "web-1"); status != http.StatusOK || body["ticket"] == nil {
		t.Errorf("web-1: %d %v", status, body)
	}
	if status, body := g.ticket(t, token, "db-1"); status != http.StatusForbidden || body["code"] != codeAgentTargetNotAllowed {
		t.Errorf("db-1, outside the mapping: %d %v", status, body)
	}
	if principals := g.signedFor(t, token); strings.Join(principals, ",") != "agent-deploy" {
		t.Errorf("certificate principals %v", principals)
	}
	if !strings.Contains(g.logs.String(), "user=wag:deploy") {
		t.Errorf("log: %s", g.logs)
	}
}

func TestAGatewayPersonIsThePersonViaTheClient(t *testing.T) {
	g := newGatewayRelay(t)
	token := g.personToken(t, nil)
	if status, body := g.ticket(t, token, "web-1"); status != http.StatusOK || body["ticket"] == nil {
		t.Errorf("web-1: %d %v", status, body)
	}
	if status, body := g.ticket(t, token, "addr:192.0.2.10:22"); status != http.StatusForbidden || body["code"] != codeViaClientNotAllowed {
		t.Errorf("a personal connection: %d %v", status, body)
	}
	g.access.Gate = meshOn{}
	if status, body := g.ticket(t, token, "web-1"); status != http.StatusForbidden || body["code"] != codeViaClientNotAllowed {
		t.Errorf("with a mesh check: %d %v", status, body)
	}
	g.access.Gate = nil
	key := agentKeyBody(t)
	delete(key, "principals")
	status, body := g.call(t, http.MethodPost, certificatesPath, token, key)
	if status != http.StatusOK || !strings.Contains(g.logs.String(), "user=ada via_client=app-1") {
		t.Errorf("certificate: %d %v %s", status, body, g.logs)
	}
	if !g.authority.PeopleViaClients() {
		t.Error("gateway mode with people takes no people via clients")
	}
}

func TestGatewayModeHasNoTokenEndpointAndRefusesOtherTokens(t *testing.T) {
	g := newGatewayRelay(t)
	for _, path := range []string{agentauth.MetadataPath, agentauth.JWKSPath} {
		response, err := http.Get(g.server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Errorf("%s without a login key: %d", path, response.StatusCode)
		}
	}
	response, err := http.PostForm(g.server.URL+config.WAGTokenPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Errorf("the token endpoint: %d", response.StatusCode)
	}
	for name, token := range map[string]string{
		"another audience": g.agentToken(t, map[string]any{"aud": "https://elsewhere.example.test/mcp"}),
		"an unknown claim": g.personToken(t, map[string]any{"admin": true}),
		"an unlinked user": g.personToken(t, map[string]any{"sub": "bob-gw"}),
	} {
		if status, body := g.call(t, http.MethodGet, "/api/v1/targets", token, nil); status != http.StatusUnauthorized {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
	// A person's own token, even one with act, still signs in as the person.
	if status, _ := g.call(t, http.MethodGet, "/api/v1/targets", exchangedToken("https://login.example.test"), nil); status != http.StatusOK {
		t.Errorf("a person's own token: %d", status)
	}
}

func TestWithoutAnIssuerEveryoneHearsSoFirst(t *testing.T) {
	g := newGatewayRelay(t)
	g.access.Certificates = nil
	person := newClientWorld(t, true)
	person.access.Certificates = nil
	person.access.Verifier = personNamed{user: "alice"}
	for name, call := range map[string]func() (int, map[string]any){
		"agent": func() (int, map[string]any) {
			return g.call(t, http.MethodPost, certificatesPath, g.agentToken(t, nil), agentKeyBody(t))
		},
		"via client": func() (int, map[string]any) {
			return g.call(t, http.MethodPost, certificatesPath, g.personToken(t, nil), "not a body")
		},
		"person": func() (int, map[string]any) {
			return person.call(t, http.MethodPost, certificatesPath, "a-person's-token", agentKeyBody(t))
		},
	} {
		if status, body := call(); status != http.StatusNotFound || body["code"] != codeCertificatesOff {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
	// With the gateway signing, the agents' path exists although the people's does not: a person's own request still
	// hears 404.
	g.access.GatewaySigns = true
	if status, body := g.call(t, http.MethodPost, certificatesPath, g.agentToken(t, nil), agentKeyBody(t)); status == http.StatusNotFound {
		t.Errorf("with the gateway signing: %d %v", status, body)
	}
	own := agentKeyBody(t)
	delete(own, "clientKind")
	if status, body := g.call(t, http.MethodPost, certificatesPath, exchangedToken("https://login.example.test"), own); status != http.StatusNotFound || body["code"] != codeCertificatesOff {
		t.Errorf("a person's own request with the gateway signing: %d %v", status, body)
	}
}

func TestTokensThatCannotBeCheckedNowAre503(t *testing.T) {
	g := newGatewayRelay(t)
	agent, person := g.agentToken(t, nil), g.personToken(t, nil)
	g.gatewayServer.Close()
	for name, token := range map[string]string{"agent": agent, "person": person} {
		req, _ := http.NewRequest(http.MethodGet, g.server.URL+"/api/v1/targets", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "1" {
			t.Errorf("%s: %d %q", name, response.StatusCode, response.Header.Get("Retry-After"))
		}
	}
}

// notReadyIssuer answers every signing with err.
type notReadyIssuer struct{ err error }

func (n notReadyIssuer) Name() string                { return "not-ready" }
func (n notReadyIssuer) Address() string             { return "nowhere" }
func (n notReadyIssuer) Check(context.Context) error { return nil }
func (n notReadyIssuer) BrowserCanSign() bool        { return false }
func (n notReadyIssuer) Sign(context.Context, certs.Request) (*ssh.Certificate, error) {
	return nil, n.err
}

func TestALoginKeyNotYetCheckedIsA503ToRetryInASecond(t *testing.T) {
	g := newGatewayRelay(t)
	for name, c := range map[string]struct {
		err   error
		retry string
	}{
		"the login key not yet checked": {errors.Join(certs.ErrUnavailable, agentauth.ErrKeyNotReady), "1"},
		"the issuer down":               {certs.ErrUnavailable, ""},
	} {
		g.access.AgentCertificates = certs.NewService(notReadyIssuer{c.err}, newLogger(g.logs))
		body, _ := json.Marshal(agentKeyBody(t))
		req, _ := http.NewRequest(http.MethodPost, g.server.URL+certificatesPath, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+g.agentToken(t, nil))
		req.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != c.retry {
			t.Errorf("%s: %d %q", name, response.StatusCode, response.Header.Get("Retry-After"))
		}
	}
}
