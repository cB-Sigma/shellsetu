package httpapi

import (
	"crypto/ed25519"
	"crypto/rand"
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
	gateway *devauth.Gateway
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
	server := httptest.NewServer(NewRouter(Deps{Logger: newLogger(logs), Relay: NewRelay(newLogger(logs), targets, 8, nil), Access: access, WAG: authority}))
	t.Cleanup(server.Close)
	return &gatewayRelay{agentWorld: &agentWorld{relay: testRelayIssuer, authority: authority, access: access, server: server, logs: logs}, gateway: gateway}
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
		if response.StatusCode == http.StatusOK {
			t.Errorf("%s: %d", path, response.StatusCode)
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
