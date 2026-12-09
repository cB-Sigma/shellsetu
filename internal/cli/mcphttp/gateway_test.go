package mcphttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// gatewayWorld is the service with --gateway, the stand-in gateway's issuer having a path (/gw), its metadata and
// keys served on loopback.
func gatewayWorld(t *testing.T, ed bool) (*world, *devauth.Gateway) {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	gateway, err := devauth.NewGateway("http://"+server.Listener.Addr().String()+"/gw", ed)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = gateway.Handler()
	server.Start()
	t.Cleanup(server.Close)
	w := newWorld(t, func(s *Settings) { s.Gateway, s.AuthorizationServer = true, gateway.Issuer })
	return w, gateway
}

func TestTheServiceTakesTheGatewaysTokens(t *testing.T) {
	for name, ed := range map[string]bool{"EdDSA": true, "ES256": false} {
		w, gateway := gatewayWorld(t, ed)
		agent, _ := gateway.AgentToken("managed", "agent-1", nil, devauth.GatewayToken{Audience: w.resource})
		person, _ := gateway.PersonToken("ada", "app-1", "corp", devauth.GatewayToken{Audience: w.resource})
		for kind, token := range map[string]string{"agent": agent, "person": person} {
			if response := w.post(t, "/mcp", token, nil); response.StatusCode != http.StatusOK {
				t.Errorf("%s, %s: %d", name, kind, response.StatusCode)
			}
		}
	}
}

func TestTheServiceRefusesEveryOtherGatewayToken(t *testing.T) {
	w, gateway := gatewayWorld(t, true)
	agent := func(changes map[string]any) string {
		token, _ := gateway.AgentToken("managed", "agent-1", nil, devauth.GatewayToken{Audience: w.resource, Changes: changes})
		return token
	}
	person := func(changes map[string]any) string {
		token, _ := gateway.PersonToken("ada", "app-1", "corp", devauth.GatewayToken{Audience: w.resource, Changes: changes})
		return token
	}
	idjag := func(user string) map[string]any {
		return map[string]any{"identity_provider": "corp", "iss": "https://idp.example.test", "sub": "u-ada", "user": user,
			"client_id": "app-1", "policy": "people"}
	}
	other, _ := devauth.NewGateway(gateway.Issuer, true)
	forged, _ := other.AgentToken("managed", "agent-1", nil, devauth.GatewayToken{Audience: w.resource})
	for name, token := range map[string]string{
		"another resource":      agent(map[string]any{"aud": "https://elsewhere.example.test/mcp"}),
		"two audiences":         agent(map[string]any{"aud": []string{w.resource}}),
		"expired":               agent(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"an unknown claim":      agent(map[string]any{"role": "admin"}),
		"an original subject":   agent(map[string]any{"sub": "agent-1"}),
		"an agent with act":     agent(map[string]any{"act": map[string]string{"sub": "app-1"}}),
		"a person without act":  person(map[string]any{"act": nil}),
		"another actor":         person(map[string]any{"act": map[string]string{"sub": "app-2"}}),
		"both shapes":           person(map[string]any{"wag": map[string]any{"sub": "x"}}),
		"another issuer":        agent(map[string]any{"iss": "https://gateway.example.test"}),
		"an agent with idjag":   agent(map[string]any{"idjag": idjag("ada")}),
		"another client_id":     agent(map[string]any{"client_id": "wag:other"}),
		"an unprefixed client":  agent(map[string]any{"client_id": "managed"}),
		"another user in idjag": person(map[string]any{"idjag": idjag("bob")}),
		"another key":           forged,
		"the relay's kind":      w.relay.token(t, w.resource, "deploy", nil, nil),
	} {
		if response := w.post(t, "/mcp", token, nil); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, response.StatusCode)
		}
	}
}

func TestTheMetadataNamesTheGateway(t *testing.T) {
	w, gateway := gatewayWorld(t, true)
	response, err := http.Get(w.server.URL + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var metadata struct {
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if json.NewDecoder(response.Body).Decode(&metadata) != nil || strings.Join(metadata.AuthorizationServers, ",") != gateway.Issuer {
		t.Errorf("%+v", metadata)
	}
}

func TestGatewaySettingsAreChecked(t *testing.T) {
	base := Settings{Relay: "https://ssh.example.com", Resource: "https://mcp.example.com/mcp", Listen: "127.0.0.1:0", Gateway: true}
	if err := base.WithDefaults().Check(); err == nil || !strings.Contains(err.Error(), "--gateway needs --authorization-server") {
		t.Errorf("no gateway issuer: %v", err)
	}
	for issuer, ok := range map[string]bool{"https://gateway.example.com/acme": true, "http://gateway.example.com": false, "https://gateway.example.com?x=1": false} {
		settings := base
		settings.AuthorizationServer = issuer
		if err := settings.WithDefaults().Check(); (err == nil) != ok {
			t.Errorf("%s: %v", issuer, err)
		}
	}
	if got := gatewayMetadataURL("https://gateway.example.com/acme/"); got != "https://gateway.example.com/.well-known/oauth-authorization-server/acme" {
		t.Errorf("RFC 8414 address: %s", got)
	}
}

// gatewayWorldWith is the service with --gateway against a stand-in whose metadata says metadata (nil: its own).
func gatewayWorldWith(t *testing.T, metadata func(issuer string) map[string]any) (*world, *devauth.Gateway) {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	gateway, _ := devauth.NewGateway("http://"+server.Listener.Addr().String(), true)
	mux := http.NewServeMux()
	mux.Handle("/", gateway.Handler())
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(metadata(gateway.Issuer))
	})
	server.Config.Handler = mux
	server.Start()
	t.Cleanup(server.Close)
	w := newWorld(t, func(s *Settings) { s.Gateway, s.AuthorizationServer = true, gateway.Issuer })
	return w, gateway
}

func TestTheGatewaysMetadataMustNameItAndItsOwnKeys(t *testing.T) {
	for name, metadata := range map[string]func(string) map[string]any{
		"another issuer": func(issuer string) map[string]any {
			return map[string]any{"issuer": "https://other.example.test", "jwks_uri": issuer + "/jwks.json"}
		},
		"keys on another origin": func(string) map[string]any { return map[string]any{"jwks_uri": "http://192.0.2.1/jwks.json"} },
		"keys on another scheme": func(issuer string) map[string]any {
			return map[string]any{"jwks_uri": strings.Replace(issuer, "http:", "https:", 1) + "/jwks.json"}
		},
	} {
		w, gateway := gatewayWorldWith(t, func(issuer string) map[string]any {
			m := metadata(issuer)
			if _, ok := m["issuer"]; !ok {
				m["issuer"] = issuer
			}
			return m
		})
		token, _ := gateway.AgentToken("managed", "agent-1", nil, devauth.GatewayToken{Audience: w.resource})
		if response := w.post(t, "/mcp", token, nil); response.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", name, response.StatusCode)
		}
	}
}

func TestTheTokensAlgorithmMustBeItsKeys(t *testing.T) {
	w, gateway := gatewayWorld(t, true)
	token, _ := gateway.AgentToken("managed", "agent-1", nil, devauth.GatewayToken{Audience: w.resource, Header: map[string]any{"alg": "ES256"}})
	if response := w.post(t, "/mcp", token, nil); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("an EdDSA signature that says ES256: %d", response.StatusCode)
	}
	ed := jsonWebKey{KeyType: "OKP", Curve: "Ed25519", X: strings.Repeat("A", 43), KeyID: "k"}
	if _, ok := ed.public(false); ok {
		t.Error("an EdDSA key was taken without --gateway")
	}
	if _, ok := ed.public(true); !ok {
		t.Error("an EdDSA key was refused with --gateway")
	}
}
