package agentauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// gatewayWorld is an authority in gateway mode trusting a stand-in gateway served over TLS: the agent deploy for
// the gateway's agent agent-1 of registration agents, and ada for the gateway's user ada-gw.
type gatewayWorld struct {
	authority *Authority
	gateway   *devauth.Gateway
	logs      *bytes.Buffer
}

func newGatewayWorld(t *testing.T, ed bool, change func(*config.WAGGateway)) *gatewayWorld {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, err := devauth.NewGateway(server.URL, ed)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = gateway.Handler()
	return startGatewayWorld(t, gateway, server, change)
}

// startGatewayWorld builds the authority for gateway, served by server.
func startGatewayWorld(t *testing.T, gateway *devauth.Gateway, server *httptest.Server, change func(*config.WAGGateway)) *gatewayWorld {
	t.Helper()
	cfg := &config.WAGGateway{Issuer: server.URL, JWKSURL: server.URL + "/jwks.json", Audiences: []string{testResource}, RelayIssuer: testIssuer,
		Agents: []config.WAGAgent{deployAgent}, People: []config.GatewayPerson{{User: "ada-gw", RelayUser: "ada", Principals: []string{"ops"}}}}
	if change != nil {
		change(cfg)
	}
	logs := &bytes.Buffer{}
	authority, err := NewGateway(cfg, server.Client(), Options{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	if err != nil {
		t.Fatal(err)
	}
	return &gatewayWorld{authority: authority, gateway: gateway, logs: logs}
}

// agentToken is the gateway's token for agent-1 of registration agents, with changes.
func (w *gatewayWorld) agentToken(t *testing.T, changes map[string]any) string {
	t.Helper()
	token, err := w.gateway.AgentToken("agents", "wimse://agent-1", map[string]any{"agent_id": "agent-1"},
		devauth.GatewayToken{Audience: testResource, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// personToken is the gateway's token for its user ada-gw via app-1, with changes.
func (w *gatewayWorld) personToken(t *testing.T, changes map[string]any) string {
	t.Helper()
	token, err := w.gateway.PersonToken("ada-gw", "app-1", "corp", devauth.GatewayToken{Audience: testResource, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestTheGatewaysAgentAndPersonTokensAreTaken(t *testing.T) {
	for name, ed := range map[string]bool{"EdDSA": true, "ES256": false} {
		t.Run(name, func(t *testing.T) { checkGatewayTokensTaken(t, newGatewayWorld(t, ed, nil)) })
	}
}

// checkGatewayTokensTaken: w takes its gateway's agent and person tokens, each for what it is only.
func checkGatewayTokensTaken(t *testing.T, w *gatewayWorld) {
	token, person := w.agentToken(t, nil), w.personToken(t, nil)
	if !w.authority.IsAccessToken(token) || w.authority.ActsForPerson(token) || !w.authority.ActsForPerson(person) {
		t.Fatal("the tokens are not told apart")
	}
	agent, err := w.authority.VerifyAccessToken(token)
	if err != nil || agent.Name != "deploy" || agent.Principal != "agent-deploy" || agent.AgentID != "agent-1" {
		t.Errorf("agent %+v %v", agent, err)
	}
	via, err := w.authority.VerifyPersonToken(person)
	if err != nil || via.User != "ada" || via.ClientID != "app-1" || via.Registration != "corp" {
		t.Errorf("person %+v %v", via, err)
	}
	if _, err := w.authority.VerifyPersonToken(token); err == nil {
		t.Error("an agent's token passed for a person's")
	}
	if _, err := w.authority.VerifyAccessToken(person); err == nil {
		t.Error("a person's token passed for an agent's")
	}
}

func TestEveryOtherGatewayAgentTokenIsRefused(t *testing.T) {
	w := newGatewayWorld(t, true, nil)
	wag := map[string]any{"iss": "https://wip.example.test", "sub": "wimse://agent-1", "registration": "agents", "policy": "agents", "agent_id": "agent-1"}
	with := func(name string, value any) map[string]any {
		changed := map[string]any{}
		for k, v := range wag {
			changed[k] = v
		}
		changed[name] = value
		return map[string]any{"wag": changed}
	}
	for name, changes := range map[string]map[string]any{
		"another audience":                 {"aud": "https://elsewhere.example.test/mcp"},
		"two audiences":                    {"aud": []string{testResource}},
		"expired":                          {"exp": time.Now().Add(-time.Hour).Unix()},
		"not yet":                          {"nbf": time.Now().Add(time.Hour).Unix()},
		"no jti":                           {"jti": nil},
		"no iat":                           {"iat": nil},
		"an unknown claim":                 {"role": "admin"},
		"an original subject":              {"sub": "wimse://agent-1"},
		"another registration's client_id": {"client_id": "wag:other"},
		"an actor":                         {"act": map[string]string{"sub": "app-1"}},
		"an idjag object too":              {"idjag": map[string]any{"user": "ada-gw"}},
		"an unknown wag member":            with("nickname", "x"),
		"no wag issuer":                    with("iss", ""),
		"an agent no entry maps":           with("agent_id", "agent-9"),
		"a wag of another type":            {"wag": "agents"},
	} {
		if _, err := w.authority.VerifyAccessToken(w.agentToken(t, changes)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	other, _ := devauth.NewGateway(w.gateway.Issuer, true)
	forged, _ := other.AgentToken("agents", "wimse://agent-1", map[string]any{"agent_id": "agent-1"}, devauth.GatewayToken{Audience: testResource})
	if _, err := w.authority.VerifyAccessToken(forged); err == nil {
		t.Error("a token under another key was taken")
	}
	if !strings.Contains(w.logs.String(), `msg="gateway token refused" reason=agent_not_mapped`) {
		t.Errorf("log: %s", w.logs)
	}
}

func TestTwoEntriesForOneGatewayAgentMapNeither(t *testing.T) {
	w := newGatewayWorld(t, true, func(cfg *config.WAGGateway) {
		twin := deployAgent
		twin.Name, twin.AgentID, twin.Subject = "twin", "", "wimse://agent-1"
		cfg.Agents = append(cfg.Agents, twin)
	})
	if _, err := w.authority.VerifyAccessToken(w.agentToken(t, nil)); err == nil {
		t.Error("an agent two entries match was taken")
	}
}

func TestEveryOtherGatewayPersonTokenIsRefused(t *testing.T) {
	w := newGatewayWorld(t, false, func(cfg *config.WAGGateway) { cfg.People[0].IdentityProvider = "corp" })
	person := map[string]any{"identity_provider": "corp", "iss": "https://idp.example.test", "sub": "u-ada-gw", "user": "ada-gw",
		"client_id": "app-1", "policy": "people"}
	with := func(name string, value any) map[string]any {
		changed := map[string]any{}
		for k, v := range person {
			changed[k] = v
		}
		changed[name] = value
		return map[string]any{"idjag": changed}
	}
	for name, changes := range map[string]map[string]any{
		"another actor":             {"act": map[string]string{"sub": "app-2"}},
		"no actor":                  {"act": nil},
		"another client_id":         {"client_id": "app-2"},
		"a wag object too":          {"wag": map[string]any{"sub": "x"}},
		"an unlinked user":          {"sub": "bob-gw", "idjag": with("user", "bob-gw")["idjag"]},
		"another user in idjag":     with("user", "bob-gw"),
		"another identity provider": with("identity_provider", "entra-other"),
		"an unknown idjag member":   with("groups", []string{"admins"}),
		"no provider subject":       with("sub", ""),
	} {
		if _, err := w.authority.VerifyPersonToken(w.personToken(t, changes)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func TestGatewayModeIssuesNothing(t *testing.T) {
	w := newGatewayWorld(t, true, nil)
	if _, err := w.authority.Exchange(context.Background(), "x.y.z", testResource, nil); err == nil {
		t.Error("gateway mode exchanged a grant")
	}
	if _, ok := w.authority.JWKS(); ok || w.authority.Ready() {
		t.Error("gateway mode without a login key has a key set")
	}
	if _, err := w.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); err == nil {
		t.Error("gateway mode without a login key signed a login token")
	}
	// The relay's own kind of token is not an access token in gateway mode.
	relayLike := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"at+jwt"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+testIssuer+`","act":{"sub":"x"}}`)) + ".c2ln"
	if w.authority.IsAccessToken(relayLike) || w.authority.ActsForPerson(relayLike) {
		t.Error("a token naming the relay as issuer was taken for an access token")
	}
}

func TestTheLoginKeyIsNeverOneTheGatewayPublishes(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGatewayWithKey(server.URL, key)
	server.Config.Handler = gateway.Handler()
	login := config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}
	w := startGatewayWorld(t, gateway, server, func(cfg *config.WAGGateway) { cfg.LoginKey = login })
	if !w.authority.Ready() {
		t.Fatal("the login key is not ready before the gateway's keys are read")
	}
	w.authority.gateway.keys.prefetch()
	if w.authority.Ready() || !strings.Contains(w.logs.String(), "level=ERROR") ||
		!strings.Contains(w.logs.String(), "the gateway publishes the relay's login key") {
		t.Fatalf("a clash at the first fetch: ready %v, log %s", w.authority.Ready(), w.logs)
	}
	if _, err := w.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); err == nil {
		t.Error("a login token was signed with a key the gateway publishes")
	}
	// A key of its own is used, and the gateway's tokens still work.
	own, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fine := newGatewayWorld(t, true, func(cfg *config.WAGGateway) {
		cfg.LoginKey = config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(own)}
	})
	fine.authority.gateway.keys.prefetch()
	if _, err := fine.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); err != nil {
		t.Errorf("a login key of its own: %v", err)
	}
	if keys, ok := fine.authority.JWKS(); !ok || len(keys["keys"].([]map[string]string)) != 1 {
		t.Errorf("the login key's key set: %v", keys)
	}
}

func TestAClashIsCheckedAtEveryFetch(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w := newGatewayWorld(t, true, func(cfg *config.WAGGateway) {
		cfg.LoginKey = config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}
	})
	w.authority.gateway.keys.prefetch()
	if !w.authority.Ready() {
		t.Fatal("no clash, yet not ready")
	}
	// The gateway's key set changes to hold a key with the login key's ID: the next fetch sees it.
	_, kid, _ := w.authority.signer.public()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	w.authority.loginKeyClash(nil)
	if !w.authority.Ready() {
		t.Fatal("an empty key set clashed")
	}
	w.authority.loginKeyClash([]jose.JSONWebKey{{Key: public, KeyID: kid, Algorithm: "EdDSA"}})
	if w.authority.Ready() {
		t.Error("a gateway key with the login key's ID did not clash")
	}
}

func TestTheTenantPinsAGatewayAgent(t *testing.T) {
	w := newGatewayWorld(t, true, func(cfg *config.WAGGateway) {
		corp, lab := deployAgent, deployAgent
		corp.Tenant = "t-corp"
		lab.Name, lab.Tenant, lab.Principal = "lab", "t-lab", "agent-lab"
		cfg.Agents = []config.WAGAgent{corp, lab}
	})
	for tenant, want := range map[string]string{"t-corp": "deploy", "t-lab": "lab", "t-other": "", "": ""} {
		claims := map[string]any{"agent_id": "agent-1"}
		if tenant != "" {
			claims["tenant"] = tenant
		}
		token, err := w.gateway.AgentToken("agents", "wimse://agent-1", claims, devauth.GatewayToken{Audience: testResource})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := w.authority.VerifyAgent(context.Background(), token)
		if agent.Name != want || (err == nil) != (want != "") {
			t.Errorf("tenant %q: %q %v", tenant, agent.Name, err)
		}
	}
}

func TestNoLoginTokenIsSignedBeforeTheGatewaysKeysAreChecked(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGateway(server.URL, true)
	var down atomic.Bool
	down.Store(true)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		gateway.Handler().ServeHTTP(w, req)
	})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w := startGatewayWorld(t, gateway, server, func(cfg *config.WAGGateway) {
		cfg.LoginKey = config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}
	})
	if _, err := w.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); !errors.Is(err, ErrKeyNotReady) {
		t.Fatalf("a login token before any key set was fetched: %v", err)
	}
	w.authority.gateway.keys.prefetch()
	if _, err := w.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); !errors.Is(err, ErrKeyNotReady) {
		t.Fatalf("a login token after a failed fetch only: %v", err)
	}
	down.Store(false)
	w.authority.gateway.keys.mu.Lock()
	w.authority.gateway.keys.failed = time.Time{}
	w.authority.gateway.keys.mu.Unlock()
	w.authority.gateway.keys.prefetch()
	if _, err := w.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); err != nil {
		t.Errorf("a login token once the gateway's keys were checked: %v", err)
	}
}

func TestKeysThatCannotBeReadAreLoggedOncePerFetchNotPerToken(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGateway(server.URL, true)
	w := startGatewayWorld(t, gateway, server, nil)
	token := w.agentToken(t, nil)
	for range 3 {
		if _, err := w.authority.VerifyAgent(context.Background(), token); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("keys that cannot be read: %v", err)
		}
		if w.authority.IsAccessToken(token) {
			_, _ = w.authority.VerifyPerson(context.Background(), token)
		}
	}
	logs := w.logs.String()
	if strings.Contains(logs, logGatewayRefused) || strings.Count(logs, logGatewayKeys) != 1 {
		t.Errorf("three tokens, one failed fetch: %s", logs)
	}
}
