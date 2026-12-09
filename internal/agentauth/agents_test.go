package agentauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	testIssuer   = "https://relay.example.test"
	testResource = "https://relay.example.test/mcp"
	testWIP      = "https://wip.example.test"
)

// deployAgent is the agent the stand-in issuer's default grant maps to.
var deployAgent = config.WAGAgent{Name: "deploy", Registration: "agents", AgentID: "agent-1", Principal: "agent-deploy", Targets: []string{"web-*"}}

// testAuthority is an authority trusting issuer, with key (a fresh one when nil), mapping agents, on clock.
func testAuthority(t *testing.T, issuer *devauth.WAGIssuer, key *ecdsa.PrivateKey, clock *time.Time, agents ...config.WAGAgent) *Authority {
	t.Helper()
	if key == nil {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	registration, _ := json.Marshal(map[string]any{
		"id": "agents", "issuer": testWIP, "jwks": issuer.JWKS(),
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{testResource}},
	})
	cfg := &config.WAG{Issuer: testIssuer, TokenEndpoint: testIssuer + config.WAGTokenPath, TokenLifetime: 5 * time.Minute,
		Registrations: []json.RawMessage{registration}, Agents: agents, RelayResources: []string{testResource},
		SigningKey: config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}}
	authority, err := New(cfg, Options{Now: func() time.Time { return *clock }})
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

func newIssuer(t *testing.T) *devauth.WAGIssuer {
	t.Helper()
	issuer, err := devauth.NewWAGIssuer(testWIP, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// accessToken exchanges a fresh grant of issuer at a.
func accessToken(t *testing.T, a *Authority, issuer *devauth.WAGIssuer, grant devauth.Grant) string {
	t.Helper()
	token, err := a.Exchange(context.Background(), issuer.Mint(grant), testResource, nil)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return token.AccessToken
}

func TestAGrantMustMapToExactlyOneAgent(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	for name, agents := range map[string][]config.WAGAgent{
		"none":           nil,
		"another agent":  {{Name: "other", Registration: "agents", AgentID: "agent-9", Principal: "agent-other"}},
		"two that match": {deployAgent, {Name: "also", Registration: "agents", Workspace: "wrkspc_1", Subject: "wimse://example.test/agent/agent-1"}},
	} {
		a := testAuthority(t, issuer, nil, &now, agents...)
		_, err := a.Exchange(context.Background(), issuer.Mint(devauth.Grant{}), testResource, nil)
		if refusal := wag.AsError(err); refusal == nil || refusal.Code != "invalid_grant" || refusal.Reason != ReasonAgentNotMapped || refusal.Actor != wag.ActorAdministrator {
			t.Errorf("%s: %v", name, err)
		}
	}
	a := testAuthority(t, issuer, nil, &now, deployAgent)
	agent, err := a.VerifyAccessToken(accessToken(t, a, issuer, devauth.Grant{}))
	if err != nil || agent.Name != "deploy" || agent.Principal != "agent-deploy" || agent.Workspace != "wrkspc_1" || agent.AgentID != "agent-1" ||
		strings.Join(agent.Targets, ",") != "web-*" || agent.Registration != "agents" {
		t.Errorf("%+v %v", agent, err)
	}
}

func TestOnlyTheRelaysOwnCurrentAccessTokensAreTaken(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a := testAuthority(t, issuer, key, &now, deployAgent)
	good := accessToken(t, a, issuer, devauth.Grant{})
	if !a.IsAccessToken(good) {
		t.Fatal("the relay's own token is not recognised")
	}
	checkRefused := func(name, token string) {
		t.Helper()
		if _, err := a.VerifyAccessToken(token); err != ErrNotAnAccessToken {
			t.Errorf("%s: %v", name, err)
		}
	}
	signed := func(claims map[string]any, typ string) string {
		token, _ := a.sign(context.Background(), typ, claims)
		return token
	}
	claims := map[string]any{"iss": testIssuer, "sub": "wag:deploy", "agent": "deploy", "aud": testResource, "iat": now.Unix(),
		"nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "wag": map[string]string{"registration": "agents"}}
	checkRefused("another audience", signed(with(claims, "aud", "https://elsewhere.example.test/mcp"), accessTokenType))
	checkRefused("another issuer", signed(with(claims, "iss", "https://elsewhere.example.test"), accessTokenType))
	checkRefused("a login token", signed(claims, "JWT"))
	checkRefused("another subject", signed(with(claims, "sub", "wag:other"), accessTokenType))
	checkRefused("another registration", signed(with(claims, "wag", map[string]string{"registration": "other"}), accessTokenType))
	// A resource the registration lists that does not front the relay (another API that trusts the relay's keys) is
	// not the agent API's (WAG_RELAY_RESOURCES).
	a.resources["agents"] = append(a.resources["agents"], "https://api.example.test/v1")
	checkRefused("a listed resource that is not the relay's", signed(with(with(claims, "aud", "https://api.example.test/v1"), "wag",
		map[string]string{"registration": "agents", "agent_id": "agent-1"}), accessTokenType))
	// A resource only another registration lists is not this token's.
	a.resources["other"] = []string{"https://other.example.test/mcp"}
	checkRefused("another registration's resource", signed(with(claims, "aud", "https://other.example.test/mcp"), accessTokenType))
	if _, err := a.VerifyAccessToken(signed(with(claims, "wag", map[string]string{"registration": "agents", "agent_id": "agent-1"}), accessTokenType)); err != nil {
		t.Errorf("its own registration's resource: %v", err)
	}
	checkRefused("tampered", good[:len(good)-4]+"AAAA")
	foreign := testAuthority(t, issuer, nil, &now, deployAgent)
	checkRefused("another key", accessToken(t, foreign, issuer, devauth.Grant{}))
	unmapped := testAuthority(t, issuer, key, &now, config.WAGAgent{Name: "renamed", Registration: "agents", AgentID: "agent-1", Principal: "agent-deploy"})
	if _, err := unmapped.VerifyAccessToken(good); err != ErrNotAnAccessToken {
		t.Errorf("a token for an agent no longer mapped: %v", err)
	}
	now = now.Add(6 * time.Minute)
	checkRefused("expired", good)
}

// with is claims with name set to value.
func with(claims map[string]any, name string, value any) map[string]any {
	out := map[string]any{}
	for k, v := range claims {
		out[k] = v
	}
	out[name] = value
	return out
}

func TestTheIssuerLoginTokenNamesTheAgentAndItsPrincipalOnly(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	a := testAuthority(t, issuer, nil, &now, deployAgent)
	agent, _ := a.VerifyAccessToken(accessToken(t, a, issuer, devauth.Grant{}))
	token, err := a.IssuerToken(context.Background(), agent, "vault-agents")
	if err != nil {
		t.Fatal(err)
	}
	if a.IsAccessToken(token) {
		t.Error("a login token passes for an access token")
	}
	if _, err := a.VerifyAccessToken(token); err == nil {
		t.Error("a login token was taken as an access token")
	}
	parts := strings.Split(token, ".")
	var header, claims map[string]any
	_ = decodePart(parts[0], &header)
	_ = decodePart(parts[1], &claims)
	if header["typ"] != "JWT" || claims["iss"] != testIssuer || claims["sub"] != "wag:deploy" || claims["aud"] != "vault-agents" || claims["token_use"] != IssuerTokenUse ||
		claims["principal"] != "agent-deploy" || claims["registration"] != "agents" || claims["workspace"] != "wrkspc_1" ||
		claims["agent_id"] != "agent-1" || claims["jti"] == "" || claims["exp"].(float64)-claims["iat"].(float64) != 60 {
		t.Errorf("header %v, claims %v", header, claims)
	}
}

func TestANameGivenToAnotherAgentDoesNotTakeTheEarlierOnesTokens(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	token := accessToken(t, testAuthority(t, issuer, key, &now, deployAgent), issuer, devauth.Grant{})
	for name, remapped := range map[string]func(*config.WAGAgent){
		"another agent_id":  func(a *config.WAGAgent) { a.AgentID = "agent-9" },
		"another subject":   func(a *config.WAGAgent) { a.Subject = "wimse://example.test/agent/agent-9" },
		"another workspace": func(a *config.WAGAgent) { a.Workspace = "wrkspc_9" },
		"another tenant":    func(a *config.WAGAgent) { a.Tenant = "tenant-9" },
	} {
		agent := deployAgent
		remapped(&agent)
		if _, err := testAuthority(t, issuer, key, &now, agent).VerifyAccessToken(token); err == nil {
			t.Errorf("%s: the earlier agent's token was taken", name)
		}
	}
	same := deployAgent
	same.Subject = "wimse://example.test/agent/agent-1"
	if _, err := testAuthority(t, issuer, key, &now, same).VerifyAccessToken(token); err != nil {
		t.Errorf("the same agent, matched on its subject too: %v", err)
	}
}

func TestAnUnmappedGrantIsLoggedWithWhatMapsIt(t *testing.T) {
	issuer, now := newIssuer(t), time.Now()
	a := testAuthority(t, issuer, nil, &now)
	var logged bytes.Buffer
	a.logger = slog.New(slog.NewTextHandler(&logged, nil))
	grant := issuer.Mint(devauth.Grant{})
	if _, err := a.Exchange(context.Background(), grant, testResource, nil); err == nil {
		t.Fatal("an unmapped grant was taken")
	}
	line := logged.String()
	for _, want := range []string{`msg="WAG refused"`, "reason=agent_not_mapped", "registration=agents", "agent_id=agent-1",
		"sub=wimse://example.test/agent/agent-1", "workspace=wrkspc_1", "tenant="} {
		if !strings.Contains(line, want) {
			t.Errorf("the line lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, grant) || strings.Contains(line, strings.Split(grant, ".")[1]) {
		t.Error("the grant was logged")
	}
}
