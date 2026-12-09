package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// refuseEveryone is a person's sign-in that takes no token: the relay agents' tests need none.
type refuseEveryone struct{}

func (refuseEveryone) Verify(context.Context, string) (oidc.Claims, error) {
	return oidc.Claims{}, oidc.ErrInvalidToken
}
func (refuseEveryone) Metadata(context.Context) (oidc.Metadata, error) { return oidc.Metadata{}, nil }
func (refuseEveryone) Known() (oidc.Metadata, bool)                    { return oidc.Metadata{}, false }

// agentWorld is a relay with sign-in, the agent policy (web-* and db-1), WAG with two mapped agents (deploy: web-*;
// backup: db-1 and web-2), and the agents' certificate path of issuers.
type agentWorld struct {
	// relay is the relay's issuer identifier, and signingKey its key (in memory).
	relay      string
	signingKey *ecdsa.PrivateKey
	issuer     *devauth.WAGIssuer
	authority  *agentauth.Authority
	access     *Access
	server     *httptest.Server
	logs       *syncBuffer
}

// agentSettings is the WAG configuration of the agent world.
func agentSettings(t *testing.T, issuer *devauth.WAGIssuer) *config.WAG {
	t.Helper()
	settings := wagSettings(t, issuer, config.RelaySigningKey{})
	settings.Agents = []config.WAGAgent{
		{Name: "deploy", Registration: "agents", AgentID: "agent-1", Principal: "agent-deploy", Targets: []string{"web-*"}},
		{Name: "backup", Registration: "agents", AgentID: "agent-2", Principal: "agent-backup", Targets: []string{"db-1", "web-2"}},
	}
	return settings
}

// newAgentWorld starts the relay; certificates makes the agents' issuer for an agent's principal (nil: the relay's
// own CA in memory).
func newAgentWorld(t *testing.T, settings func(*testing.T, *devauth.WAGIssuer) *config.WAG, perAgent func(principal string) certs.Issuer, audience string) *agentWorld {
	t.Helper()
	return newAgentWorldLogging(t, settings, perAgent, audience, false)
}

// newAgentWorldLogging is newAgentWorld, its log in JSON lines (as in production) when jsonLines is set.
func newAgentWorldLogging(t *testing.T, settings func(*testing.T, *devauth.WAGIssuer) *config.WAG, perAgent func(principal string) certs.Issuer, audience string, jsonLines bool) *agentWorld {
	t.Helper()
	return startAgentWorld(t, agentWorldOptions{settings: settings, perAgent: perAgent, audience: audience, jsonLines: jsonLines})
}

// agentWorldOptions are how an agent world starts.
type agentWorldOptions struct {
	settings func(*testing.T, *devauth.WAGIssuer) *config.WAG
	// perAgent makes the agents' issuer for an agent's principal (nil: the relay's own CA in memory); audience is the
	// relay's login tokens' (empty for the relay's own CA).
	perAgent func(principal string) certs.Issuer
	audience string
	// jsonLines writes the log in JSON lines, as in production.
	jsonLines bool
	// listener, when set, is where the relay serves, and http://<its address> is the relay's issuer identifier (the
	// real issuers' test, where Vault, OpenBao and step-ca read its keys); unset: testRelayIssuer on any port.
	listener net.Listener
	// people, when set, turns ID-JAG on with its settings for the relay's issuer identifier, and clients makes the
	// path for people via clients on the authority (nil: none).
	people  func(relay string) *config.IDJAG
	clients func(*agentauth.Authority) *certs.Service
	// relay, when set, changes the relay before it serves (a test's dialler).
	relay func(*Relay)
	// policy, when set, is the external policy decision point, asked at the token endpoint, tickets and certificates.
	policy *policy.Point
}

// startAgentWorld starts the relay as options say.
func startAgentWorld(t *testing.T, options agentWorldOptions) *agentWorld {
	t.Helper()
	relay := testRelayIssuer
	if options.listener != nil {
		relay = "http://" + options.listener.Addr().String()
	}
	issuer, err := devauth.NewWAGIssuer(testWIP, relay)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	newLogger := newLogger
	if options.jsonLines {
		newLogger = func(out io.Writer) *slog.Logger {
			return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo}))
		}
	}
	settings := options.settings(t, issuer)
	settings.Issuer, settings.TokenEndpoint = relay, relay+config.WAGTokenPath
	var people *config.IDJAG
	if options.people != nil {
		people = options.people(relay)
	}
	authority, err := agentauth.New(settings, agentauth.Options{Logger: newLogger(logs), IDJAG: people, Policy: options.policy})
	if err != nil {
		t.Fatal(err)
	}
	perAgent := options.perAgent
	if perAgent == nil {
		perAgent = localAgentCA(t)
	}
	targets := []Target{{ID: "web-1", Name: "web-1", Host: "192.0.2.10"}, {ID: "web-2", Name: "web-2", Host: "192.0.2.11"},
		{ID: "db-1", Name: "db-1", Host: "192.0.2.12"}, {ID: "api-1", Name: "api-1", Host: "192.0.2.13"}}
	access := &Access{
		Verifier:                 refuseEveryone{},
		Agents:                   &AgentPolicy{Targets: []string{"web-*", "db-1"}, MaxSession: time.Minute, MaxPerPerson: 4, MaxSessions: 10, TicketsPerMinute: 4, CertificatesPerMinute: 6},
		Certificates:             certs.NewService(perAgent("someone"), newLogger(logs)),
		AgentCertificates:        certs.NewService(agentauth.NewCertificateIssuer(authority, options.audience, perAgent(""), perAgent), newLogger(logs)),
		AgentCertificatesWAGOnly: true,
		Policy:                   options.policy,
	}
	if options.clients != nil {
		access.ClientCertificates = options.clients(authority)
	}
	relayOf := NewRelay(newLogger(logs), targets, 8, nil)
	if options.relay != nil {
		options.relay(relayOf)
	}
	server := httptest.NewUnstartedServer(NewRouter(Deps{Logger: newLogger(logs), Relay: relayOf, Access: access, WAG: authority}))
	if options.listener != nil {
		server.Listener.Close()
		server.Listener = options.listener
	}
	server.Start()
	t.Cleanup(server.Close)
	return &agentWorld{relay: relay, signingKey: settings.SigningKey.Private.Key(), issuer: issuer, authority: authority, access: access, server: server, logs: logs}
}

// localAgentCA is the relay's own CA in memory, signing one principal.
func localAgentCA(t *testing.T) func(string) certs.Issuer {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	return func(principal string) certs.Issuer {
		var principals []string
		if principal != "" {
			principals = []string{principal}
		}
		return certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: 5 * time.Minute, Principals: principals})
	}
}

// tokenFor exchanges a grant naming agentID for an access token.
func (w *agentWorld) tokenFor(t *testing.T, agentID string) string {
	t.Helper()
	form := url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "resource": {testResource},
		"assertion": {w.issuer.Mint(devauth.Grant{Claims: map[string]any{"agent_id": agentID}})}}
	response, err := http.PostForm(w.server.URL+config.WAGTokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&body) != nil {
		t.Fatalf("no token for %s: %d", agentID, response.StatusCode)
	}
	return body.AccessToken
}

// call sends method path with body and the bearer token, and answers the status and the decoded body.
func (w *agentWorld) call(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	encoded, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, w.server.URL+path, bytes.NewReader(encoded))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	decoded := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&decoded)
	return response.StatusCode, decoded
}

// ticket asks for a ticket to target as an agent.
func (w *agentWorld) ticket(t *testing.T, token, target string) (int, map[string]any) {
	t.Helper()
	return w.call(t, http.MethodPost, relayPath+"/tickets", token, map[string]string{"target": target, "clientKind": "agent"})
}

func TestARelayAgentListsTheServersItsMappingAndTheAgentPolicyBothAllow(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	for agent, want := range map[string]string{"agent-1": "web-1,web-2", "agent-2": "web-2,db-1"} {
		status, body := w.call(t, http.MethodGet, "/api/v1/targets", w.tokenFor(t, agent), nil)
		listed, _ := body["targets"].([]any)
		var ids []string
		for _, target := range listed {
			ids = append(ids, target.(map[string]any)["id"].(string))
		}
		if status != http.StatusOK || strings.Join(ids, ",") != want {
			t.Errorf("%s: %d %v, want %s", agent, status, ids, want)
		}
	}
}

func TestARelayAgentGetsTicketsForItsOwnServersOnly(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	token := w.tokenFor(t, "agent-1")
	if status, body := w.ticket(t, token, "web-1"); status != http.StatusOK || body["ticket"] == nil {
		t.Fatalf("web-1: %d %v", status, body)
	}
	for _, target := range []string{"db-1", "api-1", "addr:192.0.2.10:22"} {
		if status, body := w.ticket(t, token, target); status != http.StatusForbidden || body["code"] != codeAgentTargetNotAllowed {
			t.Errorf("%s: %d %v", target, status, body)
		}
	}
	if !strings.Contains(w.logs.String(), "user=wag:deploy") {
		t.Errorf("the refusals do not name the agent: %s", w.logs)
	}
}

func TestARelayAgentsLimitsAreItsOwn(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	deploy, backup := w.tokenFor(t, "agent-1"), w.tokenFor(t, "agent-2")
	for i := 0; i < w.access.Agents.TicketsPerMinute; i++ {
		if status, body := w.ticket(t, deploy, "web-1"); status != http.StatusOK {
			t.Fatalf("ticket %d: %d %v", i, status, body)
		}
	}
	if status, body := w.ticket(t, deploy, "web-1"); status != http.StatusTooManyRequests || body["code"] != codeAgentLimit {
		t.Errorf("over the limit: %d %v", status, body)
	}
	if status, body := w.ticket(t, backup, "db-1"); status != http.StatusOK {
		t.Errorf("another agent was held to the first one's limit: %d %v", status, body)
	}
}

func TestARelayAgentsTokenMustBeGood(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	good := w.tokenFor(t, "agent-1")
	other := newAgentWorld(t, agentSettings, nil, "").tokenFor(t, "agent-1")
	for name, token := range map[string]string{"tampered": good[:len(good)-4] + "AAAA", "another relay's key": other} {
		if status, body := w.call(t, http.MethodGet, "/api/v1/targets", token, nil); status != http.StatusUnauthorized || body["code"] != codeSignInRequired {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
	// The configuration, not the token, says who the agent is: a relay that no longer maps "deploy" refuses its token.
	renamed := func(t *testing.T, issuer *devauth.WAGIssuer) *config.WAG {
		settings := agentSettings(t, issuer)
		settings.Agents = settings.Agents[1:]
		return settings
	}
	unmapped := newAgentWorld(t, renamed, nil, "")
	if _, err := unmapped.authority.VerifyAccessToken(unmapped.tokenFor(t, "agent-2")); err != nil {
		t.Fatalf("a mapped agent's token: %v", err)
	}
	if status, _ := unmapped.call(t, http.MethodGet, "/api/v1/targets", good, nil); status != http.StatusUnauthorized {
		t.Errorf("another relay's token was taken: %d", status)
	}
}

func TestARelayAgentIsNoPerson(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	token := w.tokenFor(t, "agent-1")
	// An access service is asked about people; it says nothing about the relay's agents, which it then refuses.
	w.access.Directory = noDirectory{}
	if status, body := w.call(t, http.MethodGet, "/api/v1/targets", token, nil); status != http.StatusForbidden || body["code"] != codeAgentPolicyRequired {
		t.Errorf("targets with an access service: %d %v", status, body)
	}
	w.access.Directory = nil
	// A browser's session is a person's.
	status, body := w.call(t, http.MethodPost, relayPath+"/tickets", token, map[string]string{"target": "web-1"})
	if status != http.StatusBadRequest || body["code"] != codeClientKindInvalid {
		t.Errorf("a browser ticket: %d %v", status, body)
	}
}

// personNamed is a person's sign-in that takes any token as the person called user (an agent of the agent app's
// when agent is set).
type personNamed struct {
	user  string
	agent bool
}

func (p personNamed) Verify(context.Context, string) (oidc.Claims, error) {
	return oidc.Claims{Subject: "subject-1", User: p.user, Expires: time.Now().Add(time.Hour), CLI: p.agent, Agent: p.agent}, nil
}
func (personNamed) Metadata(context.Context) (oidc.Metadata, error) { return oidc.Metadata{}, nil }
func (personNamed) Known() (oidc.Metadata, bool)                    { return oidc.Metadata{}, false }

func TestAPersonCannotPassForARelayAgent(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	lookalikes := []string{"wag:deploy", "WAG:deploy", "\uff57ag:deploy", "wag\uff1adeploy", "\u200bwag:deploy", "  wag:deploy", "alice\u200d"}
	for _, name := range lookalikes {
		w.access.Verifier = personNamed{user: name}
		for route, call := range map[string]func() (int, map[string]any){
			"targets": func() (int, map[string]any) {
				return w.call(t, http.MethodGet, "/api/v1/targets", "a-person's-token", nil)
			},
			"certificate": func() (int, map[string]any) {
				return w.call(t, http.MethodPost, certificatesPath, "a-person's-token", agentKeyBody(t))
			},
			"ticket": func() (int, map[string]any) {
				return w.call(t, http.MethodPost, relayPath+"/tickets", "a-person's-token", map[string]string{"target": "web-1"})
			},
		} {
			if status, body := call(); status != http.StatusForbidden || body["code"] != codeUserNameReserved {
				t.Errorf("%q, %s: %d %v", name, route, status, body)
			}
		}
	}
	if !strings.Contains(w.logs.String(), `msg="sign-in refused: the name is reserved for agents"`) {
		t.Errorf("log: %s", w.logs)
	}
	w.access.Verifier = personNamed{user: "alice"}
	if status, body := w.call(t, http.MethodGet, "/api/v1/targets", "a-person's-token", nil); status != http.StatusOK {
		t.Errorf("alice: %d %v", status, body)
	}
	// Without WAG no name is reserved.
	off := httptest.NewServer(NewRouter(Deps{Logger: newLogger(w.logs), Relay: NewRelay(newLogger(w.logs), nil, 8, nil),
		Access: &Access{Verifier: personNamed{user: "wag:deploy"}}}))
	t.Cleanup(off.Close)
	req, _ := http.NewRequest(http.MethodGet, off.URL+"/api/v1/targets", http.NoBody)
	req.Header.Set("Authorization", "Bearer a-person's-token")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Errorf("WAG off: %d", response.StatusCode)
	}
}

func TestANameIsAnAgentsLookalikeOnlyWhenItReadsAsOne(t *testing.T) {
	for name, want := range map[string]bool{"wag:deploy": true, "\uff37\uff21\uff27\uff1adeploy": true, "\u2060wag:x": true, "\twag:x": true,
		"alice": false, "wagner": false, "wag-deploy": false, "alice@example.com": false, "j\u00f6rg": false} {
		if got := agentLookalike(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

func TestARelayAgentGetsNoCertificateWithAnAccessService(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	w.access.Directory = noDirectory{}
	if status, body := w.call(t, http.MethodPost, certificatesPath, w.tokenFor(t, "agent-1"), agentKeyBody(t)); status != http.StatusForbidden || body["code"] != codeAgentPolicyRequired {
		t.Errorf("%d %v", status, body)
	}
	if strings.Contains(w.logs.String(), "certificate issued") {
		t.Errorf("a certificate was signed: %s", w.logs)
	}
}

func TestTheAgentAppsAgentsAreToldTheAgentsPathIsWAGs(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	w.access.Verifier = personNamed{user: "bot", agent: true}
	if status, body := w.call(t, http.MethodPost, certificatesPath, "an-agent-app-token", agentKeyBody(t)); status != http.StatusForbidden || body["code"] != codeAgentCertificatesOff {
		t.Errorf("%d %v", status, body)
	}
	logged := w.logs.String()
	if !strings.Contains(logged, `msg="agent refused" reason=agent_certificates_off`) || strings.Contains(logged, "certificate refused by the issuer") {
		t.Errorf("log: %s", logged)
	}
}

// noDirectory is an access service that is never reached in these tests.
type noDirectory struct{}

func (noDirectory) Targets(context.Context, accessapi.Person) ([]accessapi.Target, error) {
	return nil, nil
}
func (noDirectory) Authorize(context.Context, accessapi.Person, string) (accessapi.Target, error) {
	return accessapi.Target{}, nil
}
func (noDirectory) Open(context.Context, accessapi.Session, string) error { return nil }
func (noDirectory) Heartbeat(context.Context, string, []string, []accessapi.Closed) ([]string, error) {
	return nil, nil
}

// agentKeyBody is a certificate request for a fresh key as an agent.
func agentKeyBody(t *testing.T) map[string]any {
	t.Helper()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	return map[string]any{"publicKey": string(ssh.MarshalAuthorizedKey(key)), "clientKind": "agent", "principals": []string{"root"}}
}

// signedFor asks for an agent's certificate and answers its principals.
func (w *agentWorld) signedFor(t *testing.T, token string) []string {
	t.Helper()
	status, body := w.call(t, http.MethodPost, certificatesPath, token, agentKeyBody(t))
	text, _ := body["certificate"].(string)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if status != http.StatusOK || err != nil {
		t.Fatalf("certificate: %d %v %v", status, body, err)
	}
	return parsed.(*ssh.Certificate).ValidPrincipals
}

func TestARelayAgentsCertificateCarriesItsPrincipalOnly(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	if principals := w.signedFor(t, w.tokenFor(t, "agent-1")); strings.Join(principals, ",") != "agent-deploy" {
		t.Errorf("principals %v", principals)
	}
	logged := w.logs.String()
	if !strings.Contains(logged, `msg="certificate issued" user=wag:deploy`) || !strings.Contains(logged, "agent=deploy registration=agents workspace=wrkspc_1 agent_id=agent-1 principal=agent-deploy") {
		t.Errorf("log: %s", logged)
	}
}

// relayVerifier verifies the relay's login tokens against its key set, as Vault's agent role or step-ca's provisioner
// would, and answers their claims.
func relayVerifier(w **agentWorld) func(string) (map[string]any, bool) {
	return func(token string) (map[string]any, bool) {
		keys, ok := (*w).authority.JWKS()
		if !ok {
			return nil, false
		}
		jwk := keys["keys"].([]map[string]string)[0]
		x, _ := base64.RawURLEncoding.DecodeString(jwk["x"])
		y, _ := base64.RawURLEncoding.DecodeString(jwk["y"])
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		parts := strings.Split(token, ".")
		signature, _ := base64.RawURLEncoding.DecodeString(parts[len(parts)-1])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if len(parts) != 3 || len(signature) != 64 || !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			return nil, false
		}
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		claims := map[string]any{}
		return claims, json.Unmarshal(raw, &claims) == nil
	}
}

// checkLoginClaims: the issuer saw the relay's own login token for the agent, and nothing of its grant or access
// token.
func checkLoginClaims(t *testing.T, seen []map[string]any, audience string) {
	t.Helper()
	if len(seen) != 1 {
		t.Fatalf("logins %v", seen)
	}
	claims := seen[0]
	if claims["iss"] != testRelayIssuer || claims["sub"] != "wag:deploy" || claims["aud"] != audience || claims["token_use"] != agentauth.IssuerTokenUse || claims["principal"] != "agent-deploy" ||
		claims["registration"] != "agents" || claims["workspace"] != "wrkspc_1" || claims["agent_id"] != "agent-1" ||
		claims["exp"].(float64)-claims["iat"].(float64) != 60 || claims["wag"] != nil || claims["scope"] != nil || claims["tenant"] != nil {
		t.Errorf("the issuer saw %v", claims)
	}
}

func TestVaultSignsARelayAgentsCertificateWithTheRelaysOwnLoginToken(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(private)
	var w *agentWorld
	vault := &devauth.Vault{Verify: relayVerifier(&w), UserClaim: "sub", Audience: "vault-agents", Mount: "jwt-agents", Role: "agents",
		SignPath: "ssh/sign/agents", CA: ca}
	server := httptest.NewServer(vault.Handler())
	t.Cleanup(server.Close)
	perAgent := func(principal string) certs.Issuer {
		return certs.NewVault(certs.VaultOptions{Addr: server.URL, JWTMount: "jwt-agents", JWTRole: "agents", SignPath: "ssh/sign/agents", Principals: principal})
	}
	w = newAgentWorld(t, agentSettings, perAgent, "vault-agents")
	if principals := w.signedFor(t, w.tokenFor(t, "agent-1")); strings.Join(principals, ",") != "agent-deploy" {
		t.Errorf("principals %v", principals)
	}
	checkLoginClaims(t, vault.LoginClaims(), "vault-agents")
	if counts := vault.Counts(); counts.Revoked != counts.Logins {
		t.Errorf("a login token was not revoked: %+v", counts)
	}
}

func TestStepCASignsARelayAgentsCertificateWithTheRelaysOwnLoginToken(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(private)
	var w *agentWorld
	step, err := devauth.NewStepCA(nil, "stepca-agents", ca)
	if err != nil {
		t.Fatal(err)
	}
	step.Verify = relayVerifier(&w)
	server := step.Start()
	t.Cleanup(server.Close)
	perAgent := func(principal string) certs.Issuer {
		var principals []string
		if principal != "" {
			principals = []string{principal}
		}
		return certs.NewStepCA(certs.StepCAOptions{URL: server.URL, Provisioner: "agents", RootFingerprint: step.RootFingerprint(), Principals: principals})
	}
	w = newAgentWorld(t, agentSettings, perAgent, "stepca-agents")
	if principals := w.signedFor(t, w.tokenFor(t, "agent-1")); strings.Join(principals, ",") != "agent-deploy" {
		t.Errorf("principals %v", principals)
	}
	checkLoginClaims(t, step.TokenClaims(), "stepca-agents")
}

func TestARelayAgentGetsNoAISuggestions(t *testing.T) {
	w := newAgentWorld(t, agentSettings, nil, "")
	provider := &stubProvider{text: "ls"}
	assisted := httptest.NewServer(NewRouter(Deps{Logger: newLogger(w.logs), Access: w.access, WAG: w.authority,
		Assist: newAssistService(provider, &lockedBuffer{}, 100)}))
	t.Cleanup(assisted.Close)
	req, _ := http.NewRequest(http.MethodPost, assisted.URL+assistPath, strings.NewReader(assistBody("command", testHandle, "list files")))
	req.Header.Set("Authorization", "Bearer "+w.tokenFor(t, "agent-1"))
	req.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&body)
	if response.StatusCode != http.StatusForbidden || body["code"] != codeAgentNotAllowed || provider.count() != 0 {
		t.Errorf("%d %v, provider called %d times", response.StatusCode, body, provider.count())
	}
}

// loggedWithRelayAgents is the relay's log, in JSON lines, of an agent of the relay's that has a certificate signed
// (the log contract's scenario).
func loggedWithRelayAgents(t *testing.T) string {
	w := newAgentWorldLogging(t, agentSettings, nil, "", true)
	w.signedFor(t, w.tokenFor(t, "agent-1"))
	return w.logs.String()
}

func TestTheAgentAPITakesTokensOnlyForResourcesThatFrontTheRelay(t *testing.T) {
	// The registration lists testResource, but WAG_RELAY_RESOURCES does not: a token for it belongs to that resource,
	// not to the relay's agent API.
	notFronting := func(t *testing.T, issuer *devauth.WAGIssuer) *config.WAG {
		settings := agentSettings(t, issuer)
		settings.RelayResources = nil
		return settings
	}
	w := newAgentWorld(t, notFronting, nil, "")
	token := w.tokenFor(t, "agent-1")
	for path, body := range map[string]any{"/api/v1/targets": nil, certificatesPath: agentKeyBody(t)} {
		method := http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
		if status, _ := w.call(t, method, path, token, body); status != http.StatusUnauthorized {
			t.Errorf("%s with a token for a resource that does not front the relay: %d", path, status)
		}
	}
	fronting := newAgentWorld(t, agentSettings, nil, "")
	if status, _ := fronting.call(t, http.MethodGet, "/api/v1/targets", fronting.tokenFor(t, "agent-1"), nil); status != http.StatusOK {
		t.Errorf("a token for the relay's own resource: %d", status)
	}
}
