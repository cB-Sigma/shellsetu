package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

// The relay's agents in WAG mode (-wag): one registration of a stand-in platform, and its agent deploy, which may
// reach agentbox only, logging in as agent-deploy.
const (
	wagPlatform     = "https://wip.e2e.test"
	wagRegistration = "e2e-agents"
	wagAgentID      = "agent-1"
	wagPrincipal    = "agent-deploy"
	wagTarget       = "agentbox"
	// wagOtherResource is a second resource of the registration's, which the remote MCP service must refuse.
	wagOtherResource = "https://other.e2e.test/mcp"
	// ID-JAG beside WAG: a stand-in identity provider whose user u-ada is the person ada, a private_key_jwt client and
	// a client_secret_basic one (its secret is the suite's, nothing real), and ada's certificates for root.
	idjagProvider     = "https://idp.e2e.test"
	idjagRegistration = "e2e-idp"
	idjagKeyClient    = "e2e-key-app"
	idjagBasicClient  = "e2e-basic-app"
	idjagBasicSecret  = "e2e-client-secret-for-the-suite-only-0001"
	idjagPrincipal    = "root"
	// keyIssuer is a registration's and the verifier's issuer member.
	keyIssuer = "issuer"
)

// noPeople is a sign-in that takes nobody's token: in WAG mode only the relay's agents use the relay.
type noPeople struct{}

func (noPeople) Verify(context.Context, string) (oidc.Claims, error) {
	return oidc.Claims{}, oidc.ErrInvalidToken
}
func (noPeople) Metadata(context.Context) (oidc.Metadata, error) { return oidc.Metadata{}, nil }
func (noPeople) Known() (oidc.Metadata, bool)                    { return oidc.Metadata{}, false }

// wagRelay is the relay's side of WAG mode: the authorization server and the access settings, with the relay's own CA
// (the development servers' CA key) signing the agents' certificates; and the line the suite reads: where grants
// of the stand-in platform are minted (GET <url>?agent_id=<id>).
type wagRelay struct {
	authority *agentauth.Authority
	access    *httpapi.Access
	line      string
}

// newWAGRelay builds WAG mode for a relay at origin, whose agents' MCP service is resource; with protocol, the
// external policy too (-policy), and the page's person of the policy suite.
func newWAGRelay(origin, resource, caKeyFile, protocol string, logger *slog.Logger) (*wagRelay, error) {
	ca, err := readCA(caKeyFile)
	if err != nil {
		return nil, err
	}
	platform, err := devauth.NewWAGIssuer(wagPlatform, origin)
	if err != nil {
		return nil, err
	}
	people, err := newIDJAGWorld(origin, resource)
	if err != nil {
		return nil, err
	}
	var decisions *policyWorld
	if protocol != "" {
		if decisions, err = newPolicyWorld(protocol, logger); err != nil {
			return nil, err
		}
	}
	authority, err := agentauth.New(wagSettings(origin, resource, platform), agentauth.Options{Logger: logger, IDJAG: people.settings,
		Policy: decisions.decisionPoint()})
	if err != nil {
		return nil, err
	}
	authority.Start(context.Background())
	mint, err := serve(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if people.mint(w, req) {
			return
		}
		_, _ = w.Write([]byte(platform.Mint(devauth.Grant{Claims: map[string]any{"agent_id": req.URL.Query().Get("agent_id")}})))
	}))
	if err != nil {
		return nil, err
	}
	perAgent := func(principal string) certs.Issuer {
		var principals []string
		if principal != "" {
			principals = []string{principal}
		}
		return certs.NewLocal(certs.LocalOptions{Signer: ca, TTL: 5 * time.Minute, Principals: principals})
	}
	access := &httpapi.Access{
		Verifier: noPeople{},
		Instance: "e2e-wag-relay",
		Agents: &httpapi.AgentPolicy{Targets: []string{wagTarget, "dev"}, MaxSession: 10 * time.Minute, MaxPerPerson: 8, MaxSessions: 16,
			TicketsPerMinute: 60, CertificatesPerMinute: 30},
		Certificates:             certs.NewService(perAgent(""), logger),
		AgentCertificates:        certs.NewService(agentauth.NewCertificateIssuer(authority, "", perAgent(""), perAgent), logger),
		AgentCertificatesWAGOnly: true,
		ClientCertificates: certs.NewService(agentauth.NewPersonCertificateIssuer(authority, "", nil,
			certs.NewLocal(certs.LocalOptions{Signer: ca, TTL: 5 * time.Minute, Principals: []string{idjagPrincipal}})), logger),
	}
	relay := &wagRelay{authority: authority, access: access, line: "wag " + mint}
	if decisions != nil {
		// The page's person too, whose certificates are for root: with the policy, people are asked about as well.
		access.Policy, access.Verifier = decisions.point, policyPeople{}
		access.Certificates = certs.NewService(certs.NewLocal(certs.LocalOptions{Signer: ca, TTL: 5 * time.Minute, Principals: []string{idjagPrincipal}}), logger)
		relay.line += "\n" + decisions.line
	}
	return relay, nil
}

// wagSettings is WAG as WAG_CONFIG and the WAG_* settings would make it: the stand-in platform's registration, whose
// policy lists the MCP service's resource and one more, and the agent deploy.
func wagSettings(origin, resource string, platform *devauth.WAGIssuer) *config.WAG {
	registration, _ := json.Marshal(map[string]any{
		"id": wagRegistration, keyIssuer: wagPlatform, "jwks": platform.JWKS(),
		"tenant": map[string]string{"claim": "tenant", "value": "tenant-1"},
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{resource, wagOtherResource}},
	})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &config.WAG{
		Issuer: origin, TokenEndpoint: origin + config.WAGTokenPath, TokenLifetime: 5 * time.Minute, TokenRequestsPerMinute: 600,
		Registrations: []json.RawMessage{registration}, RegistrationNames: []string{wagRegistration},
		SigningKey: config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)},
		// The MCP service fronts the relay: its tokens are taken at the agent API; the other resource's are not.
		RelayResources: []string{resource},
		Agents: []config.WAGAgent{{Name: "deploy", Registration: wagRegistration, AgentID: wagAgentID, Workspace: "wrkspc_1", Principal: wagPrincipal,
			Targets: []string{wagTarget}}},
	}
}

// readCA reads the development servers' CA key.
func readCA(file string) (ssh.Signer, error) {
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return signer, nil
}

// wagOrigin is the relay's issuer identifier in WAG mode: its own address, over plain HTTP on loopback.
func wagOrigin(address string) string {
	return "http://" + strings.TrimPrefix(address, "http://")
}

// idjagWorld is ID-JAG in WAG mode: the stand-in identity provider, the private_key_jwt client, and the settings as
// IDJAG_CONFIG would make them.
type idjagWorld struct {
	provider *devauth.IDJAGIssuer
	client   *devauth.IDJAGClient
	origin   string
	settings *config.IDJAG
}

// newIDJAGWorld builds ID-JAG for the relay at origin, for resource.
func newIDJAGWorld(origin, resource string) (*idjagWorld, error) {
	provider, err := devauth.NewIDJAGIssuer(idjagProvider, origin)
	if err != nil {
		return nil, err
	}
	client, err := devauth.NewIDJAGClient(idjagKeyClient)
	if err != nil {
		return nil, err
	}
	hash, err := secrethash.Hash(idjagBasicSecret)
	if err != nil {
		return nil, err
	}
	registration, _ := json.Marshal(map[string]any{"id": idjagRegistration, keyIssuer: idjagProvider, "jwks": provider.JWKS(), "policy": map[string]any{}})
	verifier, _ := json.Marshal(map[string]any{keyIssuer: origin, "resources": []string{resource}})
	return &idjagWorld{provider: provider, client: client, origin: origin, settings: &config.IDJAG{
		Verifier: verifier, Registrations: []json.RawMessage{registration}, RegistrationNames: []string{idjagRegistration}, Resources: []string{resource},
		Clients: []config.IDJAGClient{{ClientID: idjagKeyClient, Auth: config.ClientAuthPrivateKeyJWT, JWKS: client.JWKS()},
			{ClientID: idjagBasicClient, Auth: config.ClientAuthSecretBasic, SecretHash: hash}},
		Links: []config.IDJAGLink{{Registration: idjagRegistration, Subject: "u-ada", User: "ada"}},
	}}, nil
}

// mint answers the minter's ID-JAG requests: ?idjag=<client> an ID-JAG for u-ada to that client (for resource), and
// ?assertion=1 a fresh client assertion of the private_key_jwt client. It reports whether the request was one.
func (p *idjagWorld) mint(w http.ResponseWriter, req *http.Request) bool {
	query := req.URL.Query()
	var minted string
	var err error
	switch {
	case query.Get("idjag") != "":
		minted, err = p.provider.Mint("u-ada", query.Get("idjag"), idjag.WithResource(query.Get("resource")))
	case query.Get("assertion") != "":
		minted, err = p.client.Assertion(p.origin, nil)
	default:
		return false
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return true
	}
	_, _ = w.Write([]byte(minted))
	return true
}
