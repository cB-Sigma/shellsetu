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

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/oidc"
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

// newWAGRelay builds WAG mode for a relay at origin, whose agents' MCP service is resource.
func newWAGRelay(origin, resource, caKeyFile string, logger *slog.Logger) (*wagRelay, error) {
	ca, err := readCA(caKeyFile)
	if err != nil {
		return nil, err
	}
	platform, err := devauth.NewWAGIssuer(wagPlatform, origin)
	if err != nil {
		return nil, err
	}
	authority, err := agentauth.New(wagSettings(origin, resource, platform), agentauth.Options{Logger: logger})
	if err != nil {
		return nil, err
	}
	authority.Start(context.Background())
	mint, err := serve(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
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
	}
	return &wagRelay{authority: authority, access: access, line: "wag " + mint}, nil
}

// wagSettings is WAG as WAG_CONFIG and the WAG_* settings would make it: the stand-in platform's registration, whose
// policy lists the MCP service's resource and one more, and the agent deploy.
func wagSettings(origin, resource string, platform *devauth.WAGIssuer) *config.WAG {
	registration, _ := json.Marshal(map[string]any{
		"id": wagRegistration, "issuer": wagPlatform, "jwks": platform.JWKS(),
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
