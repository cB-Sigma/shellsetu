package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
)

// policyKeyFile is an owner-only subject key file.
func policyKeyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy-subject-key")
	if err := os.WriteFile(path, []byte(strings.Repeat("k", config.MinPolicySubjectKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestAPolicyWithoutSignInRefusesEverySession: POLICY_DECISION_POINT without sign-in has nobody to ask about, so the
// relay fails closed: an ERROR at startup, and every session to a listed server or a personal address is 503
// policy_unavailable, never let through as in the trial.
func TestAPolicyWithoutSignInRefusesEverySession(t *testing.T) {
	base, logs := startUntilCleanup(t, "SSH_TARGETS=box=192.0.2.1", "SSH_ALLOWED_NETWORKS=192.0.2.0/24",
		"POLICY_DECISION_POINT=authzen:https://pdp.example.com", "POLICY_SUBJECT_KEY=file:"+policyKeyFile(t))
	for _, probe := range []string{"/api/v1/relay?target=box", personalProbe} {
		if status, text := get(t, base+probe); status != http.StatusServiceUnavailable || !strings.Contains(text, "policy_unavailable") {
			t.Errorf("%s: %d %s", probe, status, text)
		}
	}
	if !strings.Contains(logs.String(), `"level":"ERROR","msg":"the external policy is misconfigured`) {
		t.Errorf("no ERROR at startup:\n%s", logs)
	}
}

// TestTheTokenEndpointTicketsAndCertificatesAllHoldThePolicy: as run builds them (accessDeps), the authority that
// issues tokens holds the same point as the tickets' and certificates' access settings: built in another order, WAG
// and ID-JAG would issue tokens without asking it.
func TestTheTokenEndpointTicketsAndCertificatesAllHoldThePolicy(t *testing.T) {
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{"OIDC_ISSUER": "https://login.example.com/tenant/v2.0", "OIDC_CLIENT_ID": issuer.ClientID, "PUBLIC_HOST": "ssh.example.com",
		"AGENT_ACCESS": "on", "AGENT_TARGETS": "web-*", "POLICY_DECISION_POINT": "authzen:https://pdp.example.com", "POLICY_SUBJECT_KEY": "file:" + policyKeyFile(t)}
	cfg, warnings := config.Load(func(key string) string { return settings[key] })
	if cfg.Policy == nil || cfg.Policy.Broken {
		t.Fatalf("the settings: %+v %q", cfg.Policy, warnings)
	}
	cfg.WAG = wagSettings(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var deps httpapi.Deps
	accessDeps(ctx, slog.New(slog.DiscardHandler), cfg, &deps)
	if deps.Access == nil || deps.Access.Policy == nil || deps.WAG == nil || deps.WAG.Policy() != deps.Access.Policy || deps.PolicyWithoutSignIn {
		t.Errorf("access %+v, the authority's policy %v", deps.Access, deps.WAG.Policy())
	}
}

// wagSettings is WAG as WAG_CONFIG and its settings would make it: one registration of a stand-in platform, one agent.
func wagSettings(t *testing.T) *config.WAG {
	t.Helper()
	platform, err := devauth.NewWAGIssuer("https://wip.example.test", "https://ssh.example.com")
	if err != nil {
		t.Fatal(err)
	}
	registration, _ := json.Marshal(map[string]any{"id": "agents", "issuer": "https://wip.example.test", "jwks": platform.JWKS(),
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{"https://mcp.example.com/mcp"}}})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &config.WAG{Issuer: "https://ssh.example.com", TokenEndpoint: "https://ssh.example.com" + config.WAGTokenPath, TokenLifetime: 5 * time.Minute,
		Registrations: []json.RawMessage{registration}, RegistrationNames: []string{"agents"}, RelayResources: []string{"https://mcp.example.com/mcp"},
		SigningKey: config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)},
		Agents:     []config.WAGAgent{{Name: "deploy", Registration: "agents", AgentID: "agent-1", Principal: "agent-deploy", Targets: []string{"web-*"}}}}
}
