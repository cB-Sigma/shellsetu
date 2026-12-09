package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
)

func TestTheCertificatePathForPeopleViaClientsFollowsThePersonPolicy(t *testing.T) {
	logins := &config.WAGCertificates{IssuerAudience: "people-via-clients", VaultMount: "jwt-clients", VaultRole: "people", VaultSignPath: "ssh-clients/sign/people"}
	vault := func(principals string) config.Config {
		return config.Config{Access: config.Access{CertIssuer: config.IssuerVault, Vault: &config.Vault{Addr: "https://vault.example.test", Principals: principals}},
			IDJAG: &config.IDJAG{Certificates: logins}}
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	issuer, audience, principals := clientIssuer(logger, vault("ops, deploy"))
	if issuer == nil || audience != "people-via-clients" || strings.Join(principals, ",") != "ops,deploy" {
		t.Errorf("vault: %v %q %v", issuer, audience, principals)
	}
	if issuer, _, _ := clientIssuer(logger, vault("")); issuer != nil || !strings.Contains(logs.String(), "setting=VAULT_SSH_PRINCIPALS") {
		t.Errorf("vault without principals: %v %s", issuer, logs.String())
	}
	step := config.Config{Access: config.Access{CertIssuer: config.IssuerStepCA, StepCA: &config.StepCA{URL: "https://ca.example.test", Principals: []string{"ops"}}},
		IDJAG: &config.IDJAG{Certificates: logins}}
	if issuer, audience, principals := clientIssuer(logger, step); issuer == nil || audience != "people-via-clients" || strings.Join(principals, ",") != "ops" {
		t.Errorf("step-ca: %v %q %v", issuer, audience, principals)
	}
	step.IDJAG.Certificates = nil
	if issuer, _, _ := clientIssuer(logger, step); issuer != nil {
		t.Errorf("step-ca without IDJAG_ISSUER_AUDIENCE: %v", issuer)
	}
}

func TestGatewayModeUsesItsOwnLoginSettings(t *testing.T) {
	agents, people := &config.WAGCertificates{IssuerAudience: "a"}, &config.WAGCertificates{IssuerAudience: "p"}
	cfg := config.Config{Gateway: &config.WAGGateway{AgentCertificates: agents, PersonCertificates: people, Agents: []config.WAGAgent{{Name: "deploy"}}}}
	if agentLogins(cfg) != agents || personLogins(cfg) != people || len(relayAgents(cfg)) != 1 {
		t.Error("gateway mode's settings are not used")
	}
	if agentLogins(config.Config{}) != nil || personLogins(config.Config{}) != nil || relayAgents(config.Config{}) != nil {
		t.Error("settings without WAG or the gateway")
	}
}

// gatewayConfig is config.Load of gateway mode with Vault, a login key and the agents' Vault path, plus extra.
func gatewayConfig(t *testing.T, extra map[string]string) config.Config {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "gateway.json")
	_ = os.WriteFile(file, []byte(`{"agents": [{"name": "deploy", "registration": "managed", "agent_id": "agent-1", "principal": "agent-deploy",
		"targets": ["web-*"]}], "people": [{"user": "ada", "relay_user": "ada@example.com", "principals": ["ops"]}]}`), 0o600)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	keyFile := filepath.Join(dir, "login.pem")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
	env := map[string]string{"OIDC_ISSUER": "https://login.example.com/tenant/v2.0", "OIDC_CLIENT_ID": "page", "PUBLIC_HOST": "ssh.example.com",
		"AGENT_ACCESS": "on", "AGENT_TARGETS": "web-*", "WAG_ACCESS": "gateway", "WAG_GATEWAY_ISSUER": "https://gateway.example.com",
		"WAG_GATEWAY_JWKS_URL": "https://gateway.example.com/jwks.json", "WAG_GATEWAY_AUDIENCE": "https://mcp.example.com/mcp", "WAG_GATEWAY_CONFIG": file,
		"VAULT_ADDR": "https://vault.invalid", "VAULT_JWT_ROLE": "people", "VAULT_SSH_SIGN_PATH": "ssh/sign/people", "VAULT_SSH_PRINCIPALS": "ops",
		"WAG_GATEWAY_LOGIN_KEY": "file:" + keyFile, "WAG_ISSUER_AUDIENCE": "gateway-agents", "WAG_VAULT_JWT_MOUNT": "jwt-agents",
		"WAG_VAULT_JWT_ROLE": "agents", "WAG_VAULT_SSH_SIGN_PATH": "ssh-agents/sign/agents", "IDJAG_ISSUER_AUDIENCE": "gateway-people",
		"IDJAG_VAULT_JWT_MOUNT": "jwt-clients", "IDJAG_VAULT_JWT_ROLE": "people", "IDJAG_VAULT_SSH_SIGN_PATH": "ssh-clients/sign/people"}
	for k, v := range extra {
		env[k] = v
	}
	cfg, warnings := config.Load(func(key string) string { return env[key] })
	if cfg.Gateway == nil {
		t.Fatalf("gateway mode is off: %v", warnings)
	}
	return cfg
}

func TestGatewayModeIsWiredForEitherWayOfSigning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, c := range map[string]struct {
		extra  map[string]string
		issuer string
	}{
		"the relay's paths": {nil, config.IssuerVault},
		"the gateway signs": {map[string]string{"WAG_GATEWAY_SSH_SIGN": "on", "WAG_GATEWAY_LOGIN_KEY": ""}, agentauth.GatewaySSHName},
	} {
		cfg := gatewayConfig(t, c.extra)
		access := newAccess(ctx, logger, cfg.Access)
		authority := agentAuthority(ctx, logger, cfg, access)
		if !authority.Gateway() || access.AgentCertificates == nil || access.ClientCertificates == nil ||
			access.AgentCertificates.Name() != c.issuer || access.ClientCertificates.Name() != c.issuer || access.GatewaySigns != (c.issuer == agentauth.GatewaySSHName) {
			t.Errorf("%s: %+v", name, access)
		}
		if authority.HasLoginKey() == (c.issuer == agentauth.GatewaySSHName) {
			t.Errorf("%s: login key %v", name, authority.HasLoginKey())
		}
	}
}

func TestTheGatewaysCertificatesLiveNoLongerThanTheRelaysOwn(t *testing.T) {
	cfg := gatewayConfig(t, map[string]string{"WAG_GATEWAY_SSH_SIGN": "on"})
	if options := gatewaySSHOptions(cfg); options.MaxLifetime != 0 {
		t.Errorf("without the local CA: %v (the issuer's default then)", options.MaxLifetime)
	}
	cfg.Access.LocalCA = &config.LocalCA{TTL: time.Hour}
	if options := gatewaySSHOptions(cfg); options.MaxLifetime != time.Hour {
		t.Errorf("with LOCAL_CA_TTL=1h: %v", options.MaxLifetime)
	}
}

func TestThePolicyIsSetOnlyOnASignIn(t *testing.T) {
	cfg := &config.Policy{Protocol: config.PolicyAuthZEN, URL: "https://pdp.example.com" + config.AuthZENEvaluationPath, Timeout: time.Second,
		SubjectKey: []byte(strings.Repeat("k", config.MinPolicySubjectKey))}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	access := &httpapi.Access{}
	if point, closed := newPolicy(logger, cfg, access); point == nil || closed || access.Policy != point || !strings.Contains(logs.String(), "subjects=hmac") ||
		strings.Contains(logs.String(), strings.Repeat("k", config.MinPolicySubjectKey)) {
		t.Errorf("with sign-in: %v %s", point, logs.String())
	}
	// Without sign-in: no point, and every session refused (closed), with an ERROR.
	logs.Reset()
	if point, closed := newPolicy(logger, cfg, nil); point != nil || !closed || !strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("no sign-in: %v %v %s", point, closed, logs.String())
	}
	if point, closed := newPolicy(logger, cfg, &httpapi.Access{Broken: true}); point != nil || closed {
		t.Error("a broken sign-in: a policy")
	}
	if point, closed := newPolicy(logger, nil, &httpapi.Access{}); point != nil || closed {
		t.Error("a policy without settings")
	}
	broken := &config.Policy{Protocol: config.PolicyOPA, Broken: true, Problems: []string{"POLICY_TIMEOUT"}}
	logs.Reset()
	if point, _ := newPolicy(logger, broken, access); point == nil || access.Policy != point || !strings.Contains(logs.String(), "level=ERROR") ||
		!strings.Contains(logs.String(), "the external policy is misconfigured") {
		t.Errorf("broken settings: %v %s", point, logs.String())
	}
}
