package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/config"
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
