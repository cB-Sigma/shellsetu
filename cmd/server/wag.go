package main

import (
	"context"
	"log/slog"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// The log's message and keys for the certificate paths of agents (docs/LOGS.md).
const (
	logAgentsPath = "agents' certificates are signed on an agents' path"
	logIssuer     = "issuer"
	logAgents     = "agents"
)

// newWAG builds the authorization server for agents that present a Workload Authorization Grant, or nil when WAG is
// off (config.WAG says why, in a warning) or cannot be built. It never waits: a key service's public key is read in
// the background, and issuers' key sets when the first grant arrives.
func newWAG(ctx context.Context, logger *slog.Logger, cfg *config.WAG, people *config.IDJAG, point *policy.Point) *agentauth.Authority {
	if cfg == nil {
		return nil
	}
	authority, err := agentauth.New(cfg, agentauth.Options{Logger: logger, IDJAG: people, Policy: point})
	if err != nil {
		logger.Warn("WAG access is off: its authorization server cannot be built", "cause", err.Error())
		return nil
	}
	authority.Start(ctx)
	logger.Info("WAG access is on: agents may exchange a Workload Authorization Grant for an access token",
		logIssuer, cfg.Issuer, "token_endpoint", cfg.TokenEndpoint, "registrations", strings.Join(cfg.RegistrationNames, ","),
		"token_lifetime", cfg.TokenLifetime.String(), "token_requests_per_minute", cfg.TokenRequestsPerMinute, "replay", replayStore(cfg), "signing_key_source", cfg.SigningKey.Source,
		"relay_resources", strings.Join(cfg.RelayResources, ","))
	if authority.IDJAGOn() {
		logger.Info("ID-JAG is on: clients may exchange an identity assertion for an access token for its person",
			"registrations", strings.Join(people.RegistrationNames, ","), "resources", strings.Join(people.Resources, ","),
			"clients", len(people.Clients), "links", len(people.Links), "cimd", len(people.CIMD) > 0)
	}
	return authority
}

// replayStore names where grant identifiers are remembered, for the log (never the Redis URL, which may hold a
// password).
func replayStore(cfg *config.WAG) string {
	if cfg.ReplayRedis.IsSet() {
		return "redis"
	}
	return "memory"
}

// agentCertificates sets the agents' certificate path (Access.AgentCertificates) for the relay's own agents: each on
// an issuer of its own that signs its principal only, Vault's or OpenBao's agent role (WAG_VAULT_*) and step-ca with a
// login token the relay makes, or the relay's own CA. Nothing without WAG or without certificates.
func agentCertificates(logger *slog.Logger, cfg config.Config, authority *agentauth.Authority, access *httpapi.Access) {
	if authority == nil || access == nil {
		return
	}
	if cfg.Gateway != nil && cfg.Gateway.SSHSign {
		access.AgentCertificates, access.AgentCertificatesWAGOnly = certs.NewService(agentauth.NewGatewaySSHIssuer(authority, nil, gatewaySSHOptions(cfg)), logger), true
		access.GatewaySigns = true
		logger.Info(logAgentsPath, logIssuer, agentauth.GatewaySSHName, logAgents, len(cfg.Gateway.Agents))
		return
	}
	if access.Certificates == nil {
		return
	}
	perAgent, audience := agentIssuers(logger, cfg)
	if perAgent == nil {
		return
	}
	issuer := agentauth.NewCertificateIssuer(authority, audience, perAgent(""), perAgent)
	access.AgentCertificates, access.AgentCertificatesWAGOnly = certs.NewService(issuer, logger), true
	logger.Info(logAgentsPath, logIssuer, issuer.Name(), logAgents, len(relayAgents(cfg)))
}

// agentIssuers is how one agent's issuer is made, for its principal, and the audience of the relay's login tokens
// (empty for the relay's own CA). Nil when the certificate issuer has no agents' path.
func agentIssuers(logger *slog.Logger, cfg config.Config) (func(string) certs.Issuer, string) {
	access, logins := cfg.Access, agentLogins(cfg)
	switch {
	case (access.CertIssuer == config.IssuerVault || access.CertIssuer == config.IssuerOpenBao) && access.Vault != nil && logins != nil:
		return agentVault(logger, access, logins), logins.IssuerAudience
	case access.CertIssuer == config.IssuerStepCA && access.StepCA != nil && logins != nil:
		step := access.StepCA
		return func(principal string) certs.Issuer {
			return certs.NewStepCA(certs.StepCAOptions{URL: step.URL, Provisioner: logins.IssuerAudience, RootFingerprint: step.RootFingerprint, Principals: principals(principal)})
		}, logins.IssuerAudience
	case access.CertIssuer == config.IssuerLocal && access.LocalCA != nil:
		return agentLocal(logger, access.LocalCA), ""
	}
	return nil, ""
}

// agentVault makes an agent's Vault (or OpenBao) issuer: the agents' JWT mount and role, its principal only.
func agentVault(logger *slog.Logger, access config.Access, agents *config.WAGCertificates) func(string) certs.Issuer {
	vault := access.Vault
	return func(principal string) certs.Issuer {
		options := certs.VaultOptions{
			Name: access.CertIssuer, Addr: vault.Addr, JWTMount: agents.VaultMount, JWTRole: agents.VaultRole, SignPath: agents.VaultSignPath,
			Principals: principal, KeyIDFromUser: true, Logger: logger,
		}
		if ca := vault.CA; ca != nil {
			options.ExtraRoots, options.Misconfigured = ca.Certificates, ca.Problem
		}
		return certs.NewVault(options)
	}
}

// agentLocal makes an agent's issuer on the relay's own CA: the same key (read once), its principal only, none of the
// person policy (no sign-in name, no required claim).
func agentLocal(logger *slog.Logger, local *config.LocalCA) func(string) certs.Issuer {
	base := localOptions(local)
	if local.KeySource == config.KeySourceFile {
		base.Signer = local.Key.Signer()
	} else {
		base.Source = keySource(logger, local)
	}
	return func(principal string) certs.Issuer {
		options := base
		options.Principals, options.UserPrincipal, options.UserDomain, options.VerifiedEmail = principals(principal), false, "", false
		options.DenyUsers, options.RequiredClaim = nil, certs.RequiredClaim{}
		return certs.NewLocal(options)
	}
}

// principals is principal as a list, empty for none.
func principals(principal string) []string {
	if principal == "" {
		return nil
	}
	return []string{principal}
}

// agentLogins are the agents' login settings at Vault, OpenBao or step-ca: WAG's, or gateway mode's; nil for none.
func agentLogins(cfg config.Config) *config.WAGCertificates {
	switch {
	case cfg.WAG != nil:
		return cfg.WAG.Certificates
	case cfg.Gateway != nil:
		return cfg.Gateway.AgentCertificates
	}
	return nil
}

// personLogins are people via clients' login settings: ID-JAG's, or gateway mode's; nil for none.
func personLogins(cfg config.Config) *config.WAGCertificates {
	switch {
	case cfg.IDJAG != nil:
		return cfg.IDJAG.Certificates
	case cfg.Gateway != nil:
		return cfg.Gateway.PersonCertificates
	}
	return nil
}

// relayAgents are the relay's agents: WAG's, or gateway mode's.
func relayAgents(cfg config.Config) []config.WAGAgent {
	switch {
	case cfg.WAG != nil:
		return cfg.WAG.Agents
	case cfg.Gateway != nil:
		return cfg.Gateway.Agents
	}
	return nil
}

// newGateway builds gateway mode's authority (WAG through wag-gateway), or nil when it cannot be built. It never
// waits: the gateway's keys are read in the background, and again when a token names a key not held.
func newGateway(ctx context.Context, logger *slog.Logger, cfg *config.WAGGateway) *agentauth.Authority {
	authority, err := agentauth.NewGateway(cfg, nil, agentauth.Options{Logger: logger})
	if err != nil {
		logger.Warn("WAG through the gateway is off: it cannot be built", "cause", err.Error())
		return nil
	}
	authority.Start(ctx)
	logger.Info("WAG through the gateway is on: the relay takes the gateway's access tokens and issues none",
		"gateway_issuer", cfg.Issuer, "jwks_url", cfg.JWKSURL, "audiences", strings.Join(cfg.Audiences, ","), logAgents, len(cfg.Agents),
		"people", len(cfg.People), "login_key_source", cfg.LoginKey.Source, "ssh_sign", cfg.SSHSign)
	return authority
}

// agentAuthority builds the relay's authority for agents and people via clients (WAG and ID-JAG, or gateway mode;
// nil for none) and sets their certificate paths on access.
func agentAuthority(ctx context.Context, logger *slog.Logger, cfg config.Config, access *httpapi.Access) *agentauth.Authority {
	var point *policy.Point
	if access != nil {
		point = access.Policy
	}
	authority := newWAG(ctx, logger, cfg.WAG, cfg.IDJAG, point)
	if cfg.Gateway != nil {
		authority = newGateway(ctx, logger, cfg.Gateway)
	}
	agentCertificates(logger, cfg, authority, access)
	clientCertificates(logger, cfg, authority, access)
	return authority
}

// gatewaySSHOptions are what a certificate from the gateway may be (WAG_GATEWAY_SSH_EXTENSIONS, WAG_GATEWAY_SSH_CA_KEY),
// and how long it may be valid: as long as the relay's own CA's (LOCAL_CA_TTL, when the local CA is set).
func gatewaySSHOptions(cfg config.Config) agentauth.GatewaySSHOptions {
	options := agentauth.GatewaySSHOptions{Extensions: cfg.Gateway.SSHExtensions, CAKey: cfg.Gateway.SSHCAKey}
	if cfg.Access.LocalCA != nil {
		options.MaxLifetime = cfg.Access.LocalCA.TTL
	}
	return options
}
