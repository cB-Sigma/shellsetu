package main

import (
	"context"
	"log/slog"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
)

// newWAG builds the authorization server for agents that present a Workload Authorization Grant, or nil when WAG is
// off (config.WAG says why, in a warning) or cannot be built. It never waits: a key service's public key is read in
// the background, and issuers' key sets when the first grant arrives.
func newWAG(ctx context.Context, logger *slog.Logger, cfg *config.WAG, people *config.IDJAG) *agentauth.Authority {
	if cfg == nil {
		return nil
	}
	authority, err := agentauth.New(cfg, agentauth.Options{Logger: logger, IDJAG: people})
	if err != nil {
		logger.Warn("WAG access is off: its authorization server cannot be built", "cause", err.Error())
		return nil
	}
	authority.Start(ctx)
	logger.Info("WAG access is on: agents may exchange a Workload Authorization Grant for an access token",
		"issuer", cfg.Issuer, "token_endpoint", cfg.TokenEndpoint, "registrations", strings.Join(cfg.RegistrationNames, ","),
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
	if authority == nil || access == nil || access.Certificates == nil {
		return
	}
	perAgent, audience := agentIssuers(logger, cfg)
	if perAgent == nil {
		return
	}
	issuer := agentauth.NewCertificateIssuer(authority, audience, perAgent(""), perAgent)
	access.AgentCertificates, access.AgentCertificatesWAGOnly = certs.NewService(issuer, logger), true
	logger.Info("agents' certificates are signed on an agents' path", "issuer", issuer.Name(), "agents", len(cfg.WAG.Agents))
}

// agentIssuers is how one agent's issuer is made, for its principal, and the audience of the relay's login tokens
// (empty for the relay's own CA). Nil when the certificate issuer has no agents' path.
func agentIssuers(logger *slog.Logger, cfg config.Config) (func(string) certs.Issuer, string) {
	access, w := cfg.Access, cfg.WAG
	switch {
	case (access.CertIssuer == config.IssuerVault || access.CertIssuer == config.IssuerOpenBao) && access.Vault != nil && w.Certificates != nil:
		return agentVault(logger, access, w.Certificates), w.Certificates.IssuerAudience
	case access.CertIssuer == config.IssuerStepCA && access.StepCA != nil && w.Certificates != nil:
		step := access.StepCA
		return func(principal string) certs.Issuer {
			return certs.NewStepCA(certs.StepCAOptions{URL: step.URL, Provisioner: w.Certificates.IssuerAudience, RootFingerprint: step.RootFingerprint, Principals: principals(principal)})
		}, w.Certificates.IssuerAudience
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
