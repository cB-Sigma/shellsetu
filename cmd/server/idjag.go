package main

import (
	"log/slog"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
)

// clientCertificates sets the certificate path for people acting through a client (Access.ClientCertificates): the
// person policy, on a role or provisioner of its own with Vault, OpenBao or step-ca (IDJAG_*), or the relay's own CA.
// Never the agents' path. Nothing without ID-JAG or without certificates.
func clientCertificates(logger *slog.Logger, cfg config.Config, authority *agentauth.Authority, access *httpapi.Access) {
	if !authority.PeopleViaClients() || access == nil {
		return
	}
	if cfg.Gateway != nil && cfg.Gateway.SSHSign {
		access.ClientCertificates = certs.NewService(agentauth.NewGatewaySSHIssuer(authority, nil, gatewaySSHOptions(cfg.Gateway)), logger)
		logger.Info("certificates of people acting through a client are signed on a path of their own", "issuer", agentauth.GatewaySSHName,
			"principals", "", "audience", "")
		return
	}
	if access.Certificates == nil {
		return
	}
	issuer, audience, principals := clientIssuer(logger, cfg)
	if issuer == nil {
		return
	}
	access.ClientCertificates = certs.NewService(agentauth.NewPersonCertificateIssuer(authority, audience, principals, issuer), logger)
	logger.Info("certificates of people acting through a client are signed on a path of their own", "issuer", issuer.Name(),
		"principals", strings.Join(principals, ","), "audience", audience)
}

// clientIssuer is the issuer for people via clients, the audience of the relay's login tokens and the principals they
// name (both empty for the relay's own CA). Nil when the certificate issuer has no such path, with a warning when
// a setting is missing.
func clientIssuer(logger *slog.Logger, cfg config.Config) (certs.Issuer, string, []string) {
	access, logins := cfg.Access, personLogins(cfg)
	switch {
	case access.CertIssuer == config.IssuerLocal && access.LocalCA != nil:
		return clientLocal(logger, access.LocalCA), "", nil
	case logins == nil:
		return nil, "", nil
	case (access.CertIssuer == config.IssuerVault || access.CertIssuer == config.IssuerOpenBao) && access.Vault != nil:
		principals := splitPrincipals(access.Vault.Principals)
		if len(principals) == 0 {
			warnNoPrincipals(logger, "VAULT_SSH_PRINCIPALS")
			return nil, "", nil
		}
		return clientVault(logger, access, logins, principals), logins.IssuerAudience, principals
	case access.CertIssuer == config.IssuerStepCA && access.StepCA != nil:
		step := access.StepCA
		if len(step.Principals) == 0 {
			warnNoPrincipals(logger, "STEP_CA_PRINCIPALS")
			return nil, "", nil
		}
		return certs.NewStepCA(certs.StepCAOptions{URL: step.URL, Provisioner: logins.IssuerAudience, RootFingerprint: step.RootFingerprint,
			Principals: step.Principals}), logins.IssuerAudience, step.Principals
	}
	return nil, "", nil
}

// warnNoPrincipals: the person policy names no principals the relay can put in its login token.
func warnNoPrincipals(logger *slog.Logger, key string) {
	logger.Warn("certificates of people acting through a client are off: the person policy names no principals", "setting", key)
}

// clientVault is Vault's (or OpenBao's) issuer for people via clients: the IDJAG_VAULT_* mount, role and sign path,
// the person policy's principals, and the user and client as the key ID.
func clientVault(logger *slog.Logger, access config.Access, logins *config.WAGCertificates, principals []string) certs.Issuer {
	vault := access.Vault
	options := certs.VaultOptions{
		Name: access.CertIssuer, Addr: vault.Addr, JWTMount: logins.VaultMount, JWTRole: logins.VaultRole, SignPath: logins.VaultSignPath,
		Principals: strings.Join(principals, ","), KeyIDFromUser: true, Logger: logger,
	}
	if ca := vault.CA; ca != nil {
		options.ExtraRoots, options.Misconfigured = ca.Certificates, ca.Problem
	}
	return certs.NewVault(options)
}

// clientLocal is the relay's own CA with the person policy, read from the same key.
func clientLocal(logger *slog.Logger, local *config.LocalCA) certs.Issuer {
	options := localOptions(local)
	if local.KeySource == config.KeySourceFile {
		if options.Signer = local.Key.Signer(); options.Signer == nil {
			return nil
		}
	} else {
		options.Source = keySource(logger, local)
	}
	return certs.NewLocal(options)
}

// splitPrincipals is a comma-separated list of principals as a list.
func splitPrincipals(list string) []string {
	var out []string
	for _, principal := range strings.Split(list, ",") {
		if principal = strings.TrimSpace(principal); principal != "" {
			out = append(out, principal)
		}
	}
	return out
}
