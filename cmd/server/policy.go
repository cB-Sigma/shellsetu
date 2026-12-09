package main

import (
	"context"
	"log/slog"

	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// logProtocol names the point's protocol in the policy's startup lines.
const logProtocol = "protocol"

// logPolicyMisconfigured is the ERROR of an external policy that cannot be used: it then refuses everything.
const logPolicyMisconfigured = "the external policy is misconfigured: every token, session and certificate is refused until the settings are fixed"

// newPolicy is the external policy decision point (POLICY_DECISION_POINT), set on access: nil when off, or when sign-in
// is broken (the relay refuses everything already). Settings that cannot be used make a point that refuses everything
// (fail closed), logged as an ERROR; so does a point without sign-in, for which there is no point at all and the
// relay refuses every session itself (closed reports it). Neither the token nor the subject key is logged.
func newPolicy(logger *slog.Logger, cfg *config.Policy, access *httpapi.Access) (point *policy.Point, closed bool) {
	switch {
	case cfg == nil:
		return nil, false
	case access == nil:
		// Nobody signs in, so nobody can be asked about: every session is refused (Deps.PolicyWithoutSignIn).
		logger.Error(logPolicyMisconfigured, logProtocol, cfg.Protocol, "problems", len(cfg.Problems))
		return nil, true
	case access.Broken:
		return nil, false
	}
	point = policy.New(cfg, policy.Options{Logger: logger})
	access.Policy = point
	if cfg.Broken {
		// As with sign-in set incompletely: closed, never off. Each problem was warned about with the settings.
		logger.Error(logPolicyMisconfigured, logProtocol, cfg.Protocol, "problems", len(cfg.Problems))
		return point, false
	}
	subjects := "hmac"
	if cfg.PlainSubjects {
		subjects = "plain"
	}
	logger.Info("the external policy is on: it is asked before tokens, sessions and certificates", logProtocol, cfg.Protocol, "url", cfg.URL,
		"timeout", cfg.Timeout.String(), "cache_ttl", cfg.CacheTTL.String(), "subjects", subjects, "plain_emails", cfg.PlainEmails,
		"authenticated", cfg.Token != "")
	return point, false
}

// accessDeps sets the sign-in, the agent policy, the external policy and the authority for agents and people via
// clients on deps, in that order: the external policy before the authority, which takes it from access (built the
// other way round, tokens would be issued without asking the point).
func accessDeps(ctx context.Context, logger *slog.Logger, cfg config.Config, deps *httpapi.Deps) {
	deps.Access = newAccess(ctx, logger, cfg.Access)
	agentPolicy(logger, cfg, deps.Access)
	_, deps.PolicyWithoutSignIn = newPolicy(logger, cfg.Policy, deps.Access)
	deps.WAG = agentAuthority(ctx, logger, cfg, deps.Access)
}
