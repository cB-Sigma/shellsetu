package main

import (
	"log/slog"

	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// newPolicy is the external policy decision point (POLICY_DECISION_POINT), set on access: nil when off, or when there
// is no sign-in to ask about (config.Policy said so in a warning; there is then nothing it would be asked about).
// Settings that cannot be used make a point that refuses everything (fail closed), logged as an ERROR. Neither the
// token nor the subject key is logged.
func newPolicy(logger *slog.Logger, cfg *config.Policy, access *httpapi.Access) *policy.Point {
	if cfg == nil || access == nil || access.Broken {
		return nil
	}
	point := policy.New(cfg, policy.Options{Logger: logger})
	access.Policy = point
	if cfg.Broken {
		// As with sign-in set incompletely: closed, never off. Each problem was warned about with the settings.
		logger.Error("the external policy is misconfigured: every token, session and certificate is refused until the settings are fixed",
			"protocol", cfg.Protocol, "problems", len(cfg.Problems))
		return point
	}
	subjects := "hmac"
	if cfg.PlainSubjects {
		subjects = "plain"
	}
	logger.Info("the external policy is on: it is asked before tokens, sessions and certificates", "protocol", cfg.Protocol, "url", cfg.URL,
		"timeout", cfg.Timeout.String(), "cache_ttl", cfg.CacheTTL.String(), "subjects", subjects, "plain_emails", cfg.PlainEmails,
		"authenticated", cfg.Token != "")
	return point
}
