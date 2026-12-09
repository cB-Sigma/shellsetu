package main

import (
	"context"
	"log/slog"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/config"
)

// newWAG builds the authorization server for agents that present a Workload Authorization Grant, or nil when WAG is
// off (config.WAG says why, in a warning) or cannot be built. It never waits: a key service's public key is read in
// the background, and issuers' key sets when the first grant arrives.
func newWAG(ctx context.Context, logger *slog.Logger, cfg *config.WAG) *agentauth.Authority {
	if cfg == nil {
		return nil
	}
	authority, err := agentauth.New(cfg, agentauth.Options{Logger: logger})
	if err != nil {
		logger.Warn("WAG access is off: its authorization server cannot be built", "cause", err.Error())
		return nil
	}
	authority.Start(ctx)
	logger.Info("WAG access is on: agents may exchange a Workload Authorization Grant for an access token",
		"issuer", cfg.Issuer, "token_endpoint", cfg.TokenEndpoint, "registrations", strings.Join(cfg.RegistrationNames, ","),
		"token_lifetime", cfg.TokenLifetime.String(), "token_requests_per_minute", cfg.TokenRequestsPerMinute, "replay", replayStore(cfg), "signing_key_source", cfg.SigningKey.Source)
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
