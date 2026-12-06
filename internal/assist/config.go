package assist

import (
	"log/slog"

	"github.com/cb-sigma/shellsetu/internal/config"
)

// FromConfig builds the service the AI_* settings describe (internal/config, Assist). Whether it may run at all,
// which depends on the sign-in, is the caller's decision.
func FromConfig(cfg *config.Assist, logger *slog.Logger) *Service {
	kinds := make([]Kind, 0, len(cfg.Kinds))
	for _, kind := range cfg.Kinds {
		kinds = append(kinds, Kind(kind))
	}
	return New(Options{
		Provider: providerFor(cfg), DisplayName: cfg.DisplayName, Kinds: kinds, MaxInputBytes: cfg.MaxInputBytes, Timeout: cfg.Timeout, Logger: logger,
		Limits: Limits{RatePerHour: cfg.RatePerHour, TokensPerDay: cfg.TokensPerDay, TokensPerDayTotal: cfg.TokensPerDayTotal},
	})
}

// providerFor builds the provider AI_PROVIDER names.
func providerFor(cfg *config.Assist) Provider {
	if cfg.Provider == config.ProviderOpenAI {
		return NewOpenAI(OpenAIOptions{URL: cfg.URL, Key: cfg.Key.Reveal(), Model: cfg.Model})
	}
	return NewAnthropic(AnthropicOptions{
		URL: cfg.URL, Key: cfg.Key.Reveal(), Model: cfg.Model, Effort: cfg.Effort, InferenceGeo: cfg.InferenceGeo, RefusalFallback: cfg.RefusalFallback,
	})
}
