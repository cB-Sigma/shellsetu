package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssistIsOffWithoutAProvider(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{}))
	if cfg.Assist != nil || len(warnings) != 0 {
		t.Errorf("assist = %+v, warnings %v: want off and quiet", cfg.Assist, warnings)
	}
	// Other AI settings without AI_PROVIDER: still off, with one warning that names them and never a value.
	cfg, warnings = Load(env(map[string]string{"AI_API_KEY": "sk-test-key", "AI_MODEL": "m"}))
	if cfg.Assist != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "AI_PROVIDER is not set") ||
		!strings.Contains(warnings[0], "AI_API_KEY, AI_MODEL") || strings.Contains(warnings[0], "sk-test-key") {
		t.Errorf("assist = %+v, warnings %v", cfg.Assist, warnings)
	}
}

func TestAssistAnthropicDefaults(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"AI_PROVIDER": "anthropic", "AI_API_KEY": "sk-test-key"}))
	a := cfg.Assist
	if a == nil || len(warnings) != 0 {
		t.Fatalf("assist = %+v, warnings %v", a, warnings)
	}
	if a.URL != DefaultAnthropicURL || a.Model != DefaultAnthropicModel || a.Effort != "low" || !a.RefusalFallback {
		t.Errorf("defaults: %+v", a)
	}
	if a.Timeout != 20*time.Second || a.RatePerHour != 30 || a.TokensPerDay != 200000 || a.TokensPerDayTotal != 5000000 || a.MaxInputBytes != 8192 {
		t.Errorf("limits: %+v", a)
	}
	if strings.Join(a.Kinds, ",") != "explain,command" || a.AllowWithoutSignIn || a.PlainHTTP {
		t.Errorf("kinds and switches: %+v", a)
	}
	if a.DisplayName != "Anthropic ("+DefaultAnthropicModel+")" {
		t.Errorf("display name %q", a.DisplayName)
	}
	if fmt.Sprintf("%v %+v", a.Key, a) == "" || strings.Contains(fmt.Sprintf("%v %+v %#v", a.Key, *a, *a), "sk-test-key") {
		t.Error("the key shows up when the settings are printed")
	}
}

func TestAssistOpenAIWithOllama(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{
		"AI_PROVIDER": "openai", "AI_API_URL": "http://ollama:11434/v1/", "AI_MODEL": "llama3.3", "AI_KINDS": "command",
		"AI_RATE_PER_HOUR": "5", "AI_ALLOW_WITHOUT_SIGN_IN": "on",
	}))
	a := cfg.Assist
	if a == nil {
		t.Fatalf("off: %v", warnings)
	}
	if a.URL != "http://ollama:11434/v1" || !a.PlainHTTP || a.Key.IsSet() || a.DisplayName != "ollama (llama3.3)" {
		t.Errorf("%+v", a)
	}
	if strings.Join(a.Kinds, ",") != "command" || a.RatePerHour != 5 || !a.AllowWithoutSignIn || a.RefusalFallback {
		t.Errorf("%+v", a)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "AI_API_URL is plain http") {
		t.Errorf("warnings %v, want the plain http one", warnings)
	}
}

func TestAssistHalfSetIsOffWithAWarning(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"AI_PROVIDER":     {"AI_PROVIDER": "gemini"},
		"AI_API_URL":      {"AI_PROVIDER": "openai", "AI_MODEL": "m"},
		"AI_MODEL":        {"AI_PROVIDER": "openai", "AI_API_URL": "https://llm.example.com/v1"},
		"AI_API_KEY":      {"AI_PROVIDER": "anthropic"},
		"AI_API_KEY_FILE": {"AI_PROVIDER": "anthropic", "AI_API_KEY_FILE": "/nonexistent/key"},
		"AI_KINDS":        {"AI_PROVIDER": "anthropic", "AI_API_KEY": "k", "AI_KINDS": "fix"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, warnings := Load(env(values))
			if cfg.Assist != nil {
				t.Fatalf("assist on: %+v", cfg.Assist)
			}
			found := false
			for _, warning := range warnings {
				found = found || (strings.HasPrefix(warning, "AI suggestions are off: ") && strings.Contains(warning, name))
			}
			if !found {
				t.Errorf("no warning naming %s: %v", name, warnings)
			}
		})
	}
}

func TestAssistRefusesPlainHTTPToTheInternet(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"AI_PROVIDER": "openai", "AI_API_URL": "http://llm.example.com/v1", "AI_MODEL": "m"}))
	if cfg.Assist != nil || len(warnings) != 1 {
		t.Errorf("assist %+v, warnings %v", cfg.Assist, warnings)
	}
	for _, host := range []string{"127.0.0.1", "10.1.2.3", "fd00::1", "localhost", "ollama", "llm.ai.svc", "llm.ai.svc.cluster.local", "box.internal"} {
		if !internalHost(host) {
			t.Errorf("%s is not internal", host)
		}
	}
	for _, host := range []string{"8.8.8.8", "llm.example.com", "2001:db8::1"} {
		if internalHost(host) {
			t.Errorf("%s is internal", host)
		}
	}
}

func TestAssistKeyFromAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte("  sk-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, warnings := Load(env(map[string]string{"AI_PROVIDER": "anthropic", "AI_API_KEY_FILE": file}))
	if cfg.Assist == nil || cfg.Assist.Key.Reveal() != "sk-from-file" || len(warnings) != 0 {
		t.Fatalf("assist %+v, warnings %v", cfg.Assist, warnings)
	}
	cfg, warnings = Load(env(map[string]string{"AI_PROVIDER": "anthropic", "AI_API_KEY_FILE": file, "AI_API_KEY": "other"}))
	if cfg.Assist != nil || len(warnings) != 1 {
		t.Errorf("both set: assist %+v, warnings %v", cfg.Assist, warnings)
	}
	for _, warning := range warnings {
		if strings.Contains(warning, "sk-from-file") || strings.Contains(warning, "other") {
			t.Errorf("a warning holds the key: %q", warning)
		}
	}
}

func TestAssistBadValuesFallBack(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{
		"AI_PROVIDER": "anthropic", "AI_API_KEY": "k", "AI_API_URL": "https://gateway.example.com",
		"AI_TIMEOUT_S": "600", "AI_EFFORT": "extreme", "AI_INFERENCE_GEO": "US EAST", "AI_REFUSAL_FALLBACK": "maybe",
		"AI_MAX_INPUT_BYTES": "10", "AI_DISPLAY_NAME": "bad\x1bname", "AI_ALLOW_WITHOUT_SIGN_IN": "yes",
	}))
	a := cfg.Assist
	if a == nil {
		t.Fatalf("off: %v", warnings)
	}
	if a.Timeout != 20*time.Second || a.Effort != "low" || a.InferenceGeo != "" || a.RefusalFallback || a.MaxInputBytes != 8192 || a.AllowWithoutSignIn {
		t.Errorf("%+v", a)
	}
	if a.DisplayName != "Anthropic (claude-opus-5-5)" {
		t.Errorf("display name %q", a.DisplayName)
	}
	if len(warnings) != 7 {
		t.Errorf("warnings %d: %v", len(warnings), warnings)
	}
}

func TestAssistOpenAIIgnoresAnthropicSettings(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"AI_PROVIDER": "openai", "AI_API_URL": "https://llm.example.com/v1", "AI_MODEL": "m", "AI_EFFORT": "high"}))
	if cfg.Assist == nil || cfg.Assist.Effort != "" || len(warnings) != 1 {
		t.Errorf("assist %+v, warnings %v", cfg.Assist, warnings)
	}
}
