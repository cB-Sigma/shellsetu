package config

import (
	"os"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/privacy"
)

func TestClientAddressLog(t *testing.T) {
	cases := map[string]privacy.ClientAddress{"": privacy.Full, "full": privacy.Full, "truncated": privacy.Truncated, "OFF": privacy.Off}
	for value, want := range cases {
		cfg, warnings := Load(env(map[string]string{keyLogClientAddress: value}))
		if cfg.ClientAddressLog != want || len(warnings) != 0 {
			t.Errorf("%s=%q: %v, warnings %v; want %v", keyLogClientAddress, value, cfg.ClientAddressLog, warnings, want)
		}
	}
	cfg, warnings := Load(env(map[string]string{keyLogClientAddress: "partly"}))
	if cfg.ClientAddressLog != privacy.Off || len(warnings) != 1 || !strings.Contains(warnings[0], keyLogClientAddress) {
		t.Errorf("an unknown value: %v, warnings %v; want off with one warning", cfg.ClientAddressLog, warnings)
	}
}

// webhookSecretValue is the secret the webhook tests set.
const webhookSecretValue = "whsec-0123456789abcdef0123456789abcdef"

func TestWebhook(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{keyWebhookURL: "https://hooks.example.com/web-ssh?token=abc", keyWebhookSecret: "  " + webhookSecretValue + " \n"}))
	if cfg.Webhook == nil || cfg.Webhook.URL != "https://hooks.example.com/web-ssh?token=abc" || cfg.Webhook.Secret.Reveal() != webhookSecretValue || len(warnings) != 0 {
		t.Errorf("webhook %+v, warnings %v", cfg.Webhook, warnings)
	}
	if cfg, warnings := Load(env(map[string]string{keyWebhookURL: "http://127.0.0.1:9000/events"})); cfg.Webhook == nil || cfg.Webhook.Secret.IsSet() || len(warnings) != 0 {
		t.Errorf("a local http receiver without a secret: %+v, %v", cfg.Webhook, warnings)
	}
	if cfg, _ := Load(env(nil)); cfg.Webhook != nil {
		t.Errorf("no settings: %+v", cfg.Webhook)
	}
}

func TestAWebhookURLThatIsNotHTTPSSendsNothing(t *testing.T) {
	for _, address := range []string{"http://hooks.example.com/x", "ftp://hooks.example.com", "https://user:pw@hooks.example.com/", "https://hooks.example.com/#x", "hooks.example.com", "https:///path"} {
		cfg, warnings := Load(env(map[string]string{keyWebhookURL: address, keyWebhookSecret: webhookSecretValue}))
		if cfg.Webhook != nil || len(warnings) != 1 || strings.Contains(warnings[0], webhookSecretValue) {
			t.Errorf("%s: %+v, warnings %v", address, cfg.Webhook, warnings)
		}
	}
	cfg, warnings := Load(env(map[string]string{keyWebhookSecret: webhookSecretValue}))
	if cfg.Webhook != nil || len(warnings) != 1 || strings.Contains(warnings[0], webhookSecretValue) {
		t.Errorf("a secret alone: %+v, warnings %v", cfg.Webhook, warnings)
	}
}

func TestLogSearchURL(t *testing.T) {
	good := []string{
		"https://grafana.example.com/explore?left=%7B%22queries%22:%5B%7B%22expr%22:%22%7Bjob%3D%5C%22sshd%5C%22%7D%20%7C%3D%20%5C%22serial%20{serial}%5C%22%22%7D%5D,%22range%22:%7B%22from%22:%22{start}%22,%22to%22:%22{end}%22%7D%7D",
		"https://kibana.example.com/app/discover#/?_g=(time:(from:'{start}',to:'{end}'))&_a=(query:(language:kuery,query:'host:{host}'))",
		"https://splunk.example.com/en-US/app/search/search?q=search%20{user}%20{session}&earliest={start}&latest={end}",
		"http://localhost:3000/logs?serial={serial}",
		"https://logs.example.com/",
	}
	for _, template := range good {
		cfg, warnings := Load(env(map[string]string{keyLogSearchURL: template}))
		if cfg.LogSearchURL != template || len(warnings) != 0 {
			t.Errorf("%s: %q, warnings %v", template, cfg.LogSearchURL, warnings)
		}
	}
	bad := []string{
		"https://logs.example.com/?q={password}",
		"https://logs.example.com{host}/",
		"https://{host}/search",
		"https://logs.example.com:{serial}/",
		"https://logs.example.com/?q={Serial}",
		"https://logs.example.com/?q={}",
		"https://logs.example.com/?q={serial",
		"https://logs.example.com/?q=serial}",
		"https://logs.example.com/?q={{serial}}",
		"http://logs.example.com/?q={serial}",
		"javascript:alert(1)//{serial}",
		"https://user:pw@logs.example.com/",
		"logs.example.com/{serial}",
		"https://logs.example.com/ {serial}",
		"https://logs.example.com/?q=" + strings.Repeat("x", 4097),
	}
	for _, template := range bad {
		cfg, warnings := Load(env(map[string]string{keyLogSearchURL: template}))
		if cfg.LogSearchURL != "" || len(warnings) != 1 || !strings.Contains(warnings[0], keyLogSearchURL) {
			t.Errorf("%.60s: %q, warnings %v", template, cfg.LogSearchURL, warnings)
		}
	}
}

// TestTheDocumentedLogSearchTemplatesAreAccepted: the Grafana, Kibana and Splunk examples of docs/LOGS.md are
// templates LOG_SEARCH_URL takes as they are.
func TestTheDocumentedLogSearchTemplatesAreAccepted(t *testing.T) {
	text, err := os.ReadFile("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(text), "## Show logs")
	examples := 0
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "https://") {
			continue
		}
		examples++
		if problem := logSearchProblem(line); problem != "" {
			t.Errorf("%s: %s", line, problem)
		}
	}
	if examples != 3 {
		t.Errorf("%d examples, want 3 (Grafana, Kibana, Splunk)", examples)
	}
}

// TestAShortWebhookSecretSendsNothing: a secret under 32 characters fails closed, like a URL that does not fit.
func TestAShortWebhookSecretSendsNothing(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{keyWebhookURL: "https://hooks.example.com/web-ssh", keyWebhookSecret: "short-secret"}))
	if cfg.Webhook != nil || len(warnings) != 1 || !strings.Contains(warnings[0], keyWebhookSecret) || strings.Contains(warnings[0], "short-secret") {
		t.Errorf("%+v, warnings %v", cfg.Webhook, warnings)
	}
}
