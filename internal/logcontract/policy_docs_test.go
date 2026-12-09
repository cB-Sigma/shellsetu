package logcontract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// TestEveryPolicyReasonIsInTheTroubleshooting: each reason a decision refuses for is in the GUIDE's troubleshooting
// of the external policy, and in docs/LOGS.md's decision line.
func TestEveryPolicyReasonIsInTheTroubleshooting(t *testing.T) {
	section := guideSection(t, "Troubleshooting the external policy")
	reasons := namedStrings(t, repoRoot+"/internal/policy", regexp.MustCompile(`^Reason(Denied|Undefined|NotBoolean|SubjectEmail|Timeout|Unreachable|Status|Redirect|Oversize|Malformed|Busy|Misconfigured)$`))
	if len(reasons) != 12 {
		t.Fatalf("found %d reasons: is the scan looking at the code?", len(reasons))
	}
	logs, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range reasons {
		if !strings.Contains(section, reason) {
			t.Errorf("the troubleshooting does not explain %s", reason)
		}
		if !strings.Contains(string(logs), "`"+reason+"`") {
			t.Errorf("docs/LOGS.md does not list %s", reason)
		}
	}
}

// TestTheGUIDEsPolicySettingsAreWhatTheRelayTakes: the GUIDE's settings load as written (with sign-in, and files for
// the key and the token), and its example question is what the relay sends: the HMAC is ada@example.com's under the
// key the GUIDE's tests use, and the members are those the relay writes.
func TestTheGUIDEsPolicySettingsAreWhatTheRelayTakes(t *testing.T) {
	settings := settingsOf(blockWith(t, codeBlocks(guideSection(t, "Turn it on"), "sh"), "POLICY_DECISION_POINT"))
	dir := t.TempDir()
	for key, contents := range map[string]string{"POLICY_SUBJECT_KEY": strings.Repeat("k", 64), "POLICY_TOKEN_FILE": "pdp-token"} {
		path := filepath.Join(dir, key)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if key == "POLICY_SUBJECT_KEY" {
			path = "file:" + path
		}
		settings[key] = path
	}
	settings["OIDC_ISSUER"], settings["OIDC_CLIENT_ID"] = "https://login.example.com/tenant/v2.0", "page"
	cfg, warnings := config.Load(func(key string) string { return settings[key] })
	if cfg.Policy == nil || len(warnings) != 0 || cfg.Policy.URL != "https://pdp.example.com"+config.AuthZENEvaluationPath {
		t.Fatalf("the GUIDE's settings: %+v %q", cfg.Policy, warnings)
	}
	question := blockWith(t, codeBlocks(guideSection(t, "What the point is asked"), "http"), "POST "+config.AuthZENEvaluationPath)
	_, body, _ := strings.Cut(question, "\n\n")
	var sent struct {
		Subject  struct{ Type, ID string }
		Action   struct{ Name string }
		Resource struct{ Type, ID string }
		Context  map[string]any
	}
	if err := json.Unmarshal([]byte(body), &sent); err != nil {
		t.Fatalf("the example question is not JSON: %v", err)
	}
	if sent.Subject.Type != policy.SubjectUser || sent.Subject.ID != policy.SubjectHMAC([]byte("0123456789abcdef0123456789abcdef"), "ada@example.com") ||
		sent.Action.Name != policy.ActionConnect || sent.Resource.Type != policy.ResourceTarget || sent.Context["time"] == nil || sent.Context["port"] != float64(22) {
		t.Errorf("the example question: %+v", sent)
	}
}
