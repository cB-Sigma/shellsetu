package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// policySecretFile writes contents to an owner-only file (or one of mode) and answers its path.
func policySecretFile(t *testing.T, contents string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// policyEnv is sign-in with an AuthZEN decision point and a good subject key, plus extra (an empty value removes a
// setting).
func policyEnv(t *testing.T, extra map[string]string) func(string) string {
	t.Helper()
	settings := map[string]string{keyPolicyPoint: "authzen:https://pdp.example.com/",
		keyPolicySubjectKey: "file:" + policySecretFile(t, strings.Repeat("k", MinPolicySubjectKey)+"\n", 0o600)}
	for k, v := range extra {
		settings[k] = v
	}
	return cliEnv(settings)
}

func TestThePolicyIsOffUnlessAsked(t *testing.T) {
	cfg, warnings := Load(cliEnv(nil))
	if cfg.Policy != nil || len(warnings) != 0 {
		t.Errorf("%+v %q", cfg.Policy, warnings)
	}
	cfg, warnings = Load(cliEnv(map[string]string{keyPolicyTimeout: "1s"}))
	if cfg.Policy != nil || !strings.Contains(strings.Join(warnings, "\n"), "they do nothing") {
		t.Errorf("POLICY_* alone: %+v %q", cfg.Policy, warnings)
	}
}

func TestThePolicySettingsAreRead(t *testing.T) {
	cfg, warnings := Load(policyEnv(t, nil))
	p := cfg.Policy
	if p == nil || len(warnings) != 0 {
		t.Fatalf("%+v %q", p, warnings)
	}
	if p.Protocol != PolicyAuthZEN || p.URL != "https://pdp.example.com"+AuthZENEvaluationPath || p.Timeout != DefaultPolicyTimeout ||
		p.CacheTTL != DefaultPolicyCacheTTL || string(p.SubjectKey) != strings.Repeat("k", MinPolicySubjectKey) || p.Token != "" || p.PlainSubjects {
		t.Errorf("%+v", p)
	}
	token := policySecretFile(t, " pdp-token \n", 0o400)
	cfg, warnings = Load(policyEnv(t, map[string]string{keyPolicyPoint: "opa:https://opa.example.com/v1/data/shellsetu/allow", keyPolicyTimeout: "10s",
		keyPolicyCacheTTL: "0", keyPolicyTokenFile: token}))
	if p := cfg.Policy; p == nil || len(warnings) != 0 || p.Protocol != PolicyOPA || p.URL != "https://opa.example.com/v1/data/shellsetu/allow" ||
		p.Timeout != 10*time.Second || p.CacheTTL != 0 || p.Token != "pdp-token" {
		t.Errorf("opa: %+v %q", p, warnings)
	}
	cfg, warnings = Load(policyEnv(t, map[string]string{keyPolicyPoint: "authzen:http://localhost:8181", keyPolicySubjectKey: "", keyPolicySubject: "plain",
		keyPolicySubjectEmails: "on"}))
	if p := cfg.Policy; p == nil || len(warnings) != 0 || !p.PlainSubjects || !p.PlainEmails || p.SubjectKey != nil || p.URL != "http://localhost:8181"+AuthZENEvaluationPath {
		t.Errorf("plain on loopback: %+v %q", p, warnings)
	}
}

func TestBadPolicySettingsFailClosed(t *testing.T) {
	short := policySecretFile(t, strings.Repeat("k", MinPolicySubjectKey-1), 0o600)
	shared := policySecretFile(t, strings.Repeat("k", MinPolicySubjectKey), 0o640)
	cases := map[string]struct {
		extra map[string]string
		want  string
	}{
		"another protocol":        {map[string]string{keyPolicyPoint: "xacml:https://pdp.example.com"}, "is not authzen:"},
		"no protocol":             {map[string]string{keyPolicyPoint: "https://pdp.example.com"}, "is not authzen:"},
		"http":                    {map[string]string{keyPolicyPoint: "authzen:http://pdp.example.com"}, "is not an https URL"},
		"a query":                 {map[string]string{keyPolicyPoint: "opa:https://opa.example.com/v1/data/x?pretty=true"}, "is not an https URL"},
		"opa without its path":    {map[string]string{keyPolicyPoint: "opa:https://opa.example.com/allow"}, "is not OPA's Data API"},
		"opa's whole data":        {map[string]string{keyPolicyPoint: "opa:https://opa.example.com/v1/data/"}, "is not OPA's Data API"},
		"a timeout too long":      {map[string]string{keyPolicyTimeout: "11s"}, "POLICY_TIMEOUT"},
		"a cache too long":        {map[string]string{keyPolicyCacheTTL: "61s"}, "POLICY_CACHE_TTL"},
		"no subject key":          {map[string]string{keyPolicySubjectKey: ""}, "POLICY_SUBJECT_KEY is not set"},
		"a key service":           {map[string]string{keyPolicySubjectKey: "awskms:arn:aws:kms:eu-west-1:123456789012:key/x"}, "is not file:<path>"},
		"a short key":             {map[string]string{keyPolicySubjectKey: "file:" + short}, "less than 32 bytes"},
		"a key others can read":   {map[string]string{keyPolicySubjectKey: "file:" + shared}, "make it 0400 or 0600"},
		"a token others can read": {map[string]string{keyPolicyTokenFile: shared}, "make it 0400 or 0600"},
		"an empty token":          {map[string]string{keyPolicyTokenFile: policySecretFile(t, "\n", 0o600)}, "less than 1 bytes"},
		"a missing token":         {map[string]string{keyPolicyTokenFile: "/nonexistent/token"}, "cannot be read"},
		"another subject":         {map[string]string{keyPolicySubject: "email"}, "is not hmac or plain"},
		"e-mails of another word": {map[string]string{keyPolicySubject: "plain", keyPolicySubjectEmails: "yes"}, "is not on or off"},
		"no sign-in":              {map[string]string{testIssuer: ""}, "needs sign-in"},
		"the evaluation endpoint": {map[string]string{keyPolicyPoint: "authzen:https://pdp.example.com/access/v1/evaluation"}, "names the evaluation endpoint"},
		"the endpoint, with /":    {map[string]string{keyPolicyPoint: "authzen:https://pdp.example.com/tenant/access/v1/evaluation/"}, "names the evaluation endpoint"},
		"a short key and a line":  {map[string]string{keyPolicySubjectKey: "file:" + policySecretFile(t, strings.Repeat("k", MinPolicySubjectKey-1)+"\n", 0o600)}, "less than 32 bytes"},
	}
	for name, c := range cases {
		cfg, warnings := Load(policyEnv(t, c.extra))
		joined := strings.Join(warnings, "\n")
		if p := cfg.Policy; p == nil || !p.Broken || len(p.Problems) == 0 || p.SubjectKey != nil || p.Token != "" ||
			!strings.Contains(joined, c.want) || !strings.Contains(joined, policyBroken) {
			t.Errorf("%s: %+v %q", name, cfg.Policy, warnings)
		}
	}
}

func TestPolicySettingsThatDoNothingAreWarnedAbout(t *testing.T) {
	cfg, warnings := Load(policyEnv(t, map[string]string{keyPolicySubjectEmails: "on"}))
	if cfg.Policy == nil || cfg.Policy.PlainEmails || !strings.Contains(strings.Join(warnings, "\n"), "HMACs are sent") {
		t.Errorf("e-mails with HMACs: %+v %q", cfg.Policy, warnings)
	}
	cfg, warnings = Load(policyEnv(t, map[string]string{keyPolicySubject: "plain"}))
	if cfg.Policy == nil || cfg.Policy.SubjectKey != nil || !strings.Contains(strings.Join(warnings, "\n"), "does nothing with POLICY_SUBJECT=plain") {
		t.Errorf("a key with plain: %+v %q", cfg.Policy, warnings)
	}
}

func TestTheSubjectKeyIsTheFilesBytes(t *testing.T) {
	binary := string([]byte{0, 1, 2, 0xff, 0xfe, ' ', '\t'}) + strings.Repeat("b", MinPolicySubjectKey)
	for contents, want := range map[string]string{
		strings.Repeat("k", MinPolicySubjectKey) + "\n":         strings.Repeat("k", MinPolicySubjectKey),
		strings.Repeat("k", MinPolicySubjectKey) + "\r\n":       strings.Repeat("k", MinPolicySubjectKey),
		strings.Repeat("k", MinPolicySubjectKey) + "\n\n":       strings.Repeat("k", MinPolicySubjectKey) + "\n",
		"  " + strings.Repeat("k", MinPolicySubjectKey) + " \t": "  " + strings.Repeat("k", MinPolicySubjectKey) + " \t",
		binary:        binary,
		binary + "\n": binary,
	} {
		cfg, warnings := Load(policyEnv(t, map[string]string{keyPolicySubjectKey: "file:" + policySecretFile(t, contents, 0o400)}))
		if cfg.Policy == nil || cfg.Policy.Broken || string(cfg.Policy.SubjectKey) != want {
			t.Errorf("%q: %q %q", contents, cfg.Policy.SubjectKey, warnings)
		}
	}
}
