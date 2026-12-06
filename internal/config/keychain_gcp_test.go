package config

import (
	"strings"
	"testing"
)

// gcpEnvironment is a complete sign-in and a complete GCP keychain, with `more` on top ("" removes a setting).
func gcpEnvironment(more map[string]string) map[string]string {
	values := map[string]string{
		"OIDC_ISSUER": "https://login.example/tenant/v2.0", "OIDC_CLIENT_ID": "page",
		"KEYCHAIN_DRIVER": "gcp", keyGCPProject: "shellsetu-prod", keyGCPPool: "shellsetu-people", keyGCPProvider: "entra",
	}
	for key, value := range more {
		if value == "" {
			delete(values, key)
		} else {
			values[key] = value
		}
	}
	return values
}

func TestKeychainGCP(t *testing.T) {
	cfg, warnings := Load(env(gcpEnvironment(nil)))
	want := GCPKeychain{Project: "shellsetu-prod", QuotaProject: "shellsetu-prod", Pool: "shellsetu-people", Provider: "entra", SecretPrefix: "shellsetu-kc-", SubjectClaim: "sub"}
	if cfg.Keychain.Driver != KeychainGCP || cfg.Keychain.GCP == nil || *cfg.Keychain.GCP != want || len(warnings) != 0 {
		t.Fatalf("keychain = %+v %+v, warnings = %q", cfg.Keychain, cfg.Keychain.GCP, warnings)
	}
	cfg, warnings = Load(env(gcpEnvironment(map[string]string{
		keyGCPQuotaProject: "123456789012", keyGCPLocation: "europe-west3", keyGCPSecretPrefix: "Team_kc-", keyGCPSubjectClaim: "oid",
	})))
	want = GCPKeychain{Project: "shellsetu-prod", QuotaProject: "123456789012", Pool: "shellsetu-people", Provider: "entra", Location: "europe-west3", SecretPrefix: "Team_kc-", SubjectClaim: "oid"}
	if cfg.Keychain.Driver != KeychainGCP || *cfg.Keychain.GCP != want || len(warnings) != 0 {
		t.Fatalf("keychain = %+v %+v, warnings = %q", cfg.Keychain, cfg.Keychain.GCP, warnings)
	}
	// "global" is the default location, told as none.
	if cfg, warnings := Load(env(gcpEnvironment(map[string]string{keyGCPLocation: "global", keyGCPQuotaProject: "billing-project"}))); cfg.Keychain.GCP == nil || cfg.Keychain.GCP.Location != "" || cfg.Keychain.GCP.QuotaProject != "billing-project" || len(warnings) != 0 {
		t.Errorf("global: %+v %q", cfg.Keychain.GCP, warnings)
	}
}

// TestKeychainGCPFailsClosed: anything missing or wrong turns the keychain off, with a warning that names it; it
// never falls back to the browser or to Vault.
func TestKeychainGCPFailsClosed(t *testing.T) {
	cases := map[string]map[string]string{
		"no project":         {keyGCPProject: ""},
		"project too short":  {keyGCPProject: "abc"},
		"project host":       {keyGCPProject: "evil.example"},
		"quota project":      {keyGCPQuotaProject: "Not A Project"},
		"no pool":            {keyGCPPool: ""},
		"reserved pool":      {keyGCPPool: "gcp-people"},
		"pool with slash":    {keyGCPPool: "people/x"},
		"no provider":        {keyGCPProvider: ""},
		"reserved provider":  {keyGCPProvider: "gcp-entra"},
		"location host":      {keyGCPLocation: "europe-west3.evil.example"},
		"location multi":     {keyGCPLocation: "eu"},
		"prefix slash":       {keyGCPSecretPrefix: "kc/"},
		"prefix digit":       {keyGCPSecretPrefix: "1kc"},
		"prefix long":        {keyGCPSecretPrefix: "k" + strings.Repeat("c", 64)},
		"claim with a dot":   {keyGCPSubjectClaim: "a.b"},
		"claim with a space": {keyGCPSubjectClaim: "o id"},
		"access token":       {"OIDC_TOKEN_USE": "access_token"},
		"no sign-in":         {"OIDC_ISSUER": "", "OIDC_CLIENT_ID": ""},
	}
	for name, change := range cases {
		cfg, warnings := Load(env(gcpEnvironment(change)))
		if cfg.Keychain.Driver != KeychainOff || cfg.Keychain.GCP != nil {
			t.Errorf("%s: keychain = %+v, want off", name, cfg.Keychain)
		}
		if !strings.Contains(strings.Join(warnings, "\n"), "offers no keychain") {
			t.Errorf("%s: warnings = %q", name, warnings)
		}
	}
}

// TestKeychainGCPOnlyWhenChosen: GCP settings with another driver named are warned about and ignored (under auto,
// TestKeychainGCPSettingsUnderAuto); an explicit gcp is not decided again by resolvedDriver, whatever of Vault is configured.
func TestKeychainGCPOnlyWhenChosen(t *testing.T) {
	for _, driver := range []string{"local", "vault", "off", "aws"} {
		cfg, warnings := Load(env(gcpEnvironment(map[string]string{"KEYCHAIN_DRIVER": driver})))
		if cfg.Keychain.Driver == KeychainGCP || cfg.Keychain.GCP != nil {
			t.Errorf("%q: keychain = %+v", driver, cfg.Keychain)
		}
		if !strings.Contains(strings.Join(warnings, "\n"), "the KEYCHAIN_GCP_* settings are ignored") {
			t.Errorf("%q: warnings = %q", driver, warnings)
		}
	}
	withVault := withAll(complete(), keyKeychainDriver, "gcp", keyGCPProject, "shellsetu-prod", keyGCPPool, "shellsetu-people", keyGCPProvider, "entra", keyKeychainMount, "kv", keyKeychainPrefix, "people")
	if cfg, warnings := Load(env(withVault)); cfg.Keychain.Driver != KeychainGCP || cfg.Keychain.GCP == nil {
		t.Errorf("with Vault: %+v %q", cfg.Keychain, warnings)
	}
	l := &loader{getenv: env(map[string]string{keyKeychainPrefix: "web-ssh"})}
	for _, access := range []Access{{}, {Mode: AccessOn, Vault: &Vault{KeychainMount: "kv", KeychainPrefix: "people"}}, {Mode: AccessBroken}} {
		if got := l.resolvedDriver(KeychainGCP, access); got != KeychainGCP || len(l.warnings) != 0 {
			t.Errorf("access %+v: %q, warnings %q", access, got, l.warnings)
		}
	}
}

// TestKeychainGCPSettingsUnderAuto: under auto, with nothing of Vault, GCP settings give no keychain rather than the
// browser's, with a warning naming them; with Vault configured, auto is Vault's keychain as it would be without them.
func TestKeychainGCPSettingsUnderAuto(t *testing.T) {
	for _, driver := range []string{"", "auto"} {
		// One warning, that the keychain is off; never also that the settings are ignored.
		cfg, warnings := Load(env(gcpEnvironment(map[string]string{"KEYCHAIN_DRIVER": driver, keyGCPPool: "", keyGCPProvider: ""})))
		if cfg.Keychain.Driver != KeychainOff || len(warnings) != 1 || !strings.Contains(warnings[0], "KEYCHAIN_GCP_PROJECT is set but KEYCHAIN_DRIVER is auto") {
			t.Errorf("%q: keychain = %+v, warnings = %q", driver, cfg.Keychain, warnings)
		}
	}
	cfg, warnings := Load(env(withAll(complete(), keyGCPProject, "shellsetu-prod", keyKeychainMount, "kv", keyKeychainPrefix, "people")))
	if cfg.Keychain.Driver != KeychainVault || !strings.Contains(strings.Join(warnings, "\n"), "the KEYCHAIN_GCP_* settings are ignored") {
		t.Errorf("auto with Vault: %+v, warnings = %q", cfg.Keychain, warnings)
	}
}

// TestKeychainDriverWithCloudSettings: what each driver makes of a cloud keychain's settings, and that the keychain
// turned off under auto is not also said to ignore them.
func TestKeychainDriverWithCloudSettings(t *testing.T) {
	const ignored = "settings are ignored"
	cases := []struct {
		name        string
		env         map[string]string
		want        KeychainDriver
		saysIgnored bool
	}{
		{"local and GCP", map[string]string{keyKeychainDriver: "local", keyGCPProject: "shellsetu-prod"}, KeychainLocal, true},
		{"local and AWS", map[string]string{keyKeychainDriver: "local", "KEYCHAIN_AWS_REGION": "eu-central-1"}, KeychainLocal, true},
		{"auto and AWS", map[string]string{"KEYCHAIN_AWS_REGION": "eu-central-1"}, KeychainOff, false},
		{"auto and GCP", map[string]string{keyGCPLocation: "global"}, KeychainOff, false},
		{"off and GCP", map[string]string{keyKeychainDriver: "off", keyGCPProject: "x"}, KeychainOff, true},
		{"vault without Vault, and GCP", map[string]string{keyKeychainDriver: "vault", keyGCPProject: "x"}, KeychainOff, true},
		{"auto and nothing", map[string]string{}, KeychainLocal, false},
	}
	for _, c := range cases {
		cfg, warnings := Load(env(c.env))
		text := strings.Join(warnings, "\n")
		if cfg.Keychain.Driver != c.want || strings.Contains(text, ignored) != c.saysIgnored {
			t.Errorf("%s: %q, warnings %q", c.name, cfg.Keychain.Driver, warnings)
		}
	}
}
