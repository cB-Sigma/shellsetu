package config

import (
	"strings"
	"testing"
)

// awsEnvironment is a complete sign-in and a complete AWS keychain, with `more` on top ("" removes a setting).
func awsEnvironment(more map[string]string) map[string]string {
	values := map[string]string{
		"OIDC_ISSUER": "https://login.example/tenant/v2.0", "OIDC_CLIENT_ID": "page",
		"KEYCHAIN_DRIVER": "aws", "KEYCHAIN_AWS_REGION": "eu-central-1", "KEYCHAIN_AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/shellsetu-keychain",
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

func TestKeychainAWS(t *testing.T) {
	cfg, warnings := Load(env(awsEnvironment(nil)))
	want := AWSKeychain{Region: "eu-central-1", RoleARN: "arn:aws:iam::123456789012:role/shellsetu-keychain", SecretPrefix: "shellsetu/kc/"}
	if cfg.Keychain.Driver != KeychainAWS || cfg.Keychain.AWS == nil || *cfg.Keychain.AWS != want || len(warnings) != 0 {
		t.Fatalf("keychain = %+v %+v, warnings = %q", cfg.Keychain, cfg.Keychain.AWS, warnings)
	}
	cfg, warnings = Load(env(awsEnvironment(map[string]string{
		"KEYCHAIN_AWS_SECRET_PREFIX": "teams/ops/kc-", "KEYCHAIN_AWS_KMS_KEY_ID": "alias/shellsetu",
		"KEYCHAIN_AWS_REGION": "us-gov-west-1", "KEYCHAIN_AWS_ROLE_ARN": "arn:aws-us-gov:iam::123456789012:role/path/kc",
	})))
	if cfg.Keychain.Driver != KeychainAWS || cfg.Keychain.AWS.SecretPrefix != "teams/ops/kc-" || cfg.Keychain.AWS.KMSKeyID != "alias/shellsetu" || len(warnings) != 0 {
		t.Fatalf("keychain = %+v %+v, warnings = %q", cfg.Keychain, cfg.Keychain.AWS, warnings)
	}
	for _, key := range []string{"arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab", "1234abcd-12ab-34cd-56ef-1234567890ab", "mrk-1234abcd12ab34cd56ef1234567890ab"} {
		if cfg, warnings := Load(env(awsEnvironment(map[string]string{"KEYCHAIN_AWS_KMS_KEY_ID": key}))); cfg.Keychain.Driver != KeychainAWS || len(warnings) != 0 {
			t.Errorf("KMS key %q: %+v %q", key, cfg.Keychain, warnings)
		}
	}
}

// TestKeychainAWSFailsClosed: anything missing or wrong turns the keychain off, with a warning that names it; it
// never falls back to the browser or to Vault.
func TestKeychainAWSFailsClosed(t *testing.T) {
	cases := map[string]map[string]string{
		"KEYCHAIN_AWS_REGION":        {"KEYCHAIN_AWS_REGION": ""},
		"eu-central-1a":              {"KEYCHAIN_AWS_REGION": "eu-central-1a"},
		"cn-north-1":                 {"KEYCHAIN_AWS_REGION": "cn-north-1"},
		"KEYCHAIN_AWS_ROLE_ARN":      {"KEYCHAIN_AWS_ROLE_ARN": ""},
		"role/a b":                   {"KEYCHAIN_AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/a b"},
		"user/":                      {"KEYCHAIN_AWS_ROLE_ARN": "arn:aws:iam::123456789012:user/kc"},
		"partition":                  {"KEYCHAIN_AWS_REGION": "us-gov-west-1"},
		"KEYCHAIN_AWS_SECRET_PREFIX": {"KEYCHAIN_AWS_SECRET_PREFIX": "kc/*"},
		"${":                         {"KEYCHAIN_AWS_SECRET_PREFIX": "kc/${aws:username}/"},
		"KEYCHAIN_AWS_KMS_KEY_ID":    {"KEYCHAIN_AWS_KMS_KEY_ID": "my key"},
		"OIDC_TOKEN_USE":             {"OIDC_TOKEN_USE": "access_token"},
		"needs sign-in":              {"OIDC_ISSUER": "", "OIDC_CLIENT_ID": ""},
	}
	for name, change := range cases {
		cfg, warnings := Load(env(awsEnvironment(change)))
		if cfg.Keychain.Driver != KeychainOff || cfg.Keychain.AWS != nil {
			t.Errorf("%s: keychain = %+v, want off", name, cfg.Keychain)
		}
		if !strings.Contains(strings.Join(warnings, "\n"), "offers no keychain") {
			t.Errorf("%s: warnings = %q", name, warnings)
		}
	}
}

// TestKeychainAWSOnlyWhenChosen: auto never picks AWS, and AWS settings without the driver are warned about and
// ignored; under auto they give no keychain rather than the browser's, with a warning that names them.
func TestKeychainAWSOnlyWhenChosen(t *testing.T) {
	for _, driver := range []string{"local", "vault", "off"} {
		cfg, warnings := Load(env(awsEnvironment(map[string]string{"KEYCHAIN_DRIVER": driver})))
		if cfg.Keychain.Driver == KeychainAWS || cfg.Keychain.AWS != nil {
			t.Errorf("%q: keychain = %+v", driver, cfg.Keychain)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "ignored") {
			t.Errorf("%q: warnings = %q", driver, warnings)
		}
	}
	for _, driver := range []string{"", "auto"} {
		cfg, warnings := Load(env(awsEnvironment(map[string]string{"KEYCHAIN_DRIVER": driver})))
		if cfg.Keychain.Driver != KeychainOff || cfg.Keychain.AWS != nil {
			t.Errorf("%q: keychain = %+v, want off, never the browser's", driver, cfg.Keychain)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "KEYCHAIN_AWS_REGION, KEYCHAIN_AWS_ROLE_ARN are set but KEYCHAIN_DRIVER is auto") {
			t.Errorf("%q: warnings = %q", driver, warnings)
		}
	}
}

// awsWithVault is a Vault deployment that chose the AWS keychain; `pairs` are set last.
func awsWithVault(pairs ...string) map[string]string {
	return withAll(complete(), append([]string{keyKeychainDriver, "aws", keyAWSRegion, "eu-central-1", keyAWSRoleARN, "arn:aws:iam::123456789012:role/kc"}, pairs...)...)
}

// TestResolvedDriverKeepsAWS: an explicit aws passes resolvedDriver unchanged, whatever of Vault is configured (it is
// never turned into vault, local or off by it), and an aws whose settings are not usable stays off: never Vault's
// keychain, never the browser's, even where auto would have chosen one of them.
func TestResolvedDriverKeepsAWS(t *testing.T) {
	invalidPrefix := "shellsetu/{{identity.entity.id}}"
	cases := []struct {
		name   string
		values map[string]string
		want   KeychainDriver
	}{
		{name: "sign-in only", values: awsEnvironment(nil), want: KeychainAWS},
		{name: "Vault with its keychain", values: awsWithVault(keyKeychainMount, "kv", keyKeychainPrefix, "people"), want: KeychainAWS},
		{name: "Vault without its keychain", values: awsWithVault(), want: KeychainAWS},
		{name: "Vault, invalid keychain prefix", values: awsWithVault(keyKeychainPrefix, invalidPrefix), want: KeychainAWS},
		{name: "keychain prefix without Vault", values: awsEnvironment(map[string]string{keyKeychainPrefix: "shellsetu"}), want: KeychainAWS},
		{name: "leftover VAULT_CA_CERT and VAULT_TOKEN without Vault", values: awsEnvironment(map[string]string{keyVaultCACert: "/etc/ca.pem", "VAULT_TOKEN": "x", "VAULT_NAMESPACE": "ns"}), want: KeychainAWS},
		{name: "Vault with its keychain, aws region missing", values: awsWithVault(keyKeychainMount, "kv", keyKeychainPrefix, "people", keyAWSRegion, ""), want: KeychainOff},
		{name: "Vault, aws needs id_token", values: awsWithVault(keyKeychainMount, "kv", keyKeychainPrefix, "people", keyTokenUse, "access_token"), want: KeychainOff},
		{name: "no sign-in, aws role missing", values: map[string]string{keyKeychainDriver: "aws", keyAWSRegion: "eu-central-1"}, want: KeychainOff},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, warnings := Load(env(tc.values))
			if cfg.Keychain.Driver != tc.want {
				t.Errorf("driver = %q, want %q (warnings %q)", cfg.Keychain.Driver, tc.want, warnings)
			}
			if (cfg.Keychain.AWS != nil) != (tc.want == KeychainAWS) {
				t.Errorf("AWS settings = %+v with driver %q", cfg.Keychain.AWS, cfg.Keychain.Driver)
			}
		})
	}
	// Called directly: aws is returned as it is, whatever Vault there is and whatever VAULT_* is left set (no "Vault was
	// meant" warning), even with broken sign-in settings (keychainDriver has already turned an unusable aws off).
	l := &loader{getenv: env(map[string]string{keyKeychainPrefix: "shellsetu", keyVaultCACert: "/etc/ca.pem", "VAULT_TOKEN": "x"})}
	for _, access := range []Access{{}, {Mode: AccessOn, Vault: &Vault{KeychainMount: "kv", KeychainPrefix: "people"}}, {Mode: AccessOn, Vault: &Vault{}}, {Mode: AccessBroken}} {
		if got := l.resolvedDriver(KeychainAWS, access); got != KeychainAWS || len(l.warnings) != 0 {
			t.Errorf("access %+v: %q, warnings %q", access, got, l.warnings)
		}
	}
}
