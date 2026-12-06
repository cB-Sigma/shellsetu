package config

import (
	"strings"
	"testing"
)

// TestKeychainDefaults: no environment at all is auto, which without Vault is the browser keychain, locking after 15
// minutes, without a word in the log.
func TestKeychainDefaults(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{}))
	if cfg.Keychain != (Keychain{Driver: KeychainLocal, AutoLockMinutes: 15}) || len(warnings) != 0 {
		t.Fatalf("keychain = %+v, warnings = %q", cfg.Keychain, warnings)
	}
}

func TestKeychainDriver(t *testing.T) {
	// Without Vault: auto is the browser's, vault is none.
	for value, want := range map[string]KeychainDriver{"auto": KeychainLocal, "vault": KeychainOff, "local": KeychainLocal, "off": KeychainOff, " local ": KeychainLocal} {
		cfg, warnings := Load(env(map[string]string{"KEYCHAIN_DRIVER": value}))
		if cfg.Keychain.Driver != want || len(warnings) != 0 {
			t.Errorf("%q: driver %q, want %q, warnings %q", value, cfg.Keychain.Driver, want, warnings)
		}
	}
	// Anything else fails closed: no keychain, and a warning that names the setting.
	for _, value := range []string{"Vault", "AWS", "local,vault", "on"} {
		cfg, warnings := Load(env(map[string]string{"KEYCHAIN_DRIVER": value}))
		if cfg.Keychain.Driver != KeychainOff || len(warnings) != 1 || !strings.Contains(warnings[0], "KEYCHAIN_DRIVER") {
			t.Errorf("%q: driver %q, warnings %q; want off with one warning", value, cfg.Keychain.Driver, warnings)
		}
	}
}

func TestKeychainAutoLock(t *testing.T) {
	for value, want := range map[string]int{"1": 1, "480": 480, "30": 30} {
		cfg, warnings := Load(env(map[string]string{"KEYCHAIN_AUTOLOCK_MIN": value}))
		if cfg.Keychain.AutoLockMinutes != want || len(warnings) != 0 {
			t.Errorf("%q: %d minutes, warnings %q", value, cfg.Keychain.AutoLockMinutes, warnings)
		}
	}
	for _, value := range []string{"0", "481", "-5", "ten", "1.5"} {
		cfg, warnings := Load(env(map[string]string{"KEYCHAIN_AUTOLOCK_MIN": value}))
		if cfg.Keychain.AutoLockMinutes != 15 || len(warnings) != 1 || !strings.Contains(warnings[0], "KEYCHAIN_AUTOLOCK_MIN") {
			t.Errorf("%q: %d minutes, warnings %q; want the default with one warning", value, cfg.Keychain.AutoLockMinutes, warnings)
		}
	}
}

// TestKeychainDriverMatrix: auto is decided by the relay, and the browser keychain is chosen by it only where nothing
// of Vault is configured. A Vault deployment whose keychain settings are invalid has no keychain at all (the reviewers'
// proof: VAULT_KEYCHAIN_PREFIX copied from a policy template used to send people to the browser keychain), and so does
// a Vault deployment whose sign-in is broken or that signs with step-ca.
func TestKeychainDriverMatrix(t *testing.T) {
	invalidPrefix := "shellsetu/{{identity.entity.id}}"
	cases := []struct {
		name   string
		values map[string]string
		want   KeychainDriver
		// warning, when set, must be among the warnings.
		warning string
	}{
		{name: "nothing configured", values: map[string]string{}, want: KeychainLocal},
		{name: "sign-in only", values: signInOnly(), want: KeychainLocal},
		{name: "sign-in and step-ca, no Vault", values: withStep(signInOnly()), want: KeychainLocal},
		{name: "Vault", values: complete(), want: KeychainVault},
		{name: "Vault with its keychain paths set", values: withAll(complete(), keyKeychainMount, "kv", keyKeychainPrefix, "people"), want: KeychainVault},
		{name: "Vault, step-ca signs", values: with(withStep(complete()), keyCertIssuer, IssuerStepCA), want: KeychainVault},
		{name: "Vault, invalid prefix", values: with(complete(), keyKeychainPrefix, invalidPrefix), want: KeychainOff, warning: keyKeychainPrefix},
		{name: "Vault, invalid mount", values: with(complete(), keyKeychainMount, "../secret"), want: KeychainOff, warning: keyKeychainMount},
		{name: "Vault, prefix too long", values: with(complete(), keyKeychainPrefix, strings.Repeat("a", 129)), want: KeychainOff, warning: keyKeychainPrefix},
		{name: "Vault, step-ca signs, invalid prefix", values: withAll(withStep(complete()), keyCertIssuer, IssuerStepCA, keyKeychainPrefix, invalidPrefix), want: KeychainOff, warning: keyKeychainPrefix},
		{name: "Vault, sign-in broken", values: without(complete(), "OIDC_CLIENT_ID"), want: KeychainOff},
		{name: "Vault, sign-in broken, invalid prefix", values: with(without(complete(), "OIDC_CLIENT_ID"), keyKeychainPrefix, invalidPrefix), want: KeychainOff},
		{name: "Vault address alone (broken)", values: map[string]string{"VAULT_ADDR": "https://vault.example"}, want: KeychainOff},
		{name: "sign-in broken, no Vault", values: without(signInOnly(), "OIDC_CLIENT_ID"), want: KeychainOff},
		{name: "CERT_ISSUER=vault without Vault (broken)", values: map[string]string{keyCertIssuer: IssuerVault}, want: KeychainOff},
		{name: "CERT_ISSUER=vault without Vault, sign-in on (broken)", values: with(signInOnly(), keyCertIssuer, IssuerVault), want: KeychainOff},
		{name: "Vault CA certificate without Vault", values: map[string]string{keyVaultCACert: "/etc/ssl/vault-ca.pem"}, want: KeychainOff, warning: keyVaultCACert},
		{name: "Vault CA certificate without Vault, sign-in on", values: with(signInOnly(), keyVaultCACert, "/etc/ssl/vault-ca.pem"), want: KeychainOff, warning: keyVaultCACert},
		{name: "Vault client's token without Vault, sign-in on", values: with(signInOnly(), "VAULT_TOKEN", "t"), want: KeychainOff, warning: "VAULT_TOKEN"},
		{name: "Vault client's namespace without Vault", values: map[string]string{"VAULT_NAMESPACE": "team"}, want: KeychainOff, warning: "VAULT_NAMESPACE"},
		{name: "Vault client's CA file without Vault", values: map[string]string{"VAULT_CACERT": "/etc/ssl/ca.pem"}, want: KeychainOff, warning: "VAULT_CACERT"},
		{name: "local, Vault CA certificate without Vault", values: map[string]string{keyKeychainDriver: "local", keyVaultCACert: "/etc/ssl/vault-ca.pem"}, want: KeychainLocal},
		{name: "keychain prefix without Vault", values: map[string]string{keyKeychainPrefix: "shellsetu"}, want: KeychainOff, warning: keyKeychainPrefix},
		{name: "keychain mount without Vault, sign-in on", values: with(signInOnly(), keyKeychainMount, "secret"), want: KeychainOff, warning: keyKeychainMount},
		{name: "vault, Vault with invalid prefix", values: withAll(complete(), keyKeychainDriver, "vault", keyKeychainPrefix, invalidPrefix), want: KeychainOff},
		{name: "vault without Vault", values: map[string]string{keyKeychainDriver: "vault"}, want: KeychainOff},
		{name: "local with Vault", values: with(complete(), keyKeychainDriver, "local"), want: KeychainLocal},
		{name: "local, keychain prefix without Vault", values: map[string]string{keyKeychainDriver: "local", keyKeychainPrefix: "shellsetu"}, want: KeychainLocal},
		{name: "off with Vault", values: with(complete(), keyKeychainDriver, "off"), want: KeychainOff},
		{name: "explicit auto, Vault, invalid prefix", values: withAll(complete(), keyKeychainDriver, "auto", keyKeychainPrefix, invalidPrefix), want: KeychainOff, warning: keyKeychainPrefix},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, warnings := Load(env(tc.values))
			if cfg.Keychain.Driver != tc.want {
				t.Errorf("driver = %q, want %q (warnings %q)", cfg.Keychain.Driver, tc.want, warnings)
			}
			if tc.warning != "" && !hasWarning(warnings, tc.warning) {
				t.Errorf("warnings %q do not name %s", warnings, tc.warning)
			}
		})
	}
}

// TestKeychainNeverAuto: whatever the settings, the page is told what it uses, never "auto".
func TestKeychainNeverAuto(t *testing.T) {
	for _, values := range []map[string]string{{}, complete(), signInOnly(), with(complete(), keyKeychainPrefix, "a b")} {
		if cfg, _ := Load(env(values)); cfg.Keychain.Driver == KeychainAuto {
			t.Errorf("%v: the page would be told auto", values)
		}
	}
}

// TestEveryVaultSettingMeansVault: each Vault setting the relay reads counts, alone, as "Vault was meant" for auto.
func TestEveryVaultSettingMeansVault(t *testing.T) {
	for _, key := range append(append([]string{}, vaultKeys...), keyKeychainMount, keyKeychainPrefix, keyVaultCACert) {
		if cfg, _ := Load(env(with(signInOnly(), key, "x"))); cfg.Keychain.Driver == KeychainLocal {
			t.Errorf("%s set: auto is the browser keychain", key)
		}
	}
}

// TestVaultKeysAllNamed: every Vault setting that is set is named in the one warning, not only the first.
func TestVaultKeysAllNamed(t *testing.T) {
	_, warnings := Load(env(map[string]string{keyKeychainMount: "secret", keyKeychainPrefix: "shellsetu", keyVaultCACert: "/etc/ssl/vault-ca.pem"}))
	want := keyKeychainMount + ", " + keyKeychainPrefix + ", " + keyVaultCACert + " are set but Vault is not (VAULT_ADDR)"
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], want) {
		t.Errorf("warnings = %q, want one starting %q", warnings, want)
	}
}

func hasWarning(warnings []string, key string) bool {
	for _, warning := range warnings {
		if strings.HasPrefix(warning, key) {
			return true
		}
	}
	return false
}
