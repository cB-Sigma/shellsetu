package config

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// complete is every sign-in setting a production deployment sets.
func complete() map[string]string {
	return map[string]string{
		"OIDC_ISSUER":              "https://login.example/tenant/v2.0",
		"OIDC_CLIENT_ID":           "page-client",
		"VAULT_ADDR":               "https://vault.example",
		"VAULT_JWT_ROLE":           "ssh-administrator",
		"VAULT_SSH_SIGN_PATH":      "ssh/sign/administrator-access",
		"ACCESS_API_URL":           "https://api.access.example/",
		"ACCESS_API_SCOPE":         "access-client/.default",
		"ACCESS_API_CLIENT_ID":     "relay-client",
		"ACCESS_API_CLIENT_SECRET": "s3cr3t-value",
	}
}

func without(values map[string]string, keys ...string) map[string]string {
	for _, key := range keys {
		delete(values, key)
	}
	return values
}

func TestAccessIsOffWithNoSettings(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"SSH_TARGETS": "a=10.0.0.1", "RELAY_INSTANCE": "relay-1", "TRUSTED_PROXIES": "10.0.0.0/8"}))
	if cfg.Access.Mode != AccessOff || cfg.Access.Vault != nil || cfg.Access.AccessService != nil || len(warnings) != 0 {
		t.Errorf("mode = %v, warnings = %q; want sign-in off without a word", cfg.Access.Mode, warnings)
	}
	if cfg.Access.RelayInstance != "relay-1" || len(cfg.Access.TrustedProxies) != 1 {
		t.Errorf("instance = %q, proxies = %v", cfg.Access.RelayInstance, cfg.Access.TrustedProxies)
	}
}

func TestAccessCompleteSettings(t *testing.T) {
	cfg, warnings := Load(env(complete()))
	access := cfg.Access
	if access.Mode != AccessOn || len(warnings) != 0 {
		t.Fatalf("mode = %v, warnings = %q; want on", access.Mode, warnings)
	}
	wantSignIn := SignIn{
		Issuer: "https://login.example/tenant/v2.0", ClientID: "page-client", Audience: "page-client",
		Scopes: "openid profile offline_access", TokenUse: "id_token", UserClaim: "preferred_username",
	}
	if access.SignIn != wantSignIn {
		t.Errorf("sign-in = %+v, want %+v", access.SignIn, wantSignIn)
	}
	wantVault := Vault{
		Addr: "https://vault.example", JWTMount: "jwt", JWTRole: "ssh-administrator", SSHSignPath: "ssh/sign/administrator-access",
		// Where a keychain would be: the defaults, as neither setting is set.
		KeychainMount: "secret", KeychainPrefix: "shellsetu",
	}
	if access.Vault == nil || *access.Vault != wantVault {
		t.Errorf("vault = %+v, want %+v", access.Vault, wantVault)
	}
	accessService := access.AccessService
	if accessService == nil || accessService.APIURL != "https://api.access.example" || accessService.Scope != "access-client/.default" || accessService.ClientID != "relay-client" ||
		accessService.TokenURL != "" || accessService.ClientSecret.Reveal() != "s3cr3t-value" {
		t.Errorf("access service = %+v", accessService)
	}
}

func TestAccessOptionalSettings(t *testing.T) {
	values := complete()
	for key, value := range map[string]string{
		"OIDC_AUDIENCE": "api://page-client", "OIDC_SCOPES": "openid email", "OIDC_TOKEN_USE": "access_token", "OIDC_USER_CLAIM": "upn",
		"VAULT_JWT_MOUNT": "/entra/", "VAULT_SSH_PRINCIPALS": "root,deploy", "ACCESS_API_TOKEN_URL": "https://login.example/tenant/oauth2/v2.0/token",
	} {
		values[key] = value
	}
	cfg, warnings := Load(env(values))
	access := cfg.Access
	if access.Mode != AccessOn || len(warnings) != 0 {
		t.Fatalf("mode = %v, warnings = %q", access.Mode, warnings)
	}
	if access.SignIn.Audience != "api://page-client" || access.SignIn.Scopes != "openid email" || access.SignIn.TokenUse != "access_token" || access.SignIn.UserClaim != "upn" {
		t.Errorf("sign-in = %+v", access.SignIn)
	}
	if access.Vault.JWTMount != "entra" || access.Vault.Principals != "root,deploy" {
		t.Errorf("vault = %+v", access.Vault)
	}
	if access.AccessService.TokenURL != "https://login.example/tenant/oauth2/v2.0/token" {
		t.Errorf("token URL = %q", access.AccessService.TokenURL)
	}
}

func TestAccessPartsAreOptional(t *testing.T) {
	signInOnly := map[string]string{"OIDC_ISSUER": "https://login.example", "OIDC_CLIENT_ID": "page"}
	cfg, warnings := Load(env(signInOnly))
	if cfg.Access.Mode != AccessOn || cfg.Access.Vault != nil || cfg.Access.AccessService != nil || len(warnings) != 0 {
		t.Errorf("sign-in alone: mode = %v, vault = %v, access service = %v, warnings = %q", cfg.Access.Mode, cfg.Access.Vault, cfg.Access.AccessService, warnings)
	}
	local := map[string]string{"OIDC_ISSUER": "http://127.0.0.1:9000", "OIDC_CLIENT_ID": "page"}
	if cfg, _ := Load(env(local)); cfg.Access.Mode != AccessOn {
		t.Errorf("an http issuer on 127.0.0.1 is for development and must be accepted")
	}
}

func TestAccessHalfSetFailsClosed(t *testing.T) {
	cases := map[string]map[string]string{
		"OIDC_ISSUER is not set":              without(complete(), "OIDC_ISSUER"),
		"OIDC_CLIENT_ID is not set":           without(complete(), "OIDC_CLIENT_ID"),
		"VAULT_ADDR is not set":               without(complete(), "VAULT_ADDR"),
		"VAULT_JWT_ROLE is not set":           without(complete(), "VAULT_JWT_ROLE"),
		"VAULT_SSH_SIGN_PATH is not set":      without(complete(), "VAULT_SSH_SIGN_PATH"),
		"ACCESS_API_URL is not set":           without(complete(), "ACCESS_API_URL"),
		"ACCESS_API_SCOPE is not set":         without(complete(), "ACCESS_API_SCOPE"),
		"ACCESS_API_CLIENT_ID is not set":     without(complete(), "ACCESS_API_CLIENT_ID"),
		"ACCESS_API_CLIENT_SECRET is not set": without(complete(), "ACCESS_API_CLIENT_SECRET"),
		// Vault or the access service without the sign-in they depend on.
		"OIDC_ISSUER is not set (vault alone)":          {"VAULT_ADDR": "https://vault.example", "VAULT_JWT_ROLE": "r", "VAULT_SSH_SIGN_PATH": "ssh/sign/r"},
		"OIDC_ISSUER is not set (access service alone)": {"ACCESS_API_CLIENT_SECRET": "x"},
	}
	for want, values := range cases {
		cfg, warnings := Load(env(values))
		want, _, _ = strings.Cut(want, " (")
		if cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(warnings, "\n"), want) {
			t.Errorf("want broken with %q; got mode %v, warnings %q", want, cfg.Access.Mode, warnings)
		}
		if len(cfg.Access.Problems) == 0 || len(warnings) != len(cfg.Access.Problems) {
			t.Errorf("%s: problems = %q, warnings = %q; want one warning per problem", want, cfg.Access.Problems, warnings)
		}
	}
}

func TestAccessInvalidValuesFailClosed(t *testing.T) {
	for key, value := range map[string]string{
		"OIDC_ISSUER":          "http://login.example",
		"OIDC_SCOPES":          "profile email",
		"OIDC_TOKEN_USE":       "refresh_token",
		"OIDC_USER_CLAIM":      "preferred username",
		"VAULT_ADDR":           "vault.example",
		"VAULT_JWT_MOUNT":      "auth/../sys",
		"VAULT_SSH_SIGN_PATH":  "ssh/sign/role?x=1",
		"VAULT_SSH_PRINCIPALS": "root, deploy",
		"ACCESS_API_URL":       "https://user:pw@api.example",
		"ACCESS_API_TOKEN_URL": "https://login.example/token?x=1",
	} {
		values := complete()
		values[key] = value
		cfg, warnings := Load(env(values))
		if cfg.Access.Mode != AccessBroken || len(warnings) != 1 || !strings.Contains(warnings[0], key) {
			t.Errorf("%s=%q: mode = %v, warnings = %q; want broken with one warning naming it", key, value, cfg.Access.Mode, warnings)
		}
	}
}

func TestTheSecretIsNeverPrinted(t *testing.T) {
	values := without(complete(), "OIDC_ISSUER")
	cfg, warnings := Load(env(values))
	printed := fmt.Sprintf("%v %+v %#v %s %q", cfg, cfg.Access.AccessService, cfg.Access.AccessService.ClientSecret, cfg.Access.AccessService.ClientSecret, warnings)
	text, _ := cfg.Access.AccessService.ClientSecret.MarshalText()
	if strings.Contains(printed, "s3cr3t-value") || strings.Contains(string(text), "s3cr3t-value") {
		t.Errorf("the client secret was printed: %s", printed)
	}
	if !cfg.Access.AccessService.ClientSecret.IsSet() || NewSecret("").IsSet() {
		t.Error("IsSet is wrong")
	}
}

func TestTrustedProxies(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"TRUSTED_PROXIES": " 10.42.0.0/16, 192.168.1.7 ,fd00::/16, traefik, 300.1.1.1/8"}))
	want := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("192.168.1.7/32"), netip.MustParsePrefix("fd00::/16")}
	if len(cfg.Access.TrustedProxies) != len(want) || len(warnings) != 2 {
		t.Fatalf("proxies = %v, warnings = %q; want %v and two warnings", cfg.Access.TrustedProxies, warnings, want)
	}
	for i, prefix := range want {
		if cfg.Access.TrustedProxies[i] != prefix {
			t.Errorf("proxy %d = %v, want %v", i, cfg.Access.TrustedProxies[i], prefix)
		}
	}
}

func TestRelayInstance(t *testing.T) {
	if cfg, warnings := Load(env(map[string]string{"RELAY_INSTANCE": "not valid!"})); cfg.Access.RelayInstance == "not valid!" || cfg.Access.RelayInstance == "" || len(warnings) != 1 {
		t.Errorf("instance = %q, warnings = %q; want the host name and a warning", cfg.Access.RelayInstance, warnings)
	}
	if cfg, _ := Load(env(nil)); !instanceName.MatchString(cfg.Access.RelayInstance) {
		t.Errorf("default instance %q is not a name the access service accepts", cfg.Access.RelayInstance)
	}
}

func TestAVeryWideTrustedNetworkIsWarnedAbout(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"TRUSTED_PROXIES": "0.0.0.0/0, ::/0, 64.0.0.0/2, 10.0.0.0/8, fd00::/16, 2000::/3"}))
	if len(cfg.Access.TrustedProxies) != 6 {
		t.Fatalf("proxies = %v; a wide network is still what was asked for", cfg.Access.TrustedProxies)
	}
	if len(warnings) != 4 {
		t.Fatalf("warnings = %q; want one each for 0.0.0.0/0, ::/0, 64.0.0.0/2 and 2000::/3", warnings)
	}
	for _, warning := range warnings {
		if !strings.Contains(warning, "very large network") {
			t.Errorf("warning = %q", warning)
		}
	}
}

func TestKeychainSettings(t *testing.T) {
	values := complete()
	values["VAULT_KEYCHAIN_MOUNT"] = "kv/people"
	values["VAULT_KEYCHAIN_PREFIX"] = "apps/shellsetu_1.x"
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 {
		t.Fatalf("mode = %v, warnings = %q", cfg.Access.Mode, warnings)
	}
	if vault := cfg.Access.Vault; vault.KeychainMount != "kv/people" || vault.KeychainPrefix != "apps/shellsetu_1.x" {
		t.Errorf("keychain = %q / %q", vault.KeychainMount, vault.KeychainPrefix)
	}
}

// An invalid keychain path never becomes some other path, and never stops the sign-in: the page just has no keychain.
func TestKeychainSettingsInvalid(t *testing.T) {
	for _, c := range []struct{ key, value string }{
		{"VAULT_KEYCHAIN_MOUNT", "/secret"},
		{"VAULT_KEYCHAIN_MOUNT", "secret/"},
		{"VAULT_KEYCHAIN_MOUNT", "a//b"},
		{"VAULT_KEYCHAIN_MOUNT", "../sys"},
		{"VAULT_KEYCHAIN_MOUNT", "a/../b"},
		{"VAULT_KEYCHAIN_MOUNT", "secret?list=true"},
		{"VAULT_KEYCHAIN_MOUNT", "sec ret"},
		{"VAULT_KEYCHAIN_PREFIX", "shellsetu/{{identity.entity.id}}"},
		{"VAULT_KEYCHAIN_PREFIX", "web%2fssh"},
		{"VAULT_KEYCHAIN_PREFIX", "shellsetu#x"},
		{"VAULT_KEYCHAIN_PREFIX", "*"},
		{"VAULT_KEYCHAIN_PREFIX", strings.Repeat("a", 129)},
	} {
		values := complete()
		values[c.key] = c.value
		cfg, warnings := Load(env(values))
		if cfg.Access.Mode != AccessOn || cfg.Access.Vault == nil {
			t.Errorf("%s=%q: mode = %v; sign-in must keep working", c.key, c.value, cfg.Access.Mode)
			continue
		}
		if cfg.Access.Vault.KeychainMount != "" || cfg.Access.Vault.KeychainPrefix != "" {
			t.Errorf("%s=%q: keychain = %q / %q, want none", c.key, c.value, cfg.Access.Vault.KeychainMount, cfg.Access.Vault.KeychainPrefix)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], c.key) || !strings.Contains(warnings[0], "no keychain") {
			t.Errorf("%s=%q: warnings = %q", c.key, c.value, warnings)
		}
	}
}

// The keychain settings are not switches: alone they neither turn sign-in on nor break anything. They are still a sign
// that a Vault keychain was meant, so auto does not fall back to the browser keychain: no keychain, and one warning.
func TestKeychainSettingsAloneChangeNothing(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"VAULT_KEYCHAIN_MOUNT": "secret", "VAULT_KEYCHAIN_PREFIX": "///"}))
	if cfg.Access.Mode != AccessOff || cfg.Access.Vault != nil {
		t.Errorf("mode = %v, vault = %v", cfg.Access.Mode, cfg.Access.Vault)
	}
	if cfg.Keychain.Driver != KeychainOff || len(warnings) != 1 || !strings.HasPrefix(warnings[0], "VAULT_KEYCHAIN_MOUNT") {
		t.Errorf("keychain = %q, warnings = %q; want off with one warning", cfg.Keychain.Driver, warnings)
	}
}
