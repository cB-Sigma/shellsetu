package config

import (
	"fmt"
	"strings"
	"testing"
)

// The access service's settings.
const (
	newURL      = "ACCESS_API_URL"
	newTokenURL = "ACCESS_API_TOKEN_URL"
	newScope    = "ACCESS_API_SCOPE"
	newClientID = "ACCESS_API_CLIENT_ID"
	newSecret   = "ACCESS_API_CLIENT_SECRET"
	newToken    = "ACCESS_API_TOKEN"

	serviceURL    = "https://access.example.com"
	issuerToken   = "https://login.example.com/oauth2/token"
	staticValue   = "st4tic-token-value"
	relayPassword = "s3cr3t-value"
	isNotSet      = " is not set"
	pageClient    = "page-client"
	holdsToken    = "the warning holds the token: %s"
)

// settings are the client-credentials settings, each with a valid value.
var settings = []struct{ key, value string }{
	{newURL, serviceURL},
	{newTokenURL, issuerToken},
	{newScope, "service/.default"},
	{newClientID, "relay-client"},
	{newSecret, relayPassword},
}

// signedInWith is the sign-in a deployment needs for an access service, plus the given settings.
func signedInWith(settings map[string]string) map[string]string {
	values := map[string]string{"OIDC_ISSUER": "https://login.example.com/v2.0", "OIDC_CLIENT_ID": pageClient}
	for key, value := range settings {
		values[key] = value
	}
	return values
}

// clientCredentials is a complete access service with client credentials.
func clientCredentials() map[string]string {
	values := map[string]string{}
	for _, setting := range settings {
		values[setting.key] = setting.value
	}
	return signedInWith(values)
}

// wantClientCredentials fails unless the settings are on, without a warning, with the service settings describes.
func wantClientCredentials(t *testing.T, name string, values map[string]string) {
	t.Helper()
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || cfg.Access.AccessService == nil {
		t.Errorf("%s: mode = %v, warnings = %q; want on", name, cfg.Access.Mode, warnings)
		return
	}
	got := *cfg.Access.AccessService
	want := AccessService{APIURL: serviceURL, TokenURL: issuerToken, Scope: "service/.default", ClientID: "relay-client", ClientSecret: NewSecret(relayPassword)}
	if got != want {
		t.Errorf("%s: service = %+v (secret set: %v), want %+v", name, got, got.ClientSecret.IsSet(), want)
	}
}

// wantBroken fails unless the settings are refused with exactly one problem that holds every one of mentions, and
// returns that problem.
func wantBroken(t *testing.T, name string, values map[string]string, mentions ...string) string {
	t.Helper()
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessBroken || len(warnings) != 1 || len(cfg.Access.Problems) != 1 {
		t.Errorf("%s: mode = %v, warnings = %q; want broken with one warning", name, cfg.Access.Mode, warnings)
		return ""
	}
	for _, mention := range mentions {
		if !strings.Contains(warnings[0], mention) {
			t.Errorf("%s: the warning does not say %q: %s", name, mention, warnings[0])
		}
	}
	return warnings[0]
}

func TestAccessServiceWithClientCredentials(t *testing.T) {
	wantClientCredentials(t, "client credentials", clientCredentials())
}

func TestAMissingSettingIsNamed(t *testing.T) {
	for _, setting := range settings {
		if setting.key == newTokenURL {
			continue
		}
		values := clientCredentials()
		delete(values, setting.key)
		wantBroken(t, setting.key, values, setting.key+isNotSet)
	}
}

func TestAnInvalidValueIsNamed(t *testing.T) {
	for _, c := range []struct{ key, value string }{
		{newURL, "http://access.example.com"},
		{newURL, "https://access.example.com/?tenant=1"},
		{newTokenURL, "login.example.com/token"},
	} {
		values := clientCredentials()
		values[c.key] = c.value
		wantBroken(t, c.key+"="+c.value, values, c.key+"=")
	}
}

func TestStaticTokenAlone(t *testing.T) {
	for _, address := range []string{serviceURL + "/", "http://127.0.0.1:9000", "http://localhost:9000"} {
		cfg, warnings := Load(env(signedInWith(map[string]string{newURL: address, newToken: " " + staticValue + "\n"})))
		service := cfg.Access.AccessService
		if cfg.Access.Mode != AccessOn || len(warnings) != 0 || service == nil {
			t.Fatalf("%s=%s: mode = %v, warnings = %q; want on", newURL, address, cfg.Access.Mode, warnings)
		}
		want := AccessService{APIURL: strings.TrimRight(address, "/"), Token: NewSecret(staticValue)}
		if *service != want {
			t.Errorf("%s=%s: service = %+v (token set: %v)", newURL, address, *service, service.Token.IsSet())
		}
		if printed := fmt.Sprintf("%v %+v %#v %s", cfg, service, service.Token, service.Token); strings.Contains(printed, staticValue) {
			t.Errorf("the static token was printed: %s", printed)
		}
	}
}

func TestStaticTokenWithAClientCredentialsSettingFailsClosed(t *testing.T) {
	for _, setting := range settings[1:] {
		values := signedInWith(map[string]string{newURL: serviceURL, newToken: staticValue, setting.key: setting.value})
		warning := wantBroken(t, newToken+" with "+setting.key, values, newToken, setting.key, "not both")
		if strings.Contains(warning, staticValue) {
			t.Errorf(holdsToken, warning)
		}
	}
}

// A production deployment that gains a token keeps refusing until the client credentials are taken out: one problem
// for each of them, never a silent choice between the two.
func TestStaticTokenBesideACompleteConfigurationFailsClosed(t *testing.T) {
	values := complete()
	values[newToken] = staticValue
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessBroken || len(warnings) != 3 {
		t.Fatalf("mode = %v, warnings = %q; want broken, for the scope, the client ID and the secret", cfg.Access.Mode, warnings)
	}
	for _, key := range []string{newScope, newClientID, newSecret} {
		if !strings.Contains(strings.Join(warnings, "\n"), newToken+" and "+key) {
			t.Errorf("no warning names %s: %q", key, warnings)
		}
	}
}

func TestStaticTokenNeedsTheServiceURL(t *testing.T) {
	wantBroken(t, "token without a URL", signedInWith(map[string]string{newToken: staticValue}), newURL+isNotSet)
	wantBroken(t, "token without sign-in", map[string]string{"OIDC_CLIENT_ID": pageClient, newURL: serviceURL, newToken: staticValue}, "OIDC_ISSUER"+isNotSet)
	// Plain http would show the token to the network: refused like every service URL, except on this machine.
	wantBroken(t, "token over http", signedInWith(map[string]string{newURL: "http://access.example.com", newToken: staticValue}), newURL+"=")
}

func TestAStaticTokenAHeaderCannotCarryFailsClosed(t *testing.T) {
	for _, token := range []string{"two words", "line\nbreak", "café", strings.Repeat("a", 4097)} {
		values := signedInWith(map[string]string{newURL: serviceURL, newToken: token})
		warning := wantBroken(t, "an unusable token", values, newToken)
		if strings.Contains(warning, token) {
			t.Errorf(holdsToken, warning)
		}
	}
}

func TestAnEmptyStaticTokenIsUnset(t *testing.T) {
	for _, empty := range []string{"", " ", "\t\n"} {
		// Alone it switches nothing on.
		cfg, warnings := Load(env(map[string]string{newToken: empty}))
		if cfg.Access.Mode != AccessOff || len(warnings) != 0 {
			t.Errorf("%q alone: mode = %v, warnings = %q; want off", empty, cfg.Access.Mode, warnings)
		}
		// Beside sign-in there is no access service.
		cfg, warnings = Load(env(signedInWith(map[string]string{newToken: empty})))
		if cfg.Access.Mode != AccessOn || cfg.Access.AccessService != nil || len(warnings) != 0 {
			t.Errorf("%q with sign-in: mode = %v, service = %v, warnings = %q", empty, cfg.Access.Mode, cfg.Access.AccessService, warnings)
		}
		// Beside client credentials it conflicts with nothing.
		values := clientCredentials()
		values[newToken] = empty
		wantClientCredentials(t, "an empty token beside client credentials", values)
	}
}
