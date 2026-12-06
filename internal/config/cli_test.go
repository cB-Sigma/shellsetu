package config

import (
	"strings"
	"testing"
)

const (
	testCLIClient  = "cli-client"
	testPageClient = "page-client"
	testPublicHost = "PUBLIC_HOST"
	testIssuer     = "OIDC_ISSUER"
	testOrigin     = "https://ssh.example.com"
	entraIssuer    = "https://login.microsoftonline.com/tenant-id/v2.0"
	entraAPI       = "11111111-2222-3333-4444-555555555555"
	entraAPIUpper  = "11111111-2222-3333-4444-AAAAAAAAAAAA"
)

func cliEnv(extra map[string]string) func(string) string {
	env := map[string]string{
		testIssuer: "https://login.example.com/tenant/v2.0", "OIDC_CLIENT_ID": testPageClient, testPublicHost: "ssh.example.com",
	}
	for k, v := range extra {
		env[k] = v
	}
	return func(key string) string { return env[key] }
}

func TestTheCLISignInIsOffUnlessItsClientIsSet(t *testing.T) {
	cfg, warnings := Load(cliEnv(nil))
	if cfg.Access.CLI != nil || len(warnings) != 0 {
		t.Errorf("cli %+v, warnings %v", cfg.Access.CLI, warnings)
	}
	cfg, warnings = Load(cliEnv(map[string]string{keyCLIDevice: "on"}))
	if cfg.Access.CLI != nil || len(warnings) != 1 {
		t.Errorf("device without a client: cli %+v, warnings %v", cfg.Access.CLI, warnings)
	}
}

func TestTheCLISignInIsBoundToThisRelay(t *testing.T) {
	cfg, warnings := Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient}))
	cli := cfg.Access.CLI
	if cli == nil || len(warnings) != 0 {
		t.Fatalf("cli %+v, warnings %v", cli, warnings)
	}
	if cli.Resource != testOrigin || cli.Audience != cli.Resource || cli.Scopes != "openid offline_access" || cli.Device {
		t.Errorf("cli %+v", cli)
	}
	cfg, _ = Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient, keyCLIDevice: "on", testPublicHost: "127.0.0.1:8080"}))
	if cli := cfg.Access.CLI; cli.Audience != "http://127.0.0.1:8080" || !cli.Device || cli.Resource != "http://127.0.0.1:8080" {
		t.Errorf("cli %+v", cli)
	}
}

// Any issuer but Entra: aud is the origin, whatever OIDC_CLI_AUDIENCE says (with a warning), and the scopes are bare.
func TestAStandardIssuersCLIAudienceIsTheOrigin(t *testing.T) {
	cfg, warnings := Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient, keyCLIAudience: "api-guid"}))
	if cli := cfg.Access.CLI; cli == nil || cli.Audience != testOrigin || !strings.Contains(strings.Join(warnings, "\n"), "OIDC_CLI_AUDIENCE is ignored") {
		t.Errorf("cli %+v, warnings %v", cli, warnings)
	}
	// A look-alike of Entra's host is not Entra.
	cfg, _ = Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient, keyCLIAudience: entraAPI, testIssuer: "https://login.microsoftonline.com.evil.example/t/v2.0"}))
	if cli := cfg.Access.CLI; cli == nil || cli.Audience != testOrigin {
		t.Errorf("look-alike: cli %+v", cli)
	}
}

// Entra ID: the API's application ID is required, and the scope is the relay's own.
func TestEntrasCLIAudienceIsTheAPIsApplicationID(t *testing.T) {
	cfg, warnings := Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient, keyCLIAudience: entraAPI, keyCLIScopes: "openid api://x/.default", testIssuer: entraIssuer}))
	cli := cfg.Access.CLI
	if cli == nil || cli.Audience != entraAPI || cli.Scopes != "openid offline_access "+testOrigin+"/Ssh.Session" || !strings.Contains(strings.Join(warnings, "\n"), "OIDC_CLI_SCOPES is ignored") {
		t.Errorf("cli %+v, warnings %v", cli, warnings)
	}
}

// Entra writes GUIDs in lower case and compares them exactly: an ID set in upper case is kept in lower case.
func TestEntrasGUIDsAreKeptInLowerCase(t *testing.T) {
	client := strings.ToUpper("aaaaaaaa-2222-3333-4444-55555555555b")
	cfg, warnings := Load(cliEnv(map[string]string{keyCLIClientID: client, keyCLIAudience: entraAPIUpper, testIssuer: entraIssuer}))
	if cli := cfg.Access.CLI; cli == nil || cli.Audience != strings.ToLower(entraAPIUpper) || cli.ClientID != strings.ToLower(client) {
		t.Errorf("cli %+v, warnings %v", cli, warnings)
	}
}

func TestTheOriginIsSpelledOneWay(t *testing.T) {
	cases := map[string]string{
		"SSH.Example.com":      testOrigin,
		"ssh.example.com:443":  testOrigin,
		"ssh.example.com:8443": "https://ssh.example.com:8443",
		"localhost:80":         "http://localhost",
		"[::1]:8080":           "http://[::1]:8080",
	}
	for host, want := range cases {
		if got := originOf(host); got != want {
			t.Errorf("%s: %s, want %s", host, got, want)
		}
	}
}

func TestCLISettingsThatUndoTheBindingTurnItOff(t *testing.T) {
	cases := map[string]map[string]string{
		"no PUBLIC_HOST":                   {keyCLIClientID: testCLIClient, testPublicHost: ""},
		"the page's own client":            {keyCLIClientID: testPageClient},
		"scopes without openid":            {keyCLIClientID: testCLIClient, keyCLIScopes: "offline_access"},
		"scopes that name an API":          {keyCLIClientID: testCLIClient, keyCLIScopes: "openid api://relay-a/.default"},
		"sign-in incomplete or off":        {keyCLIClientID: testCLIClient, testIssuer: ""},
		"Entra without an audience":        {keyCLIClientID: testCLIClient, testIssuer: entraIssuer},
		"Entra, an audience that is no ID": {keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: testOrigin},
		"Entra, the page's client":         {keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPI, "OIDC_CLIENT_ID": entraAPI},
		// Google-style: an ID token of the CLI client would carry aud = the client, for any relay.
		"Entra, the CLI's own client": {keyCLIClientID: entraAPI, testIssuer: entraIssuer, keyCLIAudience: entraAPI},
		// The page's audience set apart from its client: the CLI audience must still differ from the client.
		"Entra, the page's client, its audience apart": {
			keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPI, "OIDC_CLIENT_ID": entraAPI,
			"OIDC_AUDIENCE": "99999999-2222-3333-4444-555555555555",
		},
		// An ID in upper case is the same ID.
		"Entra, the page's client in upper case":    {keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper, "OIDC_CLIENT_ID": strings.ToLower(entraAPIUpper)},
		"Entra, the CLI's own client in upper case": {keyCLIClientID: strings.ToLower(entraAPIUpper), testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper},
	}
	for name, env := range cases {
		cfg, warnings := Load(cliEnv(env))
		if cfg.Access.CLI != nil || !strings.Contains(strings.Join(warnings, "\n"), "OIDC_CLI") {
			t.Errorf("%s: cli %+v, warnings %v", name, cfg.Access.CLI, warnings)
		}
	}
}

// A standard issuer's CLI audience is its origin, so it can never be the CLI client or the page's client.
func TestTheCLIAudienceIsNeverAClientID(t *testing.T) {
	for _, client := range []string{testCLIClient, testPageClient} {
		cfg, _ := Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient, keyCLIAudience: client}))
		if cli := cfg.Access.CLI; cli == nil || cli.Audience == client {
			t.Errorf("aud %s: cli %+v", client, cli)
		}
	}
}

// IDs are compared letter case aside (strings.EqualFold), and at Entra ID the GUIDs are kept in lower case: a setting
// that differs from another only in letter case is the same ID, and refused where the same ID would be; IDs that
// differ in more than letter case are taken, and an Entra audience in any case is kept lower-cased.
func TestCLIIDsAreComparedLetterCaseAside(t *testing.T) {
	const (
		pageAudience = "OIDC_AUDIENCE"
		pageClient   = "OIDC_CLIENT_ID"
		ownClient    = "must be a client of its own"
		pageBound    = "must differ from the page's audience and client"
		cliBound     = "must not be the command-line client's own ID"
		entraOther   = "99999999-2222-3333-4444-BBBBBBBBBBBB"
	)
	entraAPILower := strings.ToLower(entraAPIUpper)
	cases := []struct {
		name string
		env  map[string]string
		// refused is the warning that turns the command-line sign-in off; "" for a setting that is taken, with
		// audience and clientID.
		refused, audience, clientID string
	}{
		// The CLI client against the page's (cliSignIn), at any issuer.
		{name: "standard, the page's client in other case", env: map[string]string{keyCLIClientID: "Page-Client"}, refused: ownClient},
		{name: "Entra, the page's client in upper case", env: map[string]string{keyCLIClientID: entraAPIUpper, pageClient: entraAPILower, testIssuer: entraIssuer, keyCLIAudience: entraOther}, refused: ownClient},
		{name: "Entra, the page's client in lower case", env: map[string]string{keyCLIClientID: entraAPILower, pageClient: entraAPIUpper, testIssuer: entraIssuer, keyCLIAudience: entraOther}, refused: ownClient},

		// A standard issuer's audience is the origin: refused when the page's audience or client is that origin.
		{name: "standard, the page's audience is the origin in upper case", env: map[string]string{keyCLIClientID: testCLIClient, pageAudience: strings.ToUpper(testOrigin)}, refused: pageBound},
		{name: "standard, the page's client is the origin in other case", env: map[string]string{keyCLIClientID: testCLIClient, pageClient: "HTTPS://Ssh.Example.com"}, refused: pageBound},
		{name: "standard, PUBLIC_HOST in upper case, the page's audience the origin", env: map[string]string{keyCLIClientID: testCLIClient, testPublicHost: "SSH.EXAMPLE.COM", pageAudience: testOrigin}, refused: pageBound},
		{name: "standard, the CLI client is the origin in other case", env: map[string]string{keyCLIClientID: "https://SSH.example.com"}, refused: cliBound},

		// An Entra audience equal to any client ID, in any case, is refused (checkCLI).
		{name: "Entra, audience upper, the page's client lower", env: map[string]string{keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper, pageClient: entraAPILower}, refused: pageBound},
		{name: "Entra, audience lower, the page's client upper", env: map[string]string{keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPILower, pageClient: entraAPIUpper}, refused: pageBound},
		{name: "Entra, audience upper, the page's audience lower", env: map[string]string{keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper, pageAudience: entraAPILower}, refused: pageBound},
		{name: "Entra, audience lower, the page's audience upper", env: map[string]string{keyCLIClientID: testCLIClient, testIssuer: entraIssuer, keyCLIAudience: entraAPILower, pageAudience: entraAPIUpper}, refused: pageBound},
		{name: "Entra, audience upper, the CLI client lower", env: map[string]string{keyCLIClientID: entraAPILower, testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper}, refused: cliBound},
		{name: "Entra, audience lower, the CLI client upper", env: map[string]string{keyCLIClientID: entraAPIUpper, testIssuer: entraIssuer, keyCLIAudience: entraAPILower}, refused: cliBound},
		{name: "Entra, audience mixed case, the CLI client mixed otherwise", env: map[string]string{keyCLIClientID: "11111111-2222-3333-4444-aaaaaaAAAAAA", testIssuer: entraIssuer, keyCLIAudience: "11111111-2222-3333-4444-AAAAAAaaaaaa"}, refused: cliBound},

		// Taken: a different ID, whatever its case. An Entra GUID is lower-cased; a client that is no GUID is kept.
		{name: "standard, other IDs", env: map[string]string{keyCLIClientID: "CLI-Client"}, audience: testOrigin, clientID: "CLI-Client"},
		{name: "Entra, audience upper", env: map[string]string{keyCLIClientID: entraOther, testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper}, audience: entraAPILower, clientID: strings.ToLower(entraOther)},
		{name: "Entra, audience padded", env: map[string]string{keyCLIClientID: entraOther, testIssuer: entraIssuer, keyCLIAudience: " " + entraAPIUpper + " "}, audience: entraAPILower, clientID: strings.ToLower(entraOther)},
		{name: "Entra, a client that is no GUID", env: map[string]string{keyCLIClientID: "CLI-Client", testIssuer: entraIssuer, keyCLIAudience: entraAPIUpper}, audience: entraAPILower, clientID: "CLI-Client"},
	}
	for _, c := range cases {
		cfg, warnings := Load(cliEnv(c.env))
		cli, warned := cfg.Access.CLI, strings.Join(warnings, "\n")
		switch {
		case c.refused != "" && (cli != nil || !strings.Contains(warned, c.refused) || !strings.Contains(warned, cliOff)):
			t.Errorf("%s: taken, or not for %q: cli %+v, warnings %v", c.name, c.refused, cli, warnings)
		case c.refused == "" && (cli == nil || cli.Audience != c.audience || cli.ClientID != c.clientID):
			t.Errorf("%s: cli %+v, want aud %s, client %s; warnings %v", c.name, cli, c.audience, c.clientID, warnings)
		}
	}
}
