package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

const (
	entraIssuer = "https://login.microsoftonline.com/tenant-id/v2.0"
	entraAPI    = "11111111-2222-3333-4444-555555555555"
	cliClient   = "cli-a"
	relayA      = "https://ssh.a.example"
	userName    = "ada@example.test"
)

func TestOnlyEntrasOwnHostsAndVersion2AreEntra(t *testing.T) {
	cases := map[string]bool{
		entraIssuer: true,
		"https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0": true,
		"https://login.microsoftonline.com/common/v2.0":                  true,
		// Anything but Entra's own spelling of /<tenant>/v2.0 is not Entra (and then fails closed: Entra never writes
		// the relay's origin in "aud").
		"https://login.microsoftonline.com/tenant-id/v2.0/":   false,
		"https://login.microsoftonline.com/tenant-id/v2.0//":  false,
		"https://LOGIN.microsoftonline.com/tenant-id/v2.0":    false,
		"HTTPS://login.microsoftonline.com/tenant-id/v2.0":    false,
		"https://login.microsoftonline.com/v2.0":              false,
		"https://login.microsoftonline.com//v2.0":             false,
		"https://login.microsoftonline.com/a/b/v2.0":          false,
		"https://login.microsoftonline.com/t/../v2.0":         false,
		"https://login.microsoftonline.com/../v2.0":           false,
		"https://login.microsoftonline.com/./v2.0":            false,
		"https://login.microsoftonline.com/t/v2.0?x=1":        false,
		"https://login.microsoftonline.com/t/v2.0?":           false,
		"https://login.microsoftonline.com/t/v2.0#f":          false,
		"https://login.microsoftonline.com/t/v2.0#":           false,
		"https://login.microsoftonline.com:443/t/v2.0":        false,
		"https://login.microsoftonline.com./t/v2.0":           false,
		"https://login.microsoftonline.com/t/V2.0":            false,
		"https://login.microsoftonline.com/t%2Fv2.0":          false,
		"https://login.microsoftonline.com/t%2F/v2.0":         false,
		"https://login.microsoftonline.com/t/v2.0%2F":         false,
		"https://login.xn--microsoftonline-.com/t/v2.0":       false,
		"https://login.windows.net/t/v2.0":                    false,
		"https://login.microsoftonline.us/tenant-id/v2.0":     true,
		"https://login.partner.microsoftonline.cn/t/v2.0":     true,
		"https://login.microsoftonline.com.evil/tenant/v2.0":  false,
		"https://login.microsoftonline.com.evil.example/v2.0": false,
		"https://evil.example/login.microsoftonline.com/v2.0": false,
		"https://login.microsoftonline.com/tenant-id/":        false,
		"https://sts.windows.net/tenant-id/":                  false,
		"http://login.microsoftonline.com/tenant-id/v2.0":     false,
		"https://x@login.microsoftonline.com/tenant-id/v2.0":  false,
		"https://keycloak.example/realms/x":                   false,
	}
	for issuer, want := range cases {
		if oidc.IsEntra(issuer) != want {
			t.Errorf("%s: %t", issuer, !want)
		}
	}
}

// reroute sends every request to the issuer's address to server instead, as if server were that host.
type reroute struct {
	prefix string
	server *url.URL
}

func (r reroute) RoundTrip(req *http.Request) (*http.Response, error) {
	next := req.Clone(req.Context())
	next.URL.Scheme, next.URL.Host = r.server.Scheme, r.server.Host
	next.URL.Path = strings.TrimPrefix(req.URL.Path, r.prefix)
	next.Host = ""
	return http.DefaultTransport.RoundTrip(next)
}

// entraProvider is a provider for an Entra ID issuer (its keys served by the development issuer) with the
// command-line sign-in: the API's application ID as the CLI audience.
func entraProvider(t *testing.T) (*devauth.Issuer, *oidc.Provider) {
	t.Helper()
	return entraProviderWith(t, func(*oidc.Options) {
		// The command-line sign-in only.
	})
}

// entraProviderWith is entraProvider with its options changed by change.
func entraProviderWith(t *testing.T, change func(*oidc.Options)) (*devauth.Issuer, *oidc.Provider) {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(issuer.Handler())
	t.Cleanup(server.Close)
	issuer.URL = entraIssuer
	target, _ := url.Parse(server.URL)
	options := oidc.Options{
		Issuer: entraIssuer, Audience: "page-guid", ClientID: "page-guid", CLIAudience: entraAPI, CLIClientID: cliClient,
		UserClaim: "preferred_username", Client: &http.Client{Transport: reroute{prefix: "/tenant-id/v2.0", server: target}},
	}
	change(&options)
	return issuer, oidc.New(options)
}

func TestEntraTakesACommandLineTokenOnlyWithItsScope(t *testing.T) {
	issuer, provider := entraProvider(t)
	token := func(extra map[string]any) string {
		claims := issuer.Claims(userName, entraAPI, time.Hour)
		claims["azp"], claims["ver"], claims["scp"], claims["oid"], claims["acct"] = cliClient, "2.0", "Ssh.Session", "oid-ada", 0
		for name, value := range extra {
			if value == nil {
				delete(claims, name)
				continue
			}
			claims[name] = value
		}
		return issuer.Sign(claims)
	}
	if claims, err := provider.Verify(context.Background(), token(nil)); err != nil || !claims.CLI {
		t.Fatalf("an Entra command-line token: %v %+v", err, claims)
	}
	refused := map[string]map[string]any{
		"no scp":                   {"scp": nil},
		"another scope":            {"scp": "User.Read"},
		"version 1.0":              {"ver": "1.0"},
		"no ver":                   {"ver": nil},
		"client_id, not azp":       {"azp": nil, "client_id": cliClient},
		"azp not a string":         {"azp": []string{cliClient}},
		"another client":           {"azp": "other"},
		"another API":              {"aud": "99999999-2222-3333-4444-555555555555"},
		"this API and another one": {"aud": []string{entraAPI, "https://evil.example"}},
	}
	for name, extra := range refused {
		if _, err := provider.Verify(context.Background(), token(extra)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// The harvest of round one, at a standard issuer: relay A takes only a token whose single aud is its origin, from its
// CLI client; a token for the page from the CLI client is refused too.
func TestAStandardIssuersCommandLineTokenIsBoundToTheOrigin(t *testing.T) {
	w := newWorld(t)
	provider := oidc.New(oidc.Options{
		Issuer: w.issuer.URL, Audience: audience, ClientID: w.issuer.ClientID, CLIAudience: relayA, CLIClientID: cliClient,
		UserClaim: "preferred_username", Now: func() time.Time { return time.Unix(w.now.Load(), 0) },
	})
	token := func(aud any, party string, value any) string {
		claims := w.issuer.Claims(userName, "", time.Hour)
		claims["aud"] = aud
		if party != "" {
			claims[party] = value
		}
		return w.issuer.Sign(claims)
	}
	taken := map[string]string{
		"Keycloak (azp)":          token(relayA, "azp", cliClient),
		"RFC 9068 (client_id)":    token(relayA, "client_id", cliClient),
		"Okta (cid)":              token([]string{relayA}, "cid", cliClient),
		"the page's, without azp": token(audience, "", ""),
		"the page's, its own azp": token(audience, "azp", w.issuer.ClientID),
		"the page's, its own cid": token(audience, "cid", w.issuer.ClientID),
	}
	for name, value := range taken {
		if _, err := provider.Verify(context.Background(), value); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := map[string]string{
		"S12d: relay B and relay A":   token([]string{"https://ssh.b.example", relayA}, "azp", cliClient),
		"the page's, from the CLI":    token(audience, "azp", cliClient),
		"an API GUID":                 token("api-guid-A", "azp", cliClient),
		"no party":                    token(relayA, "", ""),
		"appid only":                  token(relayA, "appid", cliClient),
		"Google-style CLI ID token":   token(cliClient, "azp", cliClient),
		"another relay":               token("https://ssh.b.example", "azp", cliClient),
		"Entra-shaped at a non-Entra": token(entraAPI, "azp", cliClient),
		// Without azp, client_id or cid names the party, at the page's audience too.
		"the page's, CLI client_id":          token(audience, "client_id", cliClient),
		"the page's, CLI cid":                token(audience, "cid", cliClient),
		"the page's, azp not a string":       token(audience, "azp", []string{w.issuer.ClientID}),
		"the page's, client_id not a string": token(audience, "client_id", 1),
		"CLI, azp not a string":              token(relayA, "azp", []string{cliClient}),
	}
	for name, value := range refused {
		if _, err := provider.Verify(context.Background(), value); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// The page's own tokens at Entra ID still pass as the page's: a version 2.0 ID token (no azp) and a version 2.0 access
// token for the page with the page's azp; a page-audience token from the CLI client does not.
func TestEntraStillTakesThePagesTokens(t *testing.T) {
	issuer, provider := entraProvider(t)
	page := func(extra map[string]any) string {
		claims := issuer.Claims(userName, "page-guid", time.Hour)
		claims["ver"] = "2.0"
		for name, value := range extra {
			claims[name] = value
		}
		return issuer.Sign(claims)
	}
	taken := map[string]string{
		"a version 2.0 ID token":                     page(map[string]any{"nonce": "n"}),
		"a version 2.0 access token, the page's azp": page(map[string]any{"azp": "page-guid", "scp": "User.Read"}),
	}
	for name, value := range taken {
		if claims, err := provider.Verify(context.Background(), value); err != nil || claims.CLI {
			t.Errorf("%s: %v %+v", name, err, claims)
		}
	}
	if _, err := provider.Verify(context.Background(), page(map[string]any{"azp": cliClient, "scp": "Ssh.Session"})); err == nil {
		t.Error("the CLI client's token for the page's audience was taken")
	}
}

// A party claim that is not a string is refused, not read past to the next one.
func TestAPartyThatIsNotAStringIsRefused(t *testing.T) {
	binding := oidc.CLIBinding{Audience: relayA, ClientID: cliClient}
	claims := map[string]json.RawMessage{"aud": json.RawMessage(`"` + relayA + `"`), "client_id": json.RawMessage(`"` + cliClient + `"`)}
	if problem := binding.Problem(claims); problem != "" {
		t.Fatalf("client_id alone: %s", problem)
	}
	for _, azp := range []string{`["other"]`, `["` + cliClient + `"]`, `1`, `{}`} {
		claims["azp"] = json.RawMessage(azp)
		if binding.Problem(claims) == "" {
			t.Errorf("azp %s was read past", azp)
		}
	}
}
