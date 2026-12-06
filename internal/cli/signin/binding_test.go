package signin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	bindingClient = "cli"
	entraIssuer   = "https://login.microsoftonline.com/tenant-id/v2.0"
	notBound      = "not bound to " + testServer
	plainIssuer   = "https://issuer.example"
	otherRelay    = "https://ssh.a.example"
)

// unsigned is a JWT with these claims and no valid signature: the client reads, the relay verifies.
func unsigned(claims map[string]any) string {
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, _ := json.Marshal(claims)
	return head + "." + base64.RawURLEncoding.EncodeToString(body) + ".c2ln"
}

func bindingSettings(issuer string) Settings {
	return Settings{
		State: "on", Issuer: issuer, ClientID: bindingClient, Scopes: testScopes, TokenUse: UseAccessToken,
		UserClaim: userClaim, Resource: testServer,
	}
}

func accessAnswer(claims map[string]any) tokenAnswer {
	claims["exp"] = float64(time.Now().Add(time.Hour).Unix())
	return tokenAnswer{AccessToken: unsigned(claims), RefreshToken: "r"}
}

func TestOnlyATokenBoundToThisRelayIsKept(t *testing.T) {
	standard := bindingSettings(plainIssuer)
	cases := []struct {
		name     string
		settings Settings
		claims   map[string]any
		taken    bool
	}{
		{"Keycloak (azp)", standard, map[string]any{"aud": testServer, "azp": bindingClient}, true},
		{"RFC 9068 (client_id)", standard, map[string]any{"aud": []string{testServer}, "client_id": bindingClient}, true},
		{"Okta (cid, ver 1)", standard, map[string]any{"aud": testServer, "cid": bindingClient, "ver": 1}, true},
		{"S12c: another relay's origin", standard, map[string]any{"aud": otherRelay, "azp": bindingClient}, false},
		{"this relay and another", standard, map[string]any{"aud": []string{testServer, otherRelay}, "azp": bindingClient}, false},
		{"an API's ID", standard, map[string]any{"aud": "api://relay-a", "azp": bindingClient}, false},
		{"another client", standard, map[string]any{"aud": testServer, "azp": "other"}, false},
		{"no party", standard, map[string]any{"aud": testServer}, false},
		{"Entra with its scope", bindingSettings(entraIssuer), map[string]any{"aud": "11111111-2222-3333-4444-555555555555", "azp": bindingClient, "ver": "2.0", "scp": "Ssh.Session"}, true},
		{"Entra without its scope", bindingSettings(entraIssuer), map[string]any{"aud": "x", "azp": bindingClient, "ver": "2.0", "scp": "User.Read"}, false},
		{"Entra version 1", bindingSettings(entraIssuer), map[string]any{"aud": "x", "appid": bindingClient, "ver": "1.0", "scp": "Ssh.Session"}, false},
		{"a look-alike of Entra", bindingSettings("https://login.microsoftonline.com.evil/t/v2.0"), map[string]any{"aud": "x", "azp": bindingClient, "ver": "2.0", "scp": "Ssh.Session"}, false},
	}
	for _, c := range cases {
		session, err := newSession(testServer, c.settings, Endpoints{}, accessAnswer(c.claims), "", time.Now())
		if (err == nil) != c.taken || (err != nil && (session != nil || !strings.Contains(err.Error(), notBound))) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestAnOpaqueTokenIsRefused(t *testing.T) {
	answer := tokenAnswer{AccessToken: "2YotnFZFEjr1zCsicMWpAA", RefreshToken: "r", ExpiresIn: 3600}
	session, err := newSession(testServer, bindingSettings(plainIssuer), Endpoints{}, answer, "", time.Now())
	want := "the sign-in service issued a token that is not bound to " + testServer + " (opaque or for another audience); the administrator must configure a JWT access token for this server, see docs/GUIDE.md"
	if session != nil || err == nil || err.Error() != want {
		t.Errorf("%v", err)
	}
}

// An issuer that, at a renewal, issues a token for another audience: the renewal fails and the old token is kept.
func TestARefreshForAnotherAudienceKeepsTheOldToken(t *testing.T) {
	flow, issuer := issuerFlow(t, follow)
	issuer.CLIClientID = bindingClient
	flow.Settings = bindingSettings(issuer.URL)
	session, err := flow.Loopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before, refresh := session.AccessToken, session.RefreshToken
	issuer.IgnoreResource(otherRelay)
	if err := session.Refresh(context.Background(), flow.HTTP, time.Now()); err == nil || !strings.Contains(err.Error(), notBound) {
		t.Errorf("refresh: %v", err)
	}
	if session.AccessToken != before || session.RefreshToken != refresh {
		t.Error("the session took the refused answer")
	}
}

// At Entra ID the scope names the relay, and the resource parameter is not sent (Entra refuses it).
func TestEntraIsAskedWithoutAResource(t *testing.T) {
	settings := bindingSettings(entraIssuer)
	address, err := authorizationURL(entraIssuer+"/authorize", settings, "http://127.0.0.1:1/callback", "s", "n", "c")
	if err != nil || strings.Contains(address, "resource=") {
		t.Errorf("%s %v", address, err)
	}
	address, _ = authorizationURL(plainIssuer+"/authorize", bindingSettings(plainIssuer), "http://127.0.0.1:1/callback", "s", "n", "c")
	if !strings.Contains(address, "resource=") {
		t.Errorf("a standard issuer is not given the resource: %s", address)
	}
}

func TestChangedScopesAreAChangedTrust(t *testing.T) {
	dir := t.TempDir()
	settings := bindingSettings(plainIssuer)
	if err := SaveTrust(dir, testServer, TrustOf(settings)); err != nil {
		t.Fatal(err)
	}
	settings.Scopes = "openid offline_access profile"
	if err := CheckTrust(dir, testServer, settings); err == nil || !strings.Contains(err.Error(), "scopes") {
		t.Errorf("changed scopes: %v", err)
	}
}

// A session set to show the relay an ID token is refused, not let through unchecked: an ID token is bound to no relay,
// even when the access token beside it is.
func TestOnlyAnAccessTokenIsTaken(t *testing.T) {
	settings := bindingSettings(plainIssuer)
	settings.TokenUse = UseIDToken
	answer := accessAnswer(map[string]any{"aud": testServer, "azp": bindingClient})
	answer.IDToken = unsigned(map[string]any{"aud": bindingClient, "exp": float64(time.Now().Add(time.Hour).Unix())})
	if session, err := newSession(testServer, settings, Endpoints{}, answer, "", time.Now()); err == nil || session != nil || !strings.Contains(err.Error(), "only an access token") {
		t.Errorf("an ID token session: %v", err)
	}
}

// A trust saved before the scopes were kept is not reported as a change of scopes: the person is told why and what
// to run.
func TestATrustSavedByAnEarlierVersionSaysSo(t *testing.T) {
	dir := t.TempDir()
	settings := bindingSettings(plainIssuer)
	old := TrustOf(settings)
	old.Scopes = ""
	if err := SaveTrust(dir, testServer, old); err != nil {
		t.Fatal(err)
	}
	err := CheckTrust(dir, testServer, settings)
	if !errors.Is(err, ErrTrustChanged) || !strings.Contains(err.Error(), "saved by an earlier version") || !strings.Contains(err.Error(), "shellsetu logout --forget-server") {
		t.Errorf("an earlier version's trust: %v", err)
	}
	settings.Issuer = "https://other.example"
	if err := CheckTrust(dir, testServer, settings); err == nil || !strings.Contains(err.Error(), "issuer was") {
		t.Errorf("an earlier version's trust, another issuer: %v", err)
	}
}
