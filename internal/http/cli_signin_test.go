package httpapi

import (
	"net/http"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/oidc"
)

const (
	cliClient   = "shellsetu-cli"
	cliResource = "https://ssh.example.test"
)

// withCLI gives the relay the command-line sign-in: tokens for its own origin, issued to the CLI client.
func (s *signedIn) withCLI() {
	s.access.Verifier = oidc.New(oidc.Options{
		Issuer: s.issuer.URL, Audience: s.issuer.ClientID, ClientID: s.issuer.ClientID, UserClaim: "preferred_username",
		CLIAudience: cliResource, CLIClientID: cliClient,
	})
	s.access.Page.CLI = &CLISettings{ClientID: cliClient, Scopes: "openid offline_access", Resource: cliResource}
}

// tokenFor is a token of the test user for audience, with these extra claims (name, value pairs).
func (s *signedIn) tokenFor(audience any, extra ...string) string {
	claims := s.issuer.Claims(testUser, "", time.Hour)
	claims["aud"] = audience
	for i := 0; i+1 < len(extra); i += 2 {
		claims[extra[i]] = extra[i+1]
	}
	return s.issuer.Sign(claims)
}

func TestACommandLineTokenIsTakenOnlyForThisRelayFromTheCLIClient(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.withCLI()
	cases := []struct {
		name  string
		token string
		want  int
	}{
		{"the page's token", s.issuer.UserToken(), http.StatusOK},
		{"the CLI's token for this relay", s.tokenFor(cliResource, "azp", cliClient), http.StatusOK},
		{"the CLI's token as a list of one", s.tokenFor([]string{cliResource}, "azp", cliClient), http.StatusOK},
		{"an RFC 9068 token (client_id)", s.tokenFor(cliResource, "client_id", cliClient), http.StatusOK},
		{"an Okta token (cid, ver 1)", s.tokenFor(cliResource, "cid", cliClient, "ver", "1"), http.StatusOK},
		{"Entra's version 1 appid is not a party", s.tokenFor(cliResource, "appid", cliClient), http.StatusUnauthorized},
		// S12d: a token for relay B and relay A at once is for neither.
		{"another relay's audience as well", s.tokenFor([]string{"https://ssh.other.example", cliResource}, "azp", cliClient), http.StatusUnauthorized},
		// Google-style: an ID token of the CLI client, whatever it was asked for.
		{"the CLI client's ID token", s.tokenFor(cliClient, "azp", cliClient), http.StatusUnauthorized},
		// The page's audience from the CLI client: a relay that published the page's API as the CLI's scope.
		{"the page's audience from the CLI client", s.tokenFor(s.issuer.ClientID, "azp", cliClient), http.StatusUnauthorized},
		{"a token for another relay", s.tokenFor("https://ssh.other.example", "azp", cliClient), http.StatusUnauthorized},
		{"this relay's audience from another client", s.tokenFor(cliResource, "azp", s.issuer.ClientID), http.StatusUnauthorized},
		{"this relay's audience without an authorized party", s.tokenFor(cliResource), http.StatusUnauthorized},
	}
	for _, c := range cases {
		if status, body := s.request(http.MethodGet, targetsPath, c.token, ""); status != c.want {
			t.Errorf("%s: %d %v, want %d", c.name, status, body, c.want)
		}
	}
	_, body := s.request(http.MethodGet, "/api/v1/config", "", "")
	cli, _ := body["cli"].(map[string]any)
	if cli["clientId"] != cliClient || cli["resource"] != cliResource || cli["device"] != nil {
		t.Errorf("config cli: %v", body["cli"])
	}
}

// Without the CLI settings no CLI audience is taken, and the config publishes no command-line sign-in.
func TestWithoutTheCLISettingsACommandLineTokenIsRefused(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	if status, _ := s.request(http.MethodGet, targetsPath, s.tokenFor(cliResource, "azp", cliClient), ""); status != http.StatusUnauthorized {
		t.Errorf("status %d", status)
	}
	if _, body := s.request(http.MethodGet, "/api/v1/config", "", ""); body["cli"] != nil {
		t.Errorf("config cli: %v", body["cli"])
	}
}
