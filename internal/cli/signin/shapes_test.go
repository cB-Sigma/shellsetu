package signin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// The development issuer writes its command-line and agent tokens as each issuer family does: the client takes the
// standard, RFC 9068 and Okta shapes, refuses the Entra shape from an issuer that is not Entra ID (its audience is an
// API's ID, not this relay; Entra's own is taken in binding_test.go, at Entra's address), and refuses an opaque token
// (S19, S12b).
func TestEachIssuersShapeThroughTheFlow(t *testing.T) {
	for _, shape := range []devauth.TokenShape{devauth.ShapeStandard, devauth.ShapeRFC9068, devauth.ShapeOkta, devauth.ShapeEntra} {
		flow, issuer := issuerFlow(t, follow)
		issuer.Shape, issuer.EntraAPI = shape, "11111111-2222-3333-4444-555555555555"
		_, err := flow.Loopback(context.Background())
		if (err == nil) != (shape != devauth.ShapeEntra) {
			t.Errorf("shape %q: %v", shape, err)
		}
	}
	flow, issuer := issuerFlow(t, follow)
	issuer.Opaque = true
	if _, err := flow.Loopback(context.Background()); err == nil || !strings.Contains(err.Error(), "opaque") {
		t.Errorf("an opaque token: %v", err)
	}
}

// An issuer that ignores the resource writes its own audience: refused at login. One whose refreshed tokens have the
// wrong audience: the refresh is refused and the old token kept (S12c).
func TestAnIssuerThatGetsTheAudienceWrong(t *testing.T) {
	flow, issuer := issuerFlow(t, follow)
	issuer.IgnoreResource(otherRelay)
	if _, err := flow.Loopback(context.Background()); err == nil || !strings.Contains(err.Error(), notBound) {
		t.Errorf("an issuer that ignores the resource: %v", err)
	}
	flow, issuer = issuerFlow(t, follow)
	issuer.RefreshAudience = otherRelay
	session, err := flow.Loopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := session.AccessToken
	if err := session.Refresh(context.Background(), flow.HTTP, time.Now()); err == nil || !strings.Contains(err.Error(), notBound) {
		t.Errorf("a refresh for another audience: %v", err)
	}
	if session.AccessToken != before {
		t.Error("the refused token was taken")
	}
}

// The agent app signs in as the command-line client does, and its token names it and carries its role.
func TestTheAgentAppSignsInLikeTheCommandLine(t *testing.T) {
	flow, issuer := issuerFlow(t, follow)
	issuer.AgentClientID, issuer.AgentRoles = "agent", []string{"ShellSetu.Agent"}
	flow.Settings.ClientID, flow.Server = "agent", AgentKey(testServer)
	session, err := flow.Loopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	read := claims(session.AccessToken)
	if read["azp"] != "agent" || session.Server != AgentKey(testServer) {
		t.Errorf("claims %v, server %s", read, session.Server)
	}
	if roles, _ := read["roles"].([]any); len(roles) != 1 || roles[0] != "ShellSetu.Agent" {
		t.Errorf("roles %v", read["roles"])
	}
}

// Correctness review SHOULD-1: where the relay takes sign-ins no older than OIDC_MAX_AUTH_AGE, the command-line client
// asks the issuer for one no older (max_age) and to sign the person in again (prompt=login); otherwise neither.
func TestTheRelaysMaxAuthAgeIsAskedFor(t *testing.T) {
	settings := bindingSettings(plainIssuer)
	address, _ := authorizationURL(plainIssuer+"/authorize", settings, "http://127.0.0.1:1/callback", "s", "n", "c")
	if strings.Contains(address, "max_age") || strings.Contains(address, "prompt") {
		t.Errorf("without a limit: %s", address)
	}
	settings.MaxAuthAge = 43200
	address, _ = authorizationURL(plainIssuer+"/authorize", settings, "http://127.0.0.1:1/callback", "s", "n", "c")
	if !strings.Contains(address, "max_age=43200") || !strings.Contains(address, "prompt=login") {
		t.Errorf("with a limit: %s", address)
	}
}
