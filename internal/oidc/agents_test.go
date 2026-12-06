package oidc_test

import (
	"context"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/oidc"
)

const (
	entraTenantID = "tenant-id"
	agentClient   = "agent-a"
	agentRole     = "ShellSetu.Agent"
)

// The three parties: the page's client for the page's audience, and the command-line client or the agent app for
// the command-line audience. Only the agent app's token, with its role, is an agent's credential (S19, S17).
func TestTheAgentAppIsAThirdPartyOnTheSameTerms(t *testing.T) {
	w := newWorld(t)
	provider := oidc.New(oidc.Options{
		Issuer: w.issuer.URL, Audience: audience, ClientID: w.issuer.ClientID, CLIAudience: relayA, CLIClientID: cliClient,
		AgentClientID: agentClient, AgentRole: agentRole, UserClaim: "preferred_username",
	})
	token := func(aud any, extra ...any) string {
		claims := w.issuer.Claims(userName, "", time.Hour)
		claims["aud"] = aud
		for i := 0; i+1 < len(extra); i += 2 {
			claims[extra[i].(string)] = extra[i+1]
		}
		return w.issuer.Sign(claims)
	}
	cases := []struct {
		name   string
		token  string
		ok     bool
		agent  bool
		cliTok bool
	}{
		{"the command-line client", token(relayA, "azp", cliClient), true, false, true},
		{"the agent app (azp)", token(relayA, "azp", agentClient, "roles", []string{agentRole}), true, true, true},
		{"the agent app (client_id)", token(relayA, "client_id", agentClient, "roles", agentRole), true, true, true},
		{"the agent app (Okta cid)", token(relayA, "cid", agentClient, "ver", 1, "groups", []string{agentRole}), true, true, true},
		{"the agent app without its role", token(relayA, "azp", agentClient), false, false, false},
		{"the agent app with a numeric role", token(relayA, "azp", agentClient, "roles", 7), false, false, false},
		{"the agent app for another relay too", token([]string{relayA, "https://b"}, "azp", agentClient, "roles", agentRole), false, false, false},
		{"the agent app at the page's audience", token(audience, "azp", agentClient, "roles", agentRole), false, false, false},
		{"an unconfigured client", token(relayA, "azp", "someone", "roles", agentRole), false, false, false},
		{"a command-line token without sub", token(relayA, "azp", cliClient, "sub", ""), false, false, false},
	}
	for _, c := range cases {
		claims, err := provider.Verify(context.Background(), c.token)
		if (err == nil) != c.ok || claims.Agent != c.agent || claims.CLI != c.cliTok {
			t.Errorf("%s: %v, %+v", c.name, err, claims)
		}
	}
}

// At Entra ID an agent token is an Entra command-line token (ver 2.0, scp, azp only, oid); a guest's is refused
// (S15), and so is one without oid.
func TestAnEntraAgentToken(t *testing.T) {
	issuer, provider := entraProviderWith(t, func(options *oidc.Options) {
		options.AgentClientID, options.AgentRole = agentClient, agentRole
	})
	token := func(extra map[string]any) string {
		claims := issuer.Claims(userName, entraAPI, time.Hour)
		claims["azp"], claims["ver"], claims["scp"], claims["oid"], claims["roles"] = agentClient, "2.0", "Ssh.Session", "oid-ada", []string{agentRole}
		claims["acct"], claims["tid"] = 0, entraTenantID
		for name, value := range extra {
			if value == nil {
				delete(claims, name)
				continue
			}
			claims[name] = value
		}
		return issuer.Sign(claims)
	}
	if claims, err := provider.Verify(context.Background(), token(nil)); err != nil || !claims.Agent {
		t.Fatalf("an Entra agent token: %v %+v", err, claims)
	}
	if claims, err := provider.Verify(context.Background(), token(nil)); err != nil || claims.Principal != "oid-ada" {
		t.Errorf("the principal at Entra is oid: %v %+v", err, claims)
	}
	if _, err := provider.Verify(context.Background(), token(map[string]any{"idp": "https://sts.windows.net/" + entraTenantID + "/"})); err != nil {
		t.Errorf("a member with this tenant's idp: %v", err)
	}
	refused := map[string]map[string]any{
		"a guest (acct 1)":           {"acct": 1},
		"no acct (S2: fails closed)": {"acct": nil},
		"another tenant's idp":       {"idp": "https://sts.windows.net/other-tenant/"},
		"an idp that is no string":   {"idp": 1},
		"acct not a number":          {"acct": "1"},
		"no oid":                     {"oid": nil},
		"client_id, not azp":         {"azp": nil, "client_id": agentClient},
		"version 1 with appid":       {"ver": "1.0", "azp": nil, "appid": agentClient},
		"without Ssh.Session":        {"scp": "User.Read"},
		"without the agent role":     {"roles": nil},
	}
	for name, extra := range refused {
		if _, err := provider.Verify(context.Background(), token(extra)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// S15: with MaxAuthAge, a sign-in older than that, or one that does not say when it was, is refused, for the page's
// tokens too.
func TestAnOldSignInIsRefused(t *testing.T) {
	w := newWorld(t)
	provider := oidc.New(oidc.Options{
		Issuer: w.issuer.URL, Audience: audience, UserClaim: "preferred_username", MaxAuthAge: 12 * time.Hour,
	})
	token := func(authTime any) string {
		claims := w.issuer.Claims(userName, audience, time.Hour)
		if authTime != nil {
			claims["auth_time"] = authTime
		}
		return w.issuer.Sign(claims)
	}
	if _, err := provider.Verify(context.Background(), token(time.Now().Add(-11*time.Hour).Unix())); err != nil {
		t.Errorf("eleven hours old: %v", err)
	}
	for name, value := range map[string]string{
		"thirteen hours old": token(time.Now().Add(-13 * time.Hour).Unix()), "no auth_time": token(nil), "a text auth_time": token("yesterday"),
	} {
		if _, err := provider.Verify(context.Background(), value); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// Attack review S2: at Entra ID a guest is refused even where the token does not say "acct" (the optional claim is
// not configured): a token without it fails closed, and one signed in by another tenant (idp) is refused.
func TestAnEntraGuestWithoutAcctIsRefused(t *testing.T) {
	issuer, provider := entraProviderWith(t, func(options *oidc.Options) {
		options.AgentClientID, options.AgentRole = agentClient, agentRole
	})
	claims := issuer.Claims("guest@other.example", entraAPI, time.Hour)
	claims["azp"], claims["ver"], claims["scp"], claims["oid"], claims["roles"] = agentClient, "2.0", "Ssh.Session", "oid-guest", []string{agentRole}
	claims["idp"], claims["tid"] = "https://sts.windows.net/other-tenant/", entraTenantID
	if got, err := provider.Verify(context.Background(), issuer.Sign(claims)); err == nil {
		t.Errorf("a guest's agent token without acct is taken: agent=%v user=%s", got.Agent, got.User)
	}
	claims["acct"] = 0
	if _, err := provider.Verify(context.Background(), issuer.Sign(claims)); err == nil {
		t.Error("a token signed in by another tenant (idp) is taken")
	}
	delete(claims, "idp")
	delete(claims, "acct")
	if _, err := provider.Verify(context.Background(), issuer.Sign(claims)); err == nil {
		t.Error("a token without acct is taken: it cannot be told from a guest's")
	}
}

// A "roles" claim that is there is final: the role is not then looked for in "groups" (holdsRole), and a list with
// anything but strings is no list of roles.
func TestAPresentRolesClaimIsFinal(t *testing.T) {
	w := newWorld(t)
	provider := oidc.New(oidc.Options{
		Issuer: w.issuer.URL, Audience: audience, ClientID: w.issuer.ClientID, CLIAudience: relayA, CLIClientID: cliClient,
		AgentClientID: agentClient, AgentRole: agentRole, UserClaim: "preferred_username",
	})
	token := func(extra map[string]any) string {
		claims := w.issuer.Claims(userName, relayA, time.Hour)
		claims["azp"] = agentClient
		for name, value := range extra {
			claims[name] = value
		}
		return w.issuer.Sign(claims)
	}
	if _, err := provider.Verify(context.Background(), token(map[string]any{"roles": []string{"other"}, "groups": []string{agentRole}})); err == nil {
		t.Error("a wrong roles claim with the role in groups was taken")
	}
	if _, err := provider.Verify(context.Background(), token(map[string]any{"roles": []any{agentRole, 1}})); err == nil {
		t.Error("a roles list with a number in it was taken")
	}
	if claims, err := provider.Verify(context.Background(), token(map[string]any{"groups": []string{agentRole}})); err != nil || claims.Principal != "sub-"+userName {
		t.Errorf("the role in groups, without roles: %v; principal elsewhere than Entra is sub: %+v", err, claims)
	}
}

// Correctness review MUST-1: a person's command-line token at Entra ID is refused only when it clearly is a guest's
// (acct not 0, or an idp that is neither this tenant's nor the issuer); one without acct is taken, as before. The
// agent app's is held strictly (TestAnEntraGuestWithoutAcctIsRefused). The tenant is the configured issuer's, never
// the token's own tid.
func TestAPersonsEntraTokenIsRefusedOnlyWhenAGuests(t *testing.T) {
	issuer, provider := entraProviderWith(t, func(options *oidc.Options) {
		options.AgentClientID, options.AgentRole = agentClient, agentRole
	})
	token := func(extra map[string]any) string {
		claims := issuer.Claims(userName, entraAPI, time.Hour)
		claims["azp"], claims["ver"], claims["scp"], claims["oid"], claims["tid"] = cliClient, "2.0", "Ssh.Session", "oid-ada", entraTenantID
		for name, value := range extra {
			claims[name] = value
		}
		return issuer.Sign(claims)
	}
	taken := map[string]map[string]any{
		"without acct":                 nil,
		"acct 0":                       {"acct": 0},
		"this tenant's idp":            {"idp": "https://sts.windows.net/" + entraTenantID + "/"},
		"the issuer as idp (a member)": {"idp": entraIssuer},
	}
	for name, extra := range taken {
		if _, err := provider.Verify(context.Background(), token(extra)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := map[string]map[string]any{
		"acct 1":                      {"acct": 1},
		"another tenant's idp":        {"idp": "https://sts.windows.net/other-tenant/"},
		"an idp matching its own tid": {"tid": "other-tenant", "idp": "https://sts.windows.net/other-tenant/"},
	}
	for name, extra := range refused {
		if _, err := provider.Verify(context.Background(), token(extra)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
