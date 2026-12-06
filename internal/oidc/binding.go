package oidc

import (
	"encoding/json"
	"regexp"
	"strings"
)

// CLIScope is the scope a command-line token carries at an Entra ID issuer: the relay's API, whose application ID URI
// is the relay's origin, exposes it, and the client asks for <origin>/Ssh.Session.
const CLIScope = "Ssh.Session"

// entraHosts are Entra ID's sign-in hosts (public, US government, China).
var entraHosts = map[string]bool{
	"login.microsoftonline.com":        true,
	"login.microsoftonline.us":         true,
	"login.partner.microsoftonline.cn": true,
}

// IsEntra reports whether issuer is an Entra ID version 2.0 issuer, spelled exactly as Entra writes it:
// https://<host>/<tenant>/v2.0, the host one of Entra's (entraHosts) in lower case and without a port, the tenant one
// non-empty segment, and nothing else (no trailing slash, query, fragment, user or escape). Entra writes the API's application ID (a GUID) in "aud"
// and ignores RFC 8707's resource, so a command-line token is bound there by its scope instead. Any other issuer, a
// look-alike host, another spelling or a version 1 path included, is held to the standard rules: "aud" is the relay's
// origin, which Entra never writes, so a misclassified Entra issuer fails closed. A relay cannot change the class: the
// issuer is pinned, and a token of another issuer is refused.
func IsEntra(issuer string) bool {
	rest, https := strings.CutPrefix(issuer, "https://")
	host, path, _ := strings.Cut(rest, "/")
	tenant, version2 := strings.CutSuffix(path, "/v2.0")
	return https && version2 && entraHosts[host] && entraTenant.MatchString(tenant)
}

// entraTenant is one path segment naming a tenant, its ID or a domain name: nothing that climbs, escapes or adds a
// segment, a query or a fragment.
var entraTenant = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// EntraCLIScopes are the scopes the command-line client asks an Entra ID issuer for, for the relay at origin.
func EntraCLIScopes(origin string) string {
	return "openid offline_access " + origin + "/" + CLIScope
}

// ProblemAudience is CLIBinding.Problem's answer for a token for another audience.
const ProblemAudience = "for another audience"

// CLIBinding is what makes a token the command-line client's token for one relay.
//
//   - Any issuer but Entra: "aud" is exactly one value, Audience (the relay's origin), and the authorized party
//     ("azp", else "client_id" of RFC 9068, else Okta's "cid") is ClientID.
//   - Entra ID: "ver" is "2.0", "scp" contains Ssh.Session, the authorized party ("azp") is ClientID, and "aud" is
//     exactly Audience when one is given (the relay knows its API's application ID; the client does not).
//
// AgentClientID, when set, is a second party the relay takes on the same terms: the agent app's client
// (OIDC_AGENT_CLIENT_ID). Agent and command-line tokens share one audience; the party tells them apart.
type CLIBinding struct {
	Entra         bool
	Audience      string
	ClientID      string
	AgentClientID string
}

// Problem says why claims are not bound so; empty when they are.
func (b CLIBinding) Problem(claims map[string]json.RawMessage) string {
	if (!b.Entra || b.Audience != "") && !singleAudience(claims, b.Audience) {
		return ProblemAudience
	}
	if party := partyOf(claims, b.Entra); party == "" || (party != b.ClientID && party != b.AgentClientID) {
		return "issued to another client"
	}
	if !b.Entra {
		return ""
	}
	if stringClaim(claims, "ver") != "2.0" {
		return "not a version 2.0 token"
	}
	if !hasScope(stringClaim(claims, "scp"), CLIScope) {
		return "without the " + CLIScope + " scope"
	}
	return ""
}

// IsAgent reports whether claims, already found bound (Problem), were issued to the agent client.
func (b CLIBinding) IsAgent(claims map[string]json.RawMessage) bool {
	return b.AgentClientID != "" && partyOf(claims, b.Entra) == b.AgentClientID
}

// singleAudience: "aud" is want and nothing else, as a string or a list of one.
func singleAudience(claims map[string]json.RawMessage, want string) bool {
	var audiences audience
	if raw, ok := claims["aud"]; ok && json.Unmarshal(raw, &audiences) == nil {
		return want != "" && len(audiences) == 1 && audiences[0] == want
	}
	return false
}

// partyClaims are the claims that name the client a token was issued to, in order: "azp", "client_id" (RFC 9068) and
// "cid" (Okta).
var partyClaims = []string{"azp", "client_id", "cid"}

// partyClaim is a party claim's value ("" when absent or null); false when it is there but not a string, which is
// refused rather than read past.
func partyClaim(claims map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := claims[name]
	if !ok {
		return "", true
	}
	var value string
	return value, json.Unmarshal(raw, &value) == nil
}

// partyOf is the client a token was issued to: Entra's "azp", or for other issuers the first of partyClaims; empty
// when there is none, or a party claim is not a string.
func partyOf(claims map[string]json.RawMessage, entra bool) string {
	names := partyClaims
	if entra {
		names = names[:1]
	}
	for _, name := range names {
		party, ok := partyClaim(claims, name)
		if !ok {
			return ""
		}
		if party != "" {
			return party
		}
	}
	return ""
}

func hasScope(scopes, want string) bool {
	for _, scope := range strings.Fields(scopes) {
		if scope == want {
			return true
		}
	}
	return false
}
