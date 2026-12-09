package agentauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/config"
)

// SubjectPrefix starts an agent's subject in the relay's tokens: "wag:<name>", which no person's sign-in name is.
const SubjectPrefix = "wag:"

// ReasonAgentNotMapped refuses a good grant that matches no agent of WAG_CONFIG, or more than one.
const ReasonAgentNotMapped wag.Reason = "agent_not_mapped"

// issuerTokenLifetime is how long a login token the relay makes for a certificate issuer lasts.
const issuerTokenLifetime = 60 * time.Second

// accessTokenSkew is the clock difference tolerated on an access token's exp and nbf.
const accessTokenSkew = 30 * time.Second

// ErrNotAnAccessToken: the token is not one of the relay's access tokens, or is no longer good.
var ErrNotAnAccessToken = errors.New("not a valid access token of this relay")

// Agent is an agent of the relay's, as its mapping in WAG_CONFIG says it is now (the configuration, not the token, is
// what counts), with what the access token it presented says about the grant.
type Agent struct {
	Name         string
	Registration string
	Workspace    string
	AgentID      string
	Tenant       string
	Principal    string
	Targets      []string
	// Expires is the access token's exp.
	Expires time.Time
}

// mapAgent is the one agent entry grant matches; ok is false for none or more than one.
func (a *Authority) mapAgent(grant *wag.Grant) (config.WAGAgent, bool) {
	var found []config.WAGAgent
	for _, agent := range a.agents {
		if matches(agent, grant) {
			found = append(found, agent)
		}
	}
	if len(found) != 1 {
		return config.WAGAgent{}, false
	}
	return found[0], true
}

// matches: every match an entry sets holds for the grant.
func matches(agent config.WAGAgent, grant *wag.Grant) bool {
	return matchesNamed(agent, grantNames{registration: grant.Registration, agentID: grant.AgentID, subject: grant.Subject,
		workspace: grant.Workspace, tenant: grant.Agent.Tenant})
}

// grantNames are what a grant says about its agent, as the mapping matches it and as access tokens carry it.
type grantNames struct {
	registration, agentID, subject, workspace, tenant string
}

// matchesNamed: every match an entry sets holds for names.
func matchesNamed(agent config.WAGAgent, names grantNames) bool {
	return agent.Registration == names.registration && optional(agent.AgentID, names.agentID) && optional(agent.Subject, names.subject) &&
		optional(agent.Workspace, names.workspace) && optional(agent.Tenant, names.tenant)
}

// optional: want is unset, or got is it.
func optional(want, got string) bool { return want == "" || want == got }

// notMapped is the refusal of a good grant that names no agent of the relay's.
func notMapped(grant *wag.Grant) *wag.Error {
	return &wag.Error{Code: "invalid_grant", Reason: ReasonAgentNotMapped, Actor: wag.ActorAdministrator,
		Description: "this agent is not one of the relay's agents", Err: errors.New("registration " + grant.Registration + " has no single agent for this grant")}
}

// agentNamed is the configured agent called name.
func (a *Authority) agentNamed(name string) (config.WAGAgent, bool) {
	for _, agent := range a.agents {
		if agent.Name == name {
			return agent, true
		}
	}
	return config.WAGAgent{}, false
}

// accessClaims are the claims of the relay's access tokens that VerifyAccessToken reads.
type accessClaims struct {
	Issuer    string            `json:"iss"`
	Subject   string            `json:"sub"`
	Audience  string            `json:"aud"`
	Expires   int64             `json:"exp"`
	NotBefore int64             `json:"nbf"`
	Agent     string            `json:"agent"`
	WAG       map[string]string `json:"wag"`
	// Act, ClientID and IDJAG are a person-via-client token's (persons.go).
	Act *struct {
		Subject string `json:"sub"`
	} `json:"act"`
	ClientID string            `json:"client_id"`
	IDJAG    map[string]string `json:"idjag"`
}

// IsAccessToken reports, without checking anything, whether token says it is one of this relay's access tokens: a
// JWT of type at+jwt whose iss is the relay. Only such a token is given to VerifyAccessToken; any other is a person's.
func (a *Authority) IsAccessToken(token string) bool {
	if a.gateway != nil {
		// In gateway mode the relay's own tokens are none: only the gateway's are access tokens.
		ok, _ := a.gateway.looks(token)
		return ok
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	var header struct {
		Type string `json:"typ"`
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	return decodePart(parts[0], &header) == nil && header.Type == accessTokenType && decodePart(parts[1], &claims) == nil && claims.Issuer == a.issuer
}

// VerifyAccessToken checks one of the relay's access tokens: ES256 under the relay's key, type at+jwt, issued by the
// relay, within its time, for a resource in WAG_RELAY_RESOURCES that the token's own registration also lists (a
// resource that fronts the relay; a token for any other is that resource's), naming an agent that the configuration
// still maps the same way: the entry of that name still matches the grant the token was issued for (registration,
// agent_id, sub, workspace, tenant), so a name given to another agent does not take the earlier one's tokens.
// Anything else is ErrNotAnAccessToken.
func (a *Authority) VerifyAccessToken(token string) (Agent, error) {
	return a.VerifyAgent(context.Background(), token)
}

// VerifyAgent is VerifyAccessToken, waiting on ctx for the gateway's keys in gateway mode (ErrKeysUnavailable when
// they cannot be read).
func (a *Authority) VerifyAgent(ctx context.Context, token string) (Agent, error) {
	if a.gateway != nil {
		return a.gatewayAgent(ctx, token)
	}
	claims, err := a.verifiedClaims(token)
	if err != nil || claims.Act != nil || !slices.Contains(a.resources[claims.WAG[keyRegistration]], claims.Audience) {
		return Agent{}, ErrNotAnAccessToken
	}
	agent, ok := a.agentNamed(claims.Agent)
	names := grantNames{registration: claims.WAG[keyRegistration], agentID: claims.WAG[keyAgentID], subject: claims.WAG[keySubject],
		workspace: claims.WAG[keyWorkspace], tenant: claims.WAG[keyTenant]}
	if !ok || claims.Subject != SubjectPrefix+agent.Name || !matchesNamed(agent, names) {
		return Agent{}, ErrNotAnAccessToken
	}
	return Agent{
		Name: agent.Name, Registration: agent.Registration, Workspace: names.workspace, AgentID: names.agentID,
		Tenant: names.tenant, Principal: agent.Principal, Targets: slices.Clone(agent.Targets), Expires: time.Unix(claims.Expires, 0),
	}, nil
}

// verifiedClaims checks token's signature, type, issuer, time and audience, and answers its claims.
func (a *Authority) verifiedClaims(token string) (accessClaims, error) {
	parts := strings.Split(token, ".")
	key, kid, ready := a.signer.public()
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
		KeyID     string `json:"kid"`
	}
	if len(parts) != 3 || !ready || decodePart(parts[0], &header) != nil || header.Algorithm != "ES256" || header.Type != accessTokenType ||
		header.KeyID != kid || !signedBy(key, parts) {
		return accessClaims{}, ErrNotAnAccessToken
	}
	var claims accessClaims
	if decodePart(parts[1], &claims) != nil || !a.current(claims) {
		return accessClaims{}, ErrNotAnAccessToken
	}
	return claims, nil
}

// current: the claims are the relay's, within their time now, for a resource that fronts the relay
// (WAG_RELAY_RESOURCES); the caller checks that the token's own registration lists it. A token for any other resource,
// though the relay issued it, is that resource's, not the agent API's.
func (a *Authority) current(claims accessClaims) bool {
	now := a.now()
	return claims.Issuer == a.issuer && now.Before(time.Unix(claims.Expires, 0).Add(accessTokenSkew)) &&
		!now.Add(accessTokenSkew).Before(time.Unix(claims.NotBefore, 0)) && slices.Contains(a.relayResources, claims.Audience)
}

// signedBy checks a JWS's ES256 signature (r and s, 32 bytes each) against key.
func signedBy(key *ecdsa.PublicKey, parts []string) bool {
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

// decodePart decodes a JWT part into into.
func decodePart(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// IssuerTokenUse is the token_use claim of the relay's login tokens, which the agents' Vault or OpenBao role and
// step-ca provisioner require (bound_claims, the SSH template): the relay's access tokens, signed by the same key, have
// none.
const IssuerTokenUse = "issuer_login"

// IssuerToken is a login token of the relay's for agent at a certificate issuer (Vault's, OpenBao's or step-ca's agent
// path): ES256 under the relay's key, for audience, valid for a minute, token_use issuer_login, naming the agent
// ("wag:<name>") and the one principal its certificate may carry. The agent's grant and access token never leave the
// relay.
func (a *Authority) IssuerToken(ctx context.Context, agent Agent, audience string) (string, error) {
	now := a.now()
	return a.sign(ctx, "JWT", map[string]any{
		"iss": a.issuer, "sub": SubjectPrefix + agent.Name, "aud": audience, "iat": now.Unix(), "nbf": now.Unix(),
		"exp": now.Add(issuerTokenLifetime).Unix(), "jti": randomID(), "token_use": IssuerTokenUse, "principal": agent.Principal,
		keyRegistration: agent.Registration, keyWorkspace: agent.Workspace, keyAgentID: agent.AgentID,
	})
}

// Mapped is the agent called name as the configuration maps it now: its principal and targets; ok is false when no
// agent has that name (any more).
func (a *Authority) Mapped(name string) (Agent, bool) {
	agent, ok := a.agentNamed(name)
	if !ok {
		return Agent{}, false
	}
	return Agent{Name: agent.Name, Registration: agent.Registration, Principal: agent.Principal, Targets: slices.Clone(agent.Targets)}, true
}
