package agentauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cb-sigma/shellsetu/internal/config"
)

// Gateway mode (WAG_ACCESS=gateway; docs/GUIDE.md, "WAG through wag-gateway"): the relay takes the access tokens an
// external wag-gateway issues, as its jwt backend writes them, instead of minting its own. Its token endpoint is off;
// its only key (WAG_GATEWAY_LOGIN_KEY, optional) signs the one-minute login tokens for certificate issuers.
//
// The two shapes taken, and nothing else (every member is known; an unknown one, or a token of both or neither, is
// refused):
//
//   - an agent's: sub "<registration>:<agent sub>" (the backend's "prefixed" subjects; "original" ones are refused, as
//     they may clash across registrations), client_id "wag:<registration>", a "wag" object, no act;
//   - a person's via a client: sub the gateway's user name, act {"sub": client}, client_id that client, and an "idjag"
//     object naming the same user and client. A person signed in with Entra (on-behalf-of) through the gateway's jwt
//     backend has this very shape, its idjag naming the Entra tenant; it is taken the same way.

// The refusals of a gateway token, in the log (docs/LOGS.md, "gateway token refused").
const (
	gatewayMalformed      = "malformed"
	gatewayKeyUnknown     = "key_unknown"
	gatewayKeysDown       = "keys_unavailable"
	gatewaySignature      = "signature_invalid"
	gatewayClaimsBad      = "claims_invalid"
	gatewayAudience       = "audience_not_taken"
	gatewayExpired        = "expired"
	gatewayShape          = "shape_unknown"
	gatewayAgentNotMapped = "agent_not_mapped"
	gatewayPersonUnlinked = "person_not_linked"
	// logGatewayRefused is the log line of a gateway token the relay refused after its signature held.
	logGatewayRefused = "gateway token refused"
)

// gatewayError is a refused gateway token, with its reason.
type gatewayError struct{ reason, detail string }

func (e *gatewayError) Error() string { return "gateway token refused: " + e.reason + ": " + e.detail }
func (e *gatewayError) Unwrap() error {
	if e.reason == gatewayKeysDown {
		return ErrKeysUnavailable
	}
	return ErrNotAnAccessToken
}

// ErrKeysUnavailable: the gateway's keys cannot be read now (or are older than their maximum age), so a token cannot
// be checked: answered 503, never as a bad token, so that a client keeps a token that may well be good.
var ErrKeysUnavailable = errors.New("the gateway's keys cannot be read now")

func refuseGateway(reason, detail string) error { return &gatewayError{reason: reason, detail: detail} }

// gatewayClaims are a gateway access token's claims, every one of them.
type gatewayClaims struct {
	Issuer    string               `json:"iss"`
	Subject   string               `json:"sub"`
	Audience  string               `json:"aud"`
	Expires   int64                `json:"exp"`
	IssuedAt  int64                `json:"iat"`
	NotBefore int64                `json:"nbf"`
	JTI       string               `json:"jti"`
	ClientID  string               `json:"client_id"`
	Scope     string               `json:"scope"`
	WAG       *gatewayAgentClaims  `json:"wag"`
	Person    *gatewayPersonClaims `json:"idjag"`
	Act       *struct {
		Subject string `json:"sub"`
	} `json:"act"`
}

// gatewayAgentClaims are the "wag" object of an agent's token.
type gatewayAgentClaims struct {
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	Tenant       string `json:"tenant"`
	Workspace    string `json:"workspace"`
	AgentID      string `json:"agent_id"`
	Platform     string `json:"platform"`
	AudTenant    string `json:"aud_tenant"`
	Registration string `json:"registration"`
	Policy       string `json:"policy"`
}

// gatewayPersonClaims are the "idjag" object of a person's token.
type gatewayPersonClaims struct {
	IdentityProvider string `json:"identity_provider"`
	Issuer           string `json:"iss"`
	Subject          string `json:"sub"`
	Tenant           string `json:"tenant"`
	User             string `json:"user"`
	ClientID         string `json:"client_id"`
	Policy           string `json:"policy"`
	EmailLink        string `json:"email_link"`
}

// gateway is the verifier of the gateway's tokens.
type gateway struct {
	issuer    string
	audiences []string
	people    []config.GatewayPerson
	keys      *gatewayKeys
	logger    *slog.Logger
	now       func() time.Time
}

// NewGateway builds the authority of gateway mode from cfg (config.WAGGateway, checked already). It contacts nothing:
// the gateway's keys are fetched when the first token arrives. client fetches them (nil: http.DefaultClient).
func NewGateway(cfg *config.WAGGateway, client *http.Client, opt Options) (*Authority, error) {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	a := &Authority{issuer: cfg.RelayIssuer, logger: opt.Logger, now: opt.Now, agents: cfg.Agents}
	if cfg.LoginKey.Source != "" {
		if err := a.useKey(cfg.LoginKey, "WAG_GATEWAY_LOGIN_KEY", opt); err != nil {
			return nil, err
		}
	}
	a.gateway = &gateway{issuer: cfg.Issuer, audiences: cfg.Audiences, people: cfg.People, logger: opt.Logger, now: opt.Now,
		keys: newGatewayKeys(cfg.JWKSURL, client, opt.Now, opt.Logger, a.loginKeyClash)}
	return a, nil
}

// Gateway reports whether the authority takes a wag-gateway's tokens (gateway mode) rather than minting its own.
func (a *Authority) Gateway() bool { return a != nil && a.gateway != nil }

// GatewayIssuer is the gateway's issuer identifier; empty outside gateway mode.
func (a *Authority) GatewayIssuer() string {
	if !a.Gateway() {
		return ""
	}
	return a.gateway.issuer
}

// HasLoginKey reports whether the authority has a key for its login tokens (WAG_GATEWAY_LOGIN_KEY, in gateway mode).
func (a *Authority) HasLoginKey() bool { return a != nil && a.signer != nil }

// PeopleViaClients reports whether persons acting through a client are taken: ID-JAG on, or gateway mode with people.
func (a *Authority) PeopleViaClients() bool {
	return a.IDJAGOn() || (a.Gateway() && len(a.gateway.people) > 0)
}

// gatewayLooks reports, without checking anything, whether token says it is the gateway's (typ at+jwt, iss the
// gateway), and whether it has act.
func (g *gateway) looks(token string) (bool, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false, false
	}
	var header struct {
		Type string `json:"typ"`
	}
	var claims struct {
		Issuer string          `json:"iss"`
		Act    json.RawMessage `json:"act"`
	}
	if decodePart(parts[0], &header) != nil || header.Type != accessTokenType || decodePart(parts[1], &claims) != nil || claims.Issuer != g.issuer {
		return false, false
	}
	return true, len(claims.Act) > 0
}

// verified checks the token's signature under a key of the gateway's and its claims common to both shapes.
func (g *gateway) verified(ctx context.Context, token string) (gatewayClaims, error) {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA})
	if err != nil || len(jws.Signatures) != 1 {
		return gatewayClaims{}, refuseGateway(gatewayMalformed, "not a compact JWS signed ES256 or EdDSA")
	}
	header := jws.Signatures[0].Protected
	typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
	if _, crit := header.ExtraHeaders["crit"]; crit || typ != accessTokenType || header.KeyID == "" {
		return gatewayClaims{}, refuseGateway(gatewayMalformed, "typ is not at+jwt, a crit header, or no kid")
	}
	ctx, cancel := context.WithTimeout(ctx, gatewayFetchWait)
	defer cancel()
	key, err := g.keys.key(ctx, header.KeyID)
	if err != nil {
		return gatewayClaims{}, err
	}
	if key.Algorithm != header.Algorithm {
		return gatewayClaims{}, refuseGateway(gatewaySignature, "the key is for another algorithm")
	}
	payload, err := jws.Verify(key.Key)
	if err != nil {
		return gatewayClaims{}, refuseGateway(gatewaySignature, "the signature does not verify")
	}
	var claims gatewayClaims
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&claims); err != nil {
		return gatewayClaims{}, refuseGateway(gatewayClaimsBad, "a claim the relay does not know, or of the wrong type: "+err.Error())
	}
	return claims, g.current(claims)
}

// current: the gateway's, for an audience the relay takes, within its time, with the claims every token has.
func (g *gateway) current(claims gatewayClaims) error {
	now := g.now()
	switch {
	case claims.Issuer != g.issuer || claims.Subject == "" || claims.JTI == "" || claims.ClientID == "" || claims.IssuedAt == 0:
		return refuseGateway(gatewayClaimsBad, "iss, sub, jti, client_id or iat")
	case !slices.Contains(g.audiences, claims.Audience):
		return refuseGateway(gatewayAudience, "aud is not in WAG_GATEWAY_AUDIENCE: "+claims.Audience)
	case claims.Expires == 0 || !now.Before(time.Unix(claims.Expires, 0).Add(accessTokenSkew)) ||
		now.Add(accessTokenSkew).Before(time.Unix(claims.NotBefore, 0)):
		return refuseGateway(gatewayExpired, "outside its time")
	}
	return nil
}

// agent is the relay's agent an agent's gateway token maps to, as the configuration says now.
func (a *Authority) gatewayAgent(ctx context.Context, token string) (Agent, error) {
	claims, err := a.gateway.verified(ctx, token)
	if err != nil {
		return Agent{}, a.gateway.logged(err, claims)
	}
	w := claims.WAG
	if w == nil || claims.Person != nil || claims.Act != nil || w.Registration == "" || w.Subject == "" || w.Issuer == "" ||
		claims.Subject != w.Registration+":"+w.Subject || claims.ClientID != SubjectPrefix+w.Registration {
		return Agent{}, a.gateway.logged(refuseGateway(gatewayShape, "not an agent's token with a prefixed subject"), claims)
	}
	names := grantNames{registration: w.Registration, agentID: w.AgentID, subject: w.Subject, workspace: w.Workspace, tenant: w.Tenant}
	var found []config.WAGAgent
	for _, agent := range a.agents {
		if matchesNamed(agent, names) {
			found = append(found, agent)
		}
	}
	if len(found) != 1 {
		return Agent{}, a.gateway.logged(refuseGateway(gatewayAgentNotMapped, fmt.Sprintf("%d agents match", len(found))), claims)
	}
	agent := found[0]
	return Agent{Name: agent.Name, Registration: agent.Registration, Workspace: w.Workspace, AgentID: w.AgentID, Tenant: w.Tenant,
		Principal: agent.Principal, Targets: slices.Clone(agent.Targets), Expires: time.Unix(claims.Expires, 0)}, nil
}

// gatewayPerson is the relay's person a person's gateway token is, via its client, as the configuration says now.
func (a *Authority) gatewayPerson(ctx context.Context, token string) (PersonViaClient, error) {
	g := a.gateway
	claims, err := g.verified(ctx, token)
	if err != nil {
		return PersonViaClient{}, g.logged(err, claims)
	}
	p := claims.Person
	if p == nil || claims.WAG != nil || claims.Act == nil || claims.Act.Subject != claims.ClientID || p.ClientID != claims.ClientID ||
		p.User != claims.Subject || p.IdentityProvider == "" || p.Issuer == "" || p.Subject == "" {
		return PersonViaClient{}, g.logged(refuseGateway(gatewayShape, "not a person's token via a client"), claims)
	}
	index := slices.IndexFunc(g.people, func(person config.GatewayPerson) bool { return person.User == claims.Subject })
	if index < 0 || (g.people[index].IdentityProvider != "" && g.people[index].IdentityProvider != p.IdentityProvider) {
		return PersonViaClient{}, g.logged(refuseGateway(gatewayPersonUnlinked, "no person of the relay's is this gateway user"), claims)
	}
	return PersonViaClient{User: g.people[index].RelayUser, ClientID: claims.ClientID, Registration: p.IdentityProvider,
		Expires: time.Unix(claims.Expires, 0), Principals: slices.Clone(g.people[index].Principals)}, nil
}

// logged logs a refusal of a token whose signature held (anyone can send a bad token: those are not worth a line
// at the usual level), and answers it.
func (g *gateway) logged(err error, claims gatewayClaims) error {
	var refused *gatewayError
	if !errors.As(err, &refused) || refused.reason == gatewayKeysDown {
		// Keys that cannot be read are logged once per failed fetch (logGatewayKeys, at most every
		// gatewayFailureBackoff), not for each token they leave unchecked.
		return err
	}
	level := slog.LevelInfo
	switch refused.reason {
	case gatewayMalformed, gatewayKeyUnknown, gatewaySignature:
		level = slog.LevelDebug
	}
	g.logger.Log(context.Background(), level, logGatewayRefused, logReason, refused.reason, "detail", refused.detail, "sub", claims.Subject,
		"client_id", claims.ClientID)
	return err
}

// loginKeyClash is called with each key set fetched from the gateway: when one of its keys is the login key (the
// same public key, or the same key ID), the relay stops signing login tokens and logs an error: a key the gateway
// holds must never sign what a certificate issuer takes from the relay, nor the other way round. Otherwise the login
// key is checked (loginKeyChecked): no login token is signed before.
func (a *Authority) loginKeyClash(keys []jose.JSONWebKey) {
	if a.signer == nil {
		return
	}
	public, kid, ok := a.signer.public()
	if !ok {
		return
	}
	for _, key := range keys {
		gatewayKey, isEC := key.Key.(*ecdsa.PublicKey)
		if key.KeyID == kid || (isEC && gatewayKey.Equal(public)) {
			if !a.loginKeyRefused.Swap(true) {
				a.logger.Error("the gateway publishes the relay's login key: login tokens are no longer signed", "kid", kid)
			}
			return
		}
	}
	a.loginKeyChecked.Store(true)
}
