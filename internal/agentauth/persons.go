package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	wagconfig "github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

// An agent acting for a person (ID-JAG): a client, an AI agent's application, presents an Identity Assertion JWT
// Authorization Grant the person's identity provider issued it, authenticated as itself, and gets an access token of
// the relay's whose subject is the person (their own sign-in's user name) and whose actor (act) is the client. The
// relay then treats it as that person, via that client (internal/http).

// The refusals of a person-via-client request the relay adds to oauth-wag's (docs/GUIDE.md, "Troubleshooting WAG").
const (
	// ReasonIDJAGOff: an ID-JAG arrived and the relay takes none (IDJAG_CONFIG unset or unusable).
	ReasonIDJAGOff wag.Reason = "idjag_off"
	// ReasonClientUnknown: no client of IDJAG_CONFIG has this client_id (and it is no CIMD client the relay takes).
	ReasonClientUnknown wag.Reason = "client_unknown"
	// ReasonClientSecretInvalid: the Basic secret is not the client's.
	ReasonClientSecretInvalid wag.Reason = "client_secret_invalid"
	// ReasonClientAuthMethod: the client used a method that is not its own, two at once, or client_secret_post.
	ReasonClientAuthMethod wag.Reason = "client_auth_method"
	// ReasonResourceNotRelays: the token would be for a resource that does not front the relay.
	ReasonResourceNotRelays wag.Reason = "resource_not_relays"
)

// basicRealm is the realm of the Basic challenge on a client authentication refusal.
const basicRealm = `Basic realm="shellsetu"`

// The access token's claims for a person via a client.
const (
	claimAct   = "act"
	claimIDJAG = "idjag"
	// claimClientID, claimSub, claimIss and claimJTI are the claims (and form parameter, and log keys) of those names.
	claimClientID = "client_id"
	claimSub      = "sub"
	claimIss      = "iss"
	claimJTI      = "jti"
	// tokenUsePersonLogin is the token_use of the relay's login tokens for a person via a client at a certificate issuer.
	tokenUsePersonLogin = "person_via_client_login"
)

// IssuerTokenUsePerson is the token_use claim of the relay's login tokens for a person via a client, which the
// person-via-client role or provisioner requires.
const IssuerTokenUsePerson = tokenUsePersonLogin

// persons is the ID-JAG part of the authority: the verifier, the clients it authenticates, and the links.
type persons struct {
	verifier  *idjag.Verifier
	clients   map[string]config.IDJAGClient
	secrets   map[string]*secrethash.Hashed
	static    *cimd.Authenticator
	resolver  *cimd.Resolver
	byURL     *cimd.Authenticator
	links     []config.IDJAGLink
	resources []string
}

// unknownSecret stands in for the secret of a client without one, so that an unknown client costs a hash as a known one does.
var unknownSecret, _ = secrethash.Parse("$argon2id$v=19$m=19456,t=2,p=1$c2hlbGxzZXR1LWR1bW15LXNhbHQ$" +
	"c2hlbGxzZXR1LWR1bW15LWhhc2gtdGhhdC1tYXRjaGVzLW5vdGhpbmc")

// newPersons builds the ID-JAG part from its settings, with the authority's replay store.
func newPersons(cfg *config.IDJAG, issuer, tokenEndpoint string, cache wag.ReplayCache, now func() time.Time) (*persons, error) {
	verifier, err := idjag.FromConfig(cfg.Verifier, cfg.Registrations, wagconfig.Options{Replay: cache, Now: now})
	if err != nil {
		return nil, fmt.Errorf("IDJAG_CONFIG: %w", err)
	}
	p := &persons{verifier: verifier, clients: map[string]config.IDJAGClient{}, secrets: map[string]*secrethash.Hashed{}, links: cfg.Links,
		resources: cfg.Resources}
	for _, client := range cfg.Clients {
		p.clients[client.ClientID] = client
		if client.Auth == config.ClientAuthSecretBasic {
			p.secrets[client.ClientID], _ = secrethash.Parse(client.SecretHash)
		}
	}
	settings := cimd.DefaultSettings(issuer)
	settings.TokenEndpoint, settings.AuthMethods = tokenEndpoint, []string{cimd.AuthPrivateKeyJWT}
	if p.static, err = cimd.NewAuthenticator(&settings, cache, cimd.AuthOptions{Now: now}); err != nil {
		return nil, err
	}
	return p, p.useCIMD(cfg.CIMD, cache, now)
}

// useCIMD sets the resolver and authenticator of clients whose client_id is a URL, when IDJAG_CONFIG has cimd settings.
func (p *persons) useCIMD(raw json.RawMessage, cache wag.ReplayCache, now func() time.Time) error {
	if len(raw) == 0 {
		return nil
	}
	settings, err := cimd.ParseSettings(raw)
	if err != nil {
		return err
	}
	if p.resolver, err = cimd.NewResolver(settings, cimd.ResolverOptions{Now: now}); err != nil {
		return err
	}
	p.byURL, err = cimd.NewAuthenticator(settings, cache, cimd.AuthOptions{Now: now})
	return err
}

// PersonRequest is a token request with an ID-JAG: the grant, the form and the Authorization header as sent.
type PersonRequest struct {
	Assertion     string
	Form          url.Values
	Authorization string
	BasicUser     string
	BasicSecret   string
	BasicGiven    bool
	Resource      string
	Scope         *string
	DPoP          bool
}

// ClientRefusal reports whether err is a client authentication refusal that tried Basic, for its challenge.
func ClientRefusal(err error, request PersonRequest) (string, bool) {
	refusal := wag.AsError(err)
	if refusal == nil || refusal.Code != wag.CodeInvalidClient || !request.BasicGiven {
		return "", false
	}
	return basicRealm, true
}

// ExchangeForPerson checks a person's ID-JAG presented by an authenticated client and issues an access token for that
// person via that client, for a resource that fronts the relay. A refusal is a *wag.Error, and is logged.
func (a *Authority) ExchangeForPerson(ctx context.Context, request PersonRequest) (Token, error) {
	token, err := a.exchangeForPerson(ctx, request)
	if err != nil {
		a.logPersonRefusal(err, request)
	}
	return token, err
}

func (a *Authority) exchangeForPerson(ctx context.Context, request PersonRequest) (Token, error) {
	p := a.persons
	if p == nil {
		return Token{}, &wag.Error{Code: wag.CodeInvalidGrant, Reason: ReasonIDJAGOff, Description: "this server takes no Identity Assertion JWT Authorization Grant"}
	}
	if !a.Ready() {
		return Token{}, &wag.Error{Code: ErrorTemporarilyUnavailable, Reason: wag.ReasonInternal, Description: "the authorization server's signing key is not ready", Err: errKeyNotReady}
	}
	clientID, err := p.authenticate(ctx, request)
	if err != nil {
		return Token{}, err
	}
	result, err := p.verifier.Check(ctx, request.Assertion, idjag.Request{ClientID: clientID, Resource: request.Resource, Scope: request.Scope,
		ActorToken: request.Form.Has("actor_token"), DPoP: request.DPoP})
	if err != nil {
		return Token{}, err
	}
	return a.grantPerson(ctx, result, request.Resource)
}

// grantPerson links the grant's person, spends the grant, and issues the token.
func (a *Authority) grantPerson(ctx context.Context, result *idjag.Result, asked string) (Token, error) {
	resource, err := a.persons.resourceFor(result, asked)
	if err != nil {
		return Token{}, err
	}
	user, link, ok := a.persons.linked(result)
	if !ok {
		return Token{}, idjag.UserUnknown()
	}
	if err := a.persons.verifier.Consume(ctx, result); err != nil {
		return Token{}, err
	}
	token, err := a.issuePerson(ctx, result, user, link, resource)
	if err != nil {
		return Token{}, &wag.Error{Code: ErrorTemporarilyUnavailable, Reason: wag.ReasonInternal,
			Description: "the access token could not be signed; the grant has been used, so present a new one", Err: err}
	}
	a.logger.Info("ID-JAG accepted", keyRegistration, result.Registration, "user", user, claimClientID, result.ClientID, "idjag_user", result.User.String(),
		claimJTI, result.JTI, "scope", token.Scope, "resource", resource, "expires_in", token.ExpiresIn)
	return token, nil
}

// resourceFor is the token's audience: the one asked for, or the grant's one resource; within the grant's resources
// and fronting the relay.
func (p *persons) resourceFor(result *idjag.Result, asked string) (string, error) {
	resource := asked
	if resource == "" && len(result.Resources) == 1 {
		resource = result.Resources[0]
	}
	if resource == "" || (len(result.Resources) > 0 && !slices.Contains(result.Resources, resource)) || !slices.Contains(p.resources, resource) {
		return "", &wag.Error{Code: wag.CodeInvalidTarget, Reason: ReasonResourceNotRelays, Actor: wag.ActorPlatform,
			Description: "the token must be for one resource the grant names and this relay serves"}
	}
	return resource, nil
}

// linked is the relay's person the grant's user is, and the link that says so; by email only where the link says
// by_email (the configuration allowed it only for a registration that trusts email) and the email is verified.
func (p *persons) linked(result *idjag.Result) (string, config.IDJAGLink, bool) {
	for _, link := range p.links {
		if link.Registration != result.Registration || link.Tenant != result.User.Tenant {
			continue
		}
		if !link.ByEmail && link.Subject == result.User.Subject {
			return link.User, link, true
		}
		if link.ByEmail && result.EmailVerified && result.Email != "" && strings.EqualFold(link.Email, result.Email) {
			return link.User, link, true
		}
	}
	return "", config.IDJAGLink{}, false
}

// issuePerson signs the access token for user via the result's client, for resource, no longer than the grant had
// left (and the configured lifetime).
func (a *Authority) issuePerson(ctx context.Context, result *idjag.Result, user string, link config.IDJAGLink, resource string) (Token, error) {
	now := a.now()
	lifetime := min(a.lifetime, result.ExpiresAt.Sub(now)+accessTokenSkew)
	if lifetime <= 0 {
		return Token{}, errors.New("the grant has expired")
	}
	about := map[string]string{keyRegistration: result.Registration, claimIss: result.User.Issuer, keyTenant: result.User.Tenant,
		claimSub: result.User.Subject, claimClientID: result.ClientID}
	if link.ByEmail {
		about["email"] = strings.ToLower(link.Email)
	}
	claims := map[string]any{
		claimIss: a.issuer, claimSub: user, "aud": resource, claimClientID: result.ClientID, claimAct: map[string]string{claimSub: result.ClientID},
		claimIDJAG: about, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(lifetime).Unix(), claimJTI: randomID(),
	}
	if result.Scope != "" {
		claims["scope"] = result.Scope
	}
	signed, err := a.sign(ctx, accessTokenType, claims)
	if err != nil {
		return Token{}, err
	}
	return Token{AccessToken: signed, ExpiresIn: int(lifetime.Seconds()), Scope: result.Scope}, nil
}

// logPersonRefusal logs why a person-via-client request was refused, with the client it named (never a secret, an
// assertion or a grant).
func (a *Authority) logPersonRefusal(err error, request PersonRequest) {
	refusal := wag.AsError(err)
	if refusal == nil {
		a.logger.Info(messagePersonRefused, logReason, "internal")
		return
	}
	fields := []any{"error", refusal.Code, logReason, string(refusal.Reason), "actor", string(refusal.Actor), claimClientID, namedClient(request)}
	if refusal.Err != nil {
		fields = append(fields, logCause, refusal.Err.Error())
	}
	a.logger.Info(messagePersonRefused, fields...)
}

// messagePersonRefused is the log line of a refused person-via-client request (docs/LOGS.md).
const messagePersonRefused = "ID-JAG refused"

// namedClient is the client a request named, for the log: the Basic user or the form's client_id.
func namedClient(request PersonRequest) string {
	if request.BasicGiven {
		return request.BasicUser
	}
	return request.Form.Get(claimClientID)
}

// authenticate authenticates the request's client: HTTP Basic with a secret (client_secret_basic), or a client
// assertion (private_key_jwt: a client of IDJAG_CONFIG, or one whose client_id is a URL, through CIMD). It answers nil
// for a request with no client authentication, which the verifier refuses (client_auth_required).
func (p *persons) authenticate(ctx context.Context, request PersonRequest) (*string, error) {
	asserted := request.Form.Has("client_assertion") || request.Form.Has("client_assertion_type")
	switch {
	case request.Form.Has("client_secret"):
		return nil, clientError(ReasonClientAuthMethod, "client_secret_post is not accepted: send the client's secret with HTTP Basic")
	case request.BasicGiven && asserted, request.Authorization != "" && !request.BasicGiven:
		return nil, clientError(ReasonClientAuthMethod, "authenticate the client one way: HTTP Basic or a client assertion")
	case request.BasicGiven:
		return p.basic(request)
	case asserted:
		return p.privateKeyJWT(ctx, request)
	}
	return nil, nil
}

// basic checks a client_secret_basic client's secret against its Argon2id hash. An unknown client costs a hash too.
func (p *persons) basic(request PersonRequest) (*string, error) {
	id := request.BasicUser
	client, known := p.clients[id]
	hashed := p.secrets[id]
	if hashed == nil {
		hashed = unknownSecret
	}
	matches := hashed.Matches(request.BasicSecret)
	// One description for all three, so that the answer does not tell which clients exist; the log has the reason.
	const notAuthenticated = "the client is not authenticated"
	switch {
	case !known:
		return nil, clientError(ReasonClientUnknown, notAuthenticated)
	case client.Auth != config.ClientAuthSecretBasic:
		return nil, clientError(ReasonClientAuthMethod, notAuthenticated)
	case !matches:
		return nil, clientError(ReasonClientSecretInvalid, notAuthenticated)
	case request.Form.Get(claimClientID) != "" && request.Form.Get(claimClientID) != id:
		return nil, clientError(cimd.ReasonClientIDMismatch, "client_id is not the authenticated client")
	}
	return &id, nil
}

// privateKeyJWT checks a client assertion: a client of IDJAG_CONFIG's keys, or a CIMD client's document. The client is
// client_id, or the assertion's issuer when the form has none (the assertion's check confirms it).
func (p *persons) privateKeyJWT(ctx context.Context, request PersonRequest) (*string, error) {
	id := request.Form.Get(claimClientID)
	if id == "" {
		id = assertedIssuer(request.Form.Get("client_assertion"))
	}
	form := cloneForm(request.Form)
	form.Set(claimClientID, id)
	metadata, authenticator, err := p.clientMetadata(ctx, id)
	if err != nil {
		return nil, err
	}
	client, err := authenticator.Authenticate(ctx, form, request.Authorization != "", metadata)
	if err != nil || !client.Authenticated {
		return nil, err
	}
	return &client.ClientID, nil
}

// clientMetadata is what the client's assertion is checked against, and by which authenticator.
func (p *persons) clientMetadata(ctx context.Context, id string) (*cimd.Metadata, *cimd.Authenticator, error) {
	if strings.Contains(id, "://") {
		if p.resolver == nil {
			return nil, nil, clientError(ReasonClientUnknown, "this server takes no client whose client_id is a URL")
		}
		metadata, err := p.resolver.Resolve(ctx, id)
		return metadata, p.byURL, err
	}
	client, known := p.clients[id]
	switch {
	case !known:
		return nil, nil, clientError(ReasonClientUnknown, "this client is unknown")
	case client.Auth != config.ClientAuthPrivateKeyJWT:
		return nil, nil, clientError(ReasonClientAuthMethod, "this client authenticates with HTTP Basic")
	}
	return &cimd.Metadata{ClientID: id, AuthMethod: cimd.AuthPrivateKeyJWT, JWKS: client.JWKS, JWKSURI: client.JWKSURI,
		GrantTypes: []string{cimd.JWTBearer}}, p.static, nil
}

// assertedIssuer is a client assertion's iss, unchecked: which client to check it as.
func assertedIssuer(assertion string) string {
	parts := strings.Split(assertion, ".")
	var claims struct {
		Issuer string `json:"iss"`
	}
	if len(parts) != 3 || decodePart(parts[1], &claims) != nil {
		return ""
	}
	return claims.Issuer
}

// cloneForm is a copy of form.
func cloneForm(form url.Values) url.Values {
	copied := url.Values{}
	for key, values := range form {
		copied[key] = slices.Clone(values)
	}
	return copied
}

// clientError is a client authentication refusal: 401 invalid_client.
func clientError(reason wag.Reason, description string) *wag.Error {
	return &wag.Error{Code: wag.CodeInvalidClient, Reason: reason, Actor: wag.ActorPlatform, Description: description, HTTPStatus: 401}
}

// PersonViaClient is a person acting through a client, as an access token of the relay's says and the configuration
// still holds.
type PersonViaClient struct {
	// User is the person: their own sign-in's user name.
	User string
	// ClientID is the client acting for them.
	ClientID     string
	Registration string
	Expires      time.Time
}

// ActsForPerson reports, without checking anything, whether token says it is a person-via-client token (it has act).
func (a *Authority) ActsForPerson(token string) bool {
	parts := strings.Split(token, ".")
	var claims struct {
		Act json.RawMessage `json:"act"`
	}
	return len(parts) == 3 && decodePart(parts[1], &claims) == nil && len(claims.Act) > 0
}

// VerifyPersonToken checks a person-via-client access token: as VerifyAccessToken does an agent's, for a resource that
// fronts the relay and that IDJAG_CONFIG's verifier lists, and with a client and a link the configuration still has.
func (a *Authority) VerifyPersonToken(token string) (PersonViaClient, error) {
	p := a.persons
	if p == nil {
		return PersonViaClient{}, ErrNotAnAccessToken
	}
	claims, err := a.verifiedClaims(token)
	if err != nil || claims.Act == nil || claims.Agent != "" || !slices.Contains(p.resources, claims.Audience) ||
		claims.Act.Subject != claims.ClientID || claims.IDJAG[claimClientID] != claims.ClientID || !p.clientKnown(claims.ClientID) ||
		!p.stillLinked(claims) {
		return PersonViaClient{}, ErrNotAnAccessToken
	}
	return PersonViaClient{User: claims.Subject, ClientID: claims.ClientID, Registration: claims.IDJAG[keyRegistration],
		Expires: time.Unix(claims.Expires, 0)}, nil
}

// clientKnown: the configuration still has the client (or takes CIMD clients, for a URL).
func (p *persons) clientKnown(id string) bool {
	if strings.Contains(id, "://") {
		return p.resolver != nil
	}
	_, known := p.clients[id]
	return known
}

// stillLinked: a link of the configuration still makes the token's identity-provider user this person.
func (p *persons) stillLinked(claims accessClaims) bool {
	about := claims.IDJAG
	for _, link := range p.links {
		same := link.Registration == about[keyRegistration] && link.Tenant == about[keyTenant] && link.User == claims.Subject
		bySub := !link.ByEmail && link.Subject == about[claimSub]
		byEmail := link.ByEmail && strings.EqualFold(link.Email, about["email"])
		if same && (bySub || byEmail) {
			return true
		}
	}
	return false
}

// PersonLoginToken is a login token of the relay's for a person via a client at a certificate issuer (the
// person-via-client role or provisioner): ES256 under the relay's key, for audience, valid for a minute, token_use
// person_via_client_login, sub the person, act the client, and the principals the person policy gives them.
func (a *Authority) PersonLoginToken(ctx context.Context, person PersonViaClient, audience string, principals []string) (string, error) {
	now := a.now()
	return a.sign(ctx, "JWT", map[string]any{
		claimIss: a.issuer, claimSub: person.User, "aud": audience, "iat": now.Unix(), "nbf": now.Unix(),
		"exp": now.Add(issuerTokenLifetime).Unix(), claimJTI: randomID(), "token_use": tokenUsePersonLogin,
		claimAct: map[string]string{claimSub: person.ClientID}, claimClientID: person.ClientID, "principals": strings.Join(principals, ","),
		keyRegistration: person.Registration,
	})
}

// clientAssertionAlgorithms are the algorithms a private_key_jwt client may sign its assertion with.
var clientAssertionAlgorithms = []string{"ES256", "ES384", "EdDSA", "RS256", "PS256"}
