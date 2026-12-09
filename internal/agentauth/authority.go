// Package agentauth is the relay's authorization server for AI agents that present a Workload Authorization Grant
// (draft-carleton-workload-authz-grant; docs/GUIDE.md, "AI agents with WAG"). An agent sends a short-lived grant from
// a registered issuer to the token endpoint as an RFC 7523 JWT bearer assertion, with the resource it wants; the
// grant is checked by oauth-wag (signature, typ, audience, lifetime, tenant pin, policy, single use) and exchanged
// for a short-lived access token of the relay's own, for that resource only. No refresh token, no client
// authentication. Neither the grant nor the access token is ever logged.
package agentauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	wagconfig "github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/metadata"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/redis/go-redis/v9"

	"github.com/cb-sigma/shellsetu/internal/certs/kms"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// The OAuth values this authorization server speaks.
const (
	// GrantTypeJWTBearer is RFC 7523's grant type, the only one accepted.
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// GrantProfileWAG is how the metadata says the JWT bearer grant takes Workload Authorization Grants.
	GrantProfileWAG = "urn:ietf:params:oauth:grant-profile:wag"
	// ErrorTemporarilyUnavailable is the OAuth error for a refusal that says nothing about the grant: try again.
	ErrorTemporarilyUnavailable = wag.CodeTemporarilyUnavailable
	// accessTokenType is the access token's typ (RFC 9068).
	accessTokenType = "at+jwt"
	// JWKSPath and MetadataPath are where the key set and the RFC 8414 metadata are served.
	JWKSPath = "/.well-known/jwks.json"
	// OpenIDConfigurationPath is the discovery document of the relay as the issuer of its login tokens: what step-ca's
	// OIDC provisioner and Vault's JWT auth (oidc_discovery_url) read its keys from.
	OpenIDConfigurationPath = "/.well-known/openid-configuration"
	MetadataPath            = "/.well-known/oauth-authorization-server"
	// messageRefused is the log line of a refused grant or token request (docs/LOGS.md).
	messageRefused = "WAG refused"
	// keyRegistration names the matched issuer registration, in the log and in the access token's wag claim.
	keyRegistration = "registration"
	// logCause and logReason are the refusal log's fields (docs/LOGS.md, "WAG refused").
	logCause     = "cause"
	logReason    = "reason"
	keyAgentID   = "agent_id"
	keySubject   = "subject"
	keyWorkspace = "workspace"
	keyTenant    = "tenant"
	// replayCapacity bounds the grant identifiers remembered in memory.
	replayCapacity = 200_000
	// keyRetry is how often a key service's public key is asked for until it answers.
	keyRetry = 30 * time.Second
)

// Authority exchanges grants for access tokens.
type Authority struct {
	issuer    string
	perMinute int
	agents    []config.WAGAgent
	// resources are the resources each registration lists, by its id: an access token's only audiences.
	resources map[string][]string
	// relayResources are the audiences the relay's own agent API takes (WAG_RELAY_RESOURCES).
	relayResources []string
	lifetime       time.Duration
	validator      *wag.Validator
	signer         signer
	service        *serviceSigner
	logger         *slog.Logger
	now            func() time.Time
	// persons is the ID-JAG part (IDJAG_CONFIG); nil when off.
	persons *persons
	// policy is the external policy decision point (POLICY_DECISION_POINT), asked before a token is issued; nil when
	// off.
	policy *policy.Point
	// gateway, in gateway mode, verifies the wag-gateway's tokens (gateway.go); nil otherwise. loginKeyRefused is set
	// once the gateway was seen publishing the login key; loginKeyChecked once a key set fetched from the gateway was
	// seen not to, and no login token is signed before.
	gateway         *gateway
	loginKeyRefused atomic.Bool
	loginKeyChecked atomic.Bool
}

// Options are what New needs besides the configuration.
type Options struct {
	// Logger receives the accepted and refused grants; nil is slog.Default().
	Logger *slog.Logger
	// Now overrides the clock (tests).
	Now func() time.Time
	// KeyBackend overrides the key service of a key that is not a file (tests).
	KeyBackend kms.Backend
	// IDJAG, when set, turns on agents acting for a person (config.IDJAG, checked already).
	IDJAG *config.IDJAG
	// Policy, when set, is asked whether each token may be issued (POLICY_DECISION_POINT).
	Policy *policy.Point
}

// New builds the authority from cfg (config.WAG, checked already). It contacts nothing: issuers' key sets are read
// when the first grant arrives, and a key service's public key once Start runs.
func New(cfg *config.WAG, opt Options) (*Authority, error) {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	cache, err := replayCache(cfg)
	if err != nil {
		return nil, err
	}
	validator, err := wagconfig.New(config.VerifierJSON(cfg), cfg.Registrations, wagconfig.Options{Replay: cache, Now: opt.Now})
	if err != nil {
		return nil, fmt.Errorf("WAG_CONFIG: %w", err)
	}
	a := &Authority{issuer: cfg.Issuer, perMinute: cfg.TokenRequestsPerMinute, lifetime: cfg.TokenLifetime, validator: validator,
		logger: opt.Logger, now: opt.Now, agents: cfg.Agents, resources: config.RegistrationResources(cfg.Registrations),
		relayResources: cfg.RelayResources, policy: opt.Policy}
	if err := a.useKey(cfg.SigningKey, "RELAY_SIGNING_KEY", opt); err != nil {
		return nil, err
	}
	if opt.IDJAG != nil {
		// ID-JAG that cannot be built is off; WAG is not affected.
		if a.persons, err = newPersons(opt.IDJAG, cfg.Issuer, cfg.TokenEndpoint, cache, opt.Now); err != nil {
			a.persons = nil
			opt.Logger.Warn("ID-JAG is off: it cannot be built (WAG is not affected)", "cause", err.Error())
		}
	}
	return a, nil
}

// IDJAGOn reports whether the authority takes ID-JAGs (IDJAG_CONFIG).
func (a *Authority) IDJAGOn() bool { return a != nil && a.persons != nil }

// replayCache is where grant identifiers are remembered: Redis when set, this relay's memory otherwise.
func replayCache(cfg *config.WAG) (wag.ReplayCache, error) {
	if !cfg.ReplayRedis.IsSet() {
		return replay.NewMemory(replayCapacity), nil
	}
	options, err := redisOptions(cfg.ReplayRedis.Reveal())
	if err != nil {
		return nil, err
	}
	return replay.NewRedis(redis.NewClient(options), "shellsetu:wag:"), nil
}

// redisOptions are the replay store's client options from its URL. Never retried: a SET NX that reached Redis and is
// sent again answers "already there", a replay that was not one.
func redisOptions(address string) (*redis.Options, error) {
	options, err := redis.ParseURL(address)
	if err != nil {
		return nil, errors.New("WAG_REPLAY_REDIS_URL cannot be used")
	}
	options.MaxRetries = -1
	return options, nil
}

// useKey sets the signer: the file's key, or the key service's, whose public half Start reads.
func (a *Authority) useKey(key config.RelaySigningKey, setting string, opt Options) error {
	if key.Source == config.KeySourceFile {
		if key.Private == nil {
			return errors.New(setting + ": no key was read")
		}
		a.signer = newFileSigner(key.Private.Key())
		return nil
	}
	backend := opt.KeyBackend
	if backend == nil {
		backend = kms.New(key.Source, key.Ref)
	}
	if backend == nil {
		return fmt.Errorf("%s: this build has no %s support", setting, key.Source)
	}
	a.service = &serviceSigner{backend: backend, logger: opt.Logger}
	a.signer = a.service
	return nil
}

// Start reads a key service's public key in the background until it answers or ctx ends. Nothing for a file key.
func (a *Authority) Start(ctx context.Context) {
	if a.service != nil {
		go a.service.start(ctx, keyRetry)
	}
	if a.gateway != nil {
		go a.gateway.keys.prefetch()
	}
}

// Ready reports whether the signing key's public half is known (always, for a file key); never without a key, or
// with a login key the gateway publishes.
func (a *Authority) Ready() bool {
	if a.signer == nil || a.loginKeyRefused.Load() {
		return false
	}
	_, _, ok := a.signer.public()
	return ok
}

// RequestsPerMinute bounds the token requests from one client network in a minute (WAG_TOKEN_REQUESTS_PER_MINUTE).
func (a *Authority) RequestsPerMinute() int { return a.perMinute }

// Issuer is the relay's issuer identifier.
func (a *Authority) Issuer() string { return a.issuer }

// Token is an issued access token and what the response says about it.
type Token struct {
	AccessToken string
	ExpiresIn   int
	Scope       string
}

// Exchange checks the grant for resource (and scope, when asked) and issues an access token. A refusal is a
// *wag.Error whose Code is the OAuth error and whose Description may be shown to the caller.
func (a *Authority) Exchange(ctx context.Context, assertion, resource string, scope *string) (Token, error) {
	if a.gateway != nil {
		// No token endpoint in gateway mode (it is not routed); never a token, whatever calls.
		return Token{}, &wag.Error{Code: wag.CodeInvalidGrant, Reason: wag.ReasonInternal, Description: "this relay issues no access tokens: its gateway does"}
	}
	if !a.Ready() {
		return Token{}, &wag.Error{Code: ErrorTemporarilyUnavailable, Reason: wag.ReasonInternal, Description: "the authorization server's signing key is not ready", Err: ErrKeyNotReady}
	}
	if resource != "" && !httpsResource(resource) {
		refusal := &wag.Error{Code: "invalid_target", Reason: wag.ReasonResourceNotAllowed, Description: "the resource must be an absolute https URI without a fragment"}
		a.logRefusal(refusal)
		return Token{}, refusal
	}
	grant, agent, scopes, err := a.allowedGrant(ctx, assertion, resource, scope)
	if err != nil {
		return Token{}, err
	}
	token, err := a.issue(ctx, grant, agent.Name, resource, scopes)
	if err != nil {
		a.logger.Error("a WAG was accepted but no access token could be signed", keyRegistration, grant.Registration, logCause, err.Error())
		return Token{}, &wag.Error{Code: ErrorTemporarilyUnavailable, Reason: wag.ReasonInternal,
			Description: "the access token could not be signed; the grant has been used, so present a new one", Err: err}
	}
	a.logger.Info("WAG accepted", keyRegistration, grant.Registration, "agent", grant.Agent.String(), "agent_name", agent.Name, "workspace", grant.Workspace,
		"agent_id", grant.AgentID, "platform", grant.Platform, "jti", grant.JTI, "scope", token.Scope, "resource", resource,
		"expires_in", token.ExpiresIn)
	return token, nil
}

// allowedGrant runs oauth-wag's whole contract for the grant (wag.Validator.Verify, in its steps) with the relay's
// own rules and the external policy before the grant is spent: its checks, its registration's policy, the agent it
// maps to, the policy decision point, and only then its jti. A grant refused at any step is not spent. A refusal is
// logged.
func (a *Authority) allowedGrant(ctx context.Context, assertion, resource string, scope *string) (*wag.Grant, config.WAGAgent, []string, error) {
	grant, err := a.validator.Check(ctx, assertion)
	if err != nil {
		a.logRefusal(err)
		return nil, config.WAGAgent{}, nil, err
	}
	registration, ok := a.validator.Registration(grant.Registration)
	if !ok || registration.Policy == nil {
		err = &wag.Error{Code: wag.CodeServerError, Reason: wag.ReasonInternal, Actor: wag.ActorAdministrator, Description: "registration has no policy"}
		a.logRefusal(err)
		return nil, config.WAGAgent{}, nil, err
	}
	// The relay's validator always requires a resource (config.VerifierJSON).
	scopes, err := registration.Policy.Authorize(grant, resource, true, scope)
	if err != nil {
		a.logRefusal(err)
		return nil, config.WAGAgent{}, nil, err
	}
	agent, ok := a.mapAgent(grant)
	if !ok {
		refusal := notMapped(grant)
		// What the grant says about the agent (never the grant itself), for the administrator to map it.
		a.logRefusal(refusal, keyRegistration, grant.Registration, keyAgentID, grant.AgentID, "sub", grant.Subject, keyWorkspace, grant.Workspace,
			keyTenant, grant.Agent.Tenant)
		return nil, config.WAGAgent{}, nil, refusal
	}
	ask := tokenAsk(policy.SubjectAgent, SubjectPrefix+agent.Name, resource, policy.Context{ClientID: grant.Registration, Registration: grant.Registration, Scopes: scopes})
	if err := a.policyAllows(ctx, ask); err != nil {
		a.logRefusal(err, "agent_name", agent.Name)
		return nil, config.WAGAgent{}, nil, err
	}
	if err := a.validator.Consume(ctx, grant); err != nil {
		a.logRefusal(err)
		return nil, config.WAGAgent{}, nil, err
	}
	return grant, agent, scopes, nil
}

// RefuseRequest logs a token request refused before its grant was looked at (a malformed request), as a grant's
// refusal is logged: the OAuth error and why, never the request.
func (a *Authority) RefuseRequest(code, description string) {
	a.logger.Info(messageRefused, "error", code, logReason, "request_invalid", "actor", string(wag.ActorPlatform), logCause, description)
}

// httpsResource reports whether resource is an absolute https URI without a fragment (RFC 8707), naming a host.
func httpsResource(resource string) bool {
	parsed, err := url.Parse(resource)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && !strings.Contains(resource, "#")
}

// logRefusal logs why a grant was refused: its reason code and who must act, never the grant.
func (a *Authority) logRefusal(err error, about ...any) {
	refusal := wag.AsError(err)
	if refusal == nil {
		a.logger.Info(messageRefused, logReason, "internal")
		return
	}
	fields := []any{"error", refusal.Code, logReason, string(refusal.Reason), "actor", string(refusal.Actor)}
	if refusal.Err != nil {
		fields = append(fields, logCause, refusal.Err.Error())
	}
	a.logger.Info(messageRefused, append(fields, about...)...)
}

// issue signs the access token: for resource only, as long as the configured lifetime, never longer than the grant
// could be presented by much.
func (a *Authority) issue(ctx context.Context, grant *wag.Grant, name, resource string, scopes []string) (Token, error) {
	now := a.now()
	scope := strings.Join(scopes, " ")
	claims := map[string]any{
		"iss": a.issuer, "sub": SubjectPrefix + name, "agent": name, "aud": resource, "client_id": grant.Registration,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(a.lifetime).Unix(), "jti": randomID(),
		"wag": map[string]string{keyRegistration: grant.Registration, keyTenant: grant.Agent.Tenant, keyWorkspace: grant.Workspace,
			keyAgentID: grant.AgentID, keySubject: grant.Subject, "platform": grant.Platform},
	}
	if scope != "" {
		claims["scope"] = scope
	}
	signed, err := a.sign(ctx, accessTokenType, claims)
	if err != nil {
		return Token{}, err
	}
	return Token{AccessToken: signed, ExpiresIn: int(a.lifetime.Seconds()), Scope: scope}, nil
}

// sign writes claims as an ES256 JWT of type typ under the relay's key.
func (a *Authority) sign(ctx context.Context, typ string, claims map[string]any) (string, error) {
	if a.gateway != nil && a.signer != nil && !a.loginKeyCheckedNow() {
		return "", ErrKeyNotReady
	}
	if !a.Ready() {
		return "", ErrKeyNotReady
	}
	_, kid, _ := a.signer.public()
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": typ, "kid": kid})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature, err := a.signer.sign(ctx, digestOf(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// loginKeyCheckedNow checks the login key again against the gateway's keys held now (a key service's key is known only
// once it has answered), and reports whether it was ever checked against a key set fetched from the gateway: until
// then the relay cannot tell whether the gateway publishes it, and signs no login token.
func (a *Authority) loginKeyCheckedNow() bool {
	if a.gateway.keys.everFetched() {
		a.loginKeyClash(a.gateway.keys.current())
	}
	return a.loginKeyChecked.Load()
}

// JWKS is the relay's public key set; ok is false until the key is known.
func (a *Authority) JWKS() (map[string]any, bool) {
	if !a.Ready() {
		return nil, false
	}
	key, kid, _ := a.signer.public()
	return map[string]any{"keys": []map[string]string{jwk(key, kid)}}, true
}

// Metadata is the RFC 8414 authorization server metadata.
func (a *Authority) Metadata() map[string]any {
	base := map[string]any{"jwks_uri": a.issuer + JWKSPath, "response_types_supported": []string{}}
	options := metadata.ASOptions{Base: base, Profiles: []string{metadata.ProfileWAG}}
	if a.persons != nil {
		options.Profiles = append(options.Profiles, metadata.ProfileIDJAG)
		options.CIMD = a.persons.resolver != nil
		base["token_endpoint_auth_methods_supported"] = []string{config.ClientAuthSecretBasic, config.ClientAuthPrivateKeyJWT}
		base["token_endpoint_auth_signing_alg_values_supported"] = clientAssertionAlgorithms
	}
	doc, err := metadata.AuthorizationServer(a.issuer, a.issuer+config.WAGTokenPath, options)
	if err != nil {
		// The issuer was checked when the settings were read; this cannot happen, but say nothing wrong if it does.
		return map[string]any{"issuer": a.issuer}
	}
	return doc
}

// OpenIDConfiguration is the relay's discovery document as the issuer of the login tokens it makes for certificate
// issuers (IssuerToken): where its keys are, and that it signs ES256. It is no sign-in service: it has no
// authorization endpoint.
func (a *Authority) OpenIDConfiguration() map[string]any {
	return map[string]any{
		"issuer": a.issuer, "jwks_uri": a.issuer + JWKSPath, "id_token_signing_alg_values_supported": []string{"ES256"},
		"response_types_supported": []string{"id_token"}, "subject_types_supported": []string{"public"},
	}
}

// randomID is a fresh, unguessable token identifier.
func randomID() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
