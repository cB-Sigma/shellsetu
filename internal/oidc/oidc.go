// Package oidc verifies the tokens of one OpenID Connect issuer: it reads the issuer's discovery document and signing
// keys (both cached) and checks a token's signature, issuer, audience and validity period. It has no dependencies
// beyond the standard library and accepts RS256 only, which is what Entra ID and most issuers sign with.
package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrInvalidToken is returned for a token that is not a valid token of the issuer for this audience. The wrapped
// text says which check failed; it never contains the token.
var ErrInvalidToken = errors.New("invalid token")

// ErrUnavailable is returned when the issuer's discovery document or keys cannot be read and nothing usable is
// cached: the token may well be good, it just cannot be checked now.
var ErrUnavailable = errors.New("the sign-in service can't be reached")

const (
	// metadataFor is how long a discovery document is used before it is read again.
	metadataFor = time.Hour
	// keysFor is how long the signing keys are used before they are read again.
	keysFor = 5 * time.Minute
	// keysStaleFor is how long the last keys keep verifying tokens while the issuer cannot be reached.
	keysStaleFor = 6 * time.Hour
	// refreshGap is the least time between two key fetches caused by tokens that name an unknown key, so that forged
	// tokens cannot make the relay call the issuer on every request.
	refreshGap = 30 * time.Second
	// retryGap is the least time between two attempts to read the keys while none could be read at all.
	retryGap = 5 * time.Second
	// skew is the clock difference allowed when checking exp and nbf.
	skew = 60 * time.Second
	// maxToken is the longest token looked at.
	maxToken = 16 << 10
	// maxDocument is the largest discovery document or key set read.
	maxDocument = 1 << 20
)

// Metadata is what the relay and the page need from the issuer's discovery document.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// Claims is what a verified token says.
type Claims struct {
	// Subject is the token's "sub".
	Subject string
	// Principal is the person's stable ID at the issuer, which a user claim (a sign-in address an administrator can
	// change) is not: "oid" at Entra ID (where "sub" differs per application), "sub" elsewhere. What agent limits
	// are kept per, and what the agent log lines and events name beside the user.
	Principal string
	// User is the value of the configured user claim: the person's sign-in address.
	User string
	// Expires is the token's "exp".
	Expires time.Time
	// CLI is true for a command-line client's token (Options.CLIAudience), the agent app's included.
	CLI bool
	// Agent is true for a token of the agent app (Options.AgentClientID) that holds Options.AgentRole: the
	// credential, not the client's word, says an agent is asking (docs/GUIDE.md, "Agents").
	Agent bool
	// Identity is the value of Options.IdentityClaim, which the mesh access check compares with the e-mail address
	// the mesh holds for a device's owner. Empty when that claim is not configured, absent or not a string, and
	// whenever the token's "email_verified" is anything but the JSON boolean true: an address the issuer has not
	// verified identifies nobody.
	Identity string
	// EmailVerified is true only when the token's "email_verified" is the JSON boolean true: the string "true", any
	// other value, or no such claim is false.
	EmailVerified bool
	// kept are the claims named in Options.KeepClaims that the token has, as they were written (for Has).
	kept map[string]json.RawMessage
}

// Has reports whether the token's claim name is value, or, when the claim is an array (groups, roles), whether
// value is one of its strings. Only claims named in Options.KeepClaims are known; any other is false. A number, a
// boolean, an object or an array that holds anything but strings never matches.
func (c Claims) Has(name, value string) bool {
	raw, ok := c.kept[name]
	if !ok || value == "" {
		return false
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == value
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	return slices.Contains(list, value)
}

// Options configures a Provider.
type Options struct {
	// Issuer is the issuer's URL, exactly as in a token's "iss".
	Issuer string
	// Audience must be among a token's "aud".
	Audience string
	// ClientID is the page's client ID. When set, a token for Audience that names an authorized party ("azp") must
	// name this one (OpenID Connect Core 3.1.3.7): another client's token for the page's audience is refused.
	ClientID string
	// CLIAudience, when set, is taken in "aud" too, but only in a command-line token bound to this relay, issued to
	// CLIClientID (CLIBinding: the issuer's rules, Entra ID's or the standard ones; config.CLISignIn).
	CLIAudience string
	CLIClientID string
	// AgentClientID, when set with the command-line sign-in, is the agent app's client: its tokens are bound exactly
	// as the command-line client's (same audience, same issuer rules) and come back as Claims.Agent
	// (OIDC_AGENT_CLIENT_ID).
	AgentClientID string
	// AgentRole, when set, is a value the agent token's "roles" (or else "groups") claim must hold; an agent token
	// without it is refused (OIDC_AGENT_ROLE).
	AgentRole string
	// MaxAuthAge, when above zero, is the oldest sign-in taken: a token whose "auth_time" is older, or that has
	// none, is refused (OIDC_MAX_AUTH_AGE).
	MaxAuthAge time.Duration
	// UserClaim names the claim returned as Claims.User; a token without it is refused.
	UserClaim string
	// IdentityClaim, when set, names the claim returned as Claims.Identity (MESH_IDENTITY_CLAIM). A token without it
	// is not refused: it just has no identity a mesh can match.
	IdentityClaim string
	// RequireEmailVerified: the identity counts only when the token says "email_verified": true
	// (MESH_REQUIRE_EMAIL_VERIFIED). Without it, a missing claim is accepted and only a false one refused.
	RequireEmailVerified bool
	// KeepClaims names the claims Claims.Has can answer for (LOCAL_CA_REQUIRED_CLAIM's); the others are not kept.
	KeepClaims []string
	// Client makes the requests; nil means a client with a 10-second timeout.
	Client *http.Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Provider verifies tokens of one issuer. It is safe for concurrent use.
//
// Nothing is fetched while the lock is held, and a fetch does not belong to the request that started it: it runs on
// its own, once at a time per document, and requests that can be answered from what is cached never wait for it. So
// an issuer that stops answering slows nobody down while the last keys are still usable.
type Provider struct {
	options Options
	// entra: the issuer is Entra ID (IsEntra).
	entra bool
	// cli is what a command-line token must show; nil without the command-line sign-in.
	cli *CLIBinding

	mu sync.Mutex
	// metadata is the last discovery document read, at metadataAt; metadataTried is when reading it was last tried.
	metadata      *Metadata
	metadataAt    time.Time
	metadataTried time.Time
	metadataRead  *flight
	// keys are the last signing keys read, at keysAt; keysTried is when reading them was last tried.
	keys      map[string]*rsa.PublicKey
	keysAt    time.Time
	keysTried time.Time
	keysRead  *flight
}

// flight is one fetch under way; done is closed when it has ended, and err then says how.
type flight struct {
	done chan struct{}
	err  error
}

// wait blocks until the fetch has ended or ctx has, whichever is first.
func (f *flight) wait(ctx context.Context) error {
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// noRedirects makes a client answer a redirect as it is: the issuer's documents are where they are said to be.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// New returns a Provider. It makes no request until it is first used.
func New(options Options) *Provider {
	if options.Client == nil {
		options.Client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirects}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	options.Issuer = strings.TrimRight(options.Issuer, "/")
	provider := &Provider{options: options, entra: IsEntra(options.Issuer)}
	if options.CLIAudience != "" && options.CLIClientID != "" {
		provider.cli = &CLIBinding{
			Entra: IsEntra(options.Issuer), Audience: options.CLIAudience, ClientID: options.CLIClientID, AgentClientID: options.AgentClientID,
		}
	}
	return provider
}

// Metadata returns the issuer's discovery document, read at most once an hour. An old document is returned at once
// while a new one is read in the background, tried again every refreshGap while the issuer cannot be reached. Only
// when none has ever been read does the caller wait for the fetch, and get ErrUnavailable when it fails.
func (p *Provider) Metadata(ctx context.Context) (Metadata, error) {
	p.mu.Lock()
	now := p.options.Now()
	if p.metadata != nil {
		metadata := *p.metadata
		if now.Sub(p.metadataAt) >= metadataFor && now.Sub(p.metadataTried) >= refreshGap {
			p.readMetadataLocked(now)
		}
		p.mu.Unlock()
		return metadata, nil
	}
	if p.metadataRead == nil && !p.metadataTried.IsZero() && now.Sub(p.metadataTried) < retryGap {
		p.mu.Unlock()
		return Metadata{}, fmt.Errorf("%w: its discovery document could not be read a moment ago", ErrUnavailable)
	}
	reading := p.readMetadataLocked(now)
	p.mu.Unlock()
	if err := reading.wait(ctx); err != nil {
		return Metadata{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	metadata, _ := p.Known()
	return metadata, nil
}

// Known returns the discovery document if one has been read, without making a request.
func (p *Provider) Known() (Metadata, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.metadata == nil {
		return Metadata{}, false
	}
	return *p.metadata, true
}

// fetchWait bounds one background read of the discovery document or the keys.
const fetchWait = 15 * time.Second

// readMetadataLocked starts reading the discovery document, unless that is under way, and returns the fetch.
func (p *Provider) readMetadataLocked(now time.Time) *flight {
	if p.metadataRead != nil {
		return p.metadataRead
	}
	reading := &flight{done: make(chan struct{})}
	p.metadataRead, p.metadataTried = reading, now
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), fetchWait)
		defer cancel()
		var metadata Metadata
		err := p.fetch(ctx, p.options.Issuer+"/.well-known/openid-configuration", &metadata)
		if err == nil {
			err = p.checkMetadata(metadata)
		}
		p.mu.Lock()
		if err == nil {
			p.metadata, p.metadataAt = &metadata, p.options.Now()
		}
		p.metadataRead = nil
		p.mu.Unlock()
		reading.err = err
		close(reading.done)
	}()
	return reading
}

// checkMetadata refuses a discovery document that is not this issuer's or that points somewhere a page must not be
// sent: every endpoint has to be https (http only on the issuer's own loopback address, for tests and development).
func (p *Provider) checkMetadata(metadata Metadata) error {
	if strings.TrimRight(metadata.Issuer, "/") != p.options.Issuer {
		return fmt.Errorf("the discovery document names issuer %q, not %q", metadata.Issuer, p.options.Issuer)
	}
	required := map[string]string{
		"authorization_endpoint": metadata.AuthorizationEndpoint,
		"token_endpoint":         metadata.TokenEndpoint,
		"jwks_uri":               metadata.JWKSURI,
	}
	for name, value := range required {
		if !p.endpointAllowed(value) {
			return fmt.Errorf("the discovery document's %s is missing or not https", name)
		}
	}
	if metadata.EndSessionEndpoint != "" && !p.endpointAllowed(metadata.EndSessionEndpoint) {
		return errors.New("the discovery document's end_session_endpoint is not https")
	}
	return nil
}

func (p *Provider) endpointAllowed(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	issuer, err := url.Parse(p.options.Issuer)
	return err == nil && issuer.Scheme == "http" && parsed.Scheme == "http" && parsed.Host == issuer.Host
}

// fetch GETs a JSON document into out.
func (p *Provider) fetch(ctx context.Context, address string, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	response, err := p.options.Client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s answered %d", address, response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, maxDocument)).Decode(out)
}

// header is a token's first part.
type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

// audience is "aud": one string or a list.
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// ErrSignInTooOld is the refusal of a token whose sign-in is older than MaxAuthAge, or that does not say when it was
// ("auth_time"); it wraps ErrInvalidToken, so that the relay can tell the person why.
var ErrSignInTooOld = fmt.Errorf("%w: the sign-in is too old, or its token does not say when it was made (auth_time)", ErrInvalidToken)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidToken, fmt.Sprintf(format, args...))
}

// Verify checks token and returns what it says. The error wraps ErrInvalidToken when the token is to be refused, and
// ErrUnavailable when the issuer's keys could not be read.
func (p *Provider) Verify(ctx context.Context, token string) (Claims, error) {
	if len(token) > maxToken {
		return Claims{}, invalid("too long")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, invalid("not a signed token")
	}
	var head header
	if err := decodePart(parts[0], &head); err != nil {
		return Claims{}, invalid("unreadable header")
	}
	if head.Algorithm != "RS256" {
		return Claims{}, invalid("signed with %q, not RS256", head.Algorithm)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, invalid("unreadable signature")
	}
	key, err := p.key(ctx, head.KeyID)
	if err != nil {
		return Claims{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return Claims{}, invalid("the signature does not verify")
	}
	var claims map[string]json.RawMessage
	if err := decodePart(parts[1], &claims); err != nil {
		return Claims{}, invalid("unreadable claims")
	}
	return p.check(claims)
}

func decodePart(part string, out any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// check applies the claim rules to a token whose signature verified.
func (p *Provider) check(claims map[string]json.RawMessage) (Claims, error) {
	if issuer := stringClaim(claims, "iss"); strings.TrimRight(issuer, "/") != p.options.Issuer || issuer == "" {
		return Claims{}, invalid("issued by someone else")
	}
	var audiences audience
	if raw, ok := claims["aud"]; ok {
		_ = json.Unmarshal(raw, &audiences)
	}
	cli := !contains(audiences, p.options.Audience)
	agent, err := p.checkParty(claims, cli)
	if err != nil {
		return Claims{}, err
	}
	now := p.options.Now()
	if err := p.checkAuthAge(claims, now); err != nil {
		return Claims{}, err
	}
	expires, ok := timeClaim(claims, "exp")
	if !ok {
		return Claims{}, invalid("no expiry")
	}
	if !now.Before(expires.Add(skew)) {
		return Claims{}, invalid("expired")
	}
	if _, stated := claims["nbf"]; stated {
		notBefore, ok := timeClaim(claims, "nbf")
		if !ok {
			return Claims{}, invalid("unreadable nbf")
		}
		if now.Before(notBefore.Add(-skew)) {
			return Claims{}, invalid("not valid yet")
		}
	}
	user := strings.TrimSpace(stringClaim(claims, p.options.UserClaim))
	if user == "" {
		return Claims{}, invalid("no %s claim", p.options.UserClaim)
	}
	return Claims{
		Subject: stringClaim(claims, "sub"), Principal: p.principal(claims), User: user, Expires: expires, CLI: cli, Agent: agent, Identity: p.identity(claims),
		EmailVerified: trueClaim(claims, claimEmailVerified), kept: p.keep(claims),
	}, nil
}

// principal is the stable ID of the person a token is for: "oid" at Entra ID when the token has it, else "sub".
func (p *Provider) principal(claims map[string]json.RawMessage) string {
	if p.entra {
		if oid := stringClaim(claims, "oid"); oid != "" {
			return oid
		}
	}
	return stringClaim(claims, "sub")
}

// claimEmailVerified is the claim by which the issuer says it has verified the e-mail address it gave.
const claimEmailVerified = "email_verified"

// identity is the configured identity claim's value, or "" when there is none or the issuer says the address it
// gave is not verified: an "email_verified" claim that is present and is not the JSON boolean true (the string "true"
// is not, as for EmailVerified), or, with RequireEmailVerified, one that is absent.
func (p *Provider) identity(claims map[string]json.RawMessage) string {
	if p.options.IdentityClaim == "" {
		return ""
	}
	if _, ok := claims[claimEmailVerified]; (ok || p.options.RequireEmailVerified) && !trueClaim(claims, claimEmailVerified) {
		return ""
	}
	// Not trimmed or changed in any way: the mesh compares it byte for byte (but for ASCII case).
	return stringClaim(claims, p.options.IdentityClaim)
}

// keep picks the claims named in Options.KeepClaims; nil when none is named or present.
func (p *Provider) keep(claims map[string]json.RawMessage) map[string]json.RawMessage {
	var kept map[string]json.RawMessage
	for _, name := range p.options.KeepClaims {
		if raw, ok := claims[name]; ok {
			if kept == nil {
				kept = map[string]json.RawMessage{}
			}
			kept[name] = raw
		}
	}
	return kept
}

// trueClaim is true only when the claim is the JSON boolean true.
func trueClaim(claims map[string]json.RawMessage, name string) bool {
	var value bool
	raw, ok := claims[name]
	return ok && json.Unmarshal(raw, &value) == nil && value
}

// checkParty refuses a token that is not for this relay's page, nor the command-line client's or the agent app's for
// this relay (cli): the page's audience from another authorized party, or a command-line token that is not bound
// (CLIBinding: the audience says which relay, the authorized party that this relay's own client asked for it). It
// reports whether the token is the agent app's.
func (p *Provider) checkParty(claims map[string]json.RawMessage, cli bool) (bool, error) {
	if !cli {
		return false, p.checkPageParty(claims)
	}
	if p.cli == nil {
		return false, invalid("meant for another audience")
	}
	if problem := p.cli.Problem(claims); problem != "" {
		return false, invalid("not a command-line token for this relay (%s)", problem)
	}
	if err := p.checkCLIIdentity(claims); err != nil {
		return false, err
	}
	agent := p.cli.IsAgent(claims)
	if agent && p.options.AgentRole != "" && !holdsRole(claims, p.options.AgentRole) {
		return false, invalid("an agent token without the role %s", p.options.AgentRole)
	}
	return agent, nil
}

// checkCLIIdentity refuses a command-line or agent token without a stable user ID ("oid" at Entra ID, "sub"
// elsewhere), and at Entra ID one that is not a member's (entraMember): strictly for the agent app's.
func (p *Provider) checkCLIIdentity(claims map[string]json.RawMessage) error {
	stable := "sub"
	if p.cli.Entra {
		stable = "oid"
		if err := p.entraMember(claims, p.cli.IsAgent(claims)); err != nil {
			return err
		}
	}
	if stringClaim(claims, stable) == "" {
		return invalid("no %s claim", stable)
	}
	return nil
}

// entraMember refuses an Entra ID token that shows a guest: "acct" there and not 0, or an "idp" (which Entra writes
// when another tenant or provider signed the person in) that is neither this tenant's ("https://sts.windows.net/
// <tenant>/", the tenant from the configured issuer, never the token's own word) nor the issuer itself. For the agent
// app's token (strict) it also fails closed: "acct" must be there, an optional claim the relay API's registration adds
// to its access tokens. A person's command-line token without "acct" is taken, as before agents existed.
func (p *Provider) entraMember(claims map[string]json.RawMessage, strict bool) error {
	raw, ok := claims["acct"]
	var account int
	switch {
	case !ok && strict:
		return invalid("an agent token without acct: add the optional claim acct to the relay API's access tokens, so that guests can be told apart")
	case ok && (json.Unmarshal(raw, &account) != nil || account != 0):
		return invalid("a guest's token (acct)")
	}
	if idp, stated := claims["idp"]; stated {
		var named string
		if json.Unmarshal(idp, &named) != nil || (named != p.entraTenantIssuer() && named != p.options.Issuer) {
			return invalid("signed in by another tenant or provider (idp)")
		}
	}
	return nil
}

// entraTenantIssuer is the version 1 issuer of the configured Entra ID tenant, as Entra writes a member's "idp".
func (p *Provider) entraTenantIssuer() string {
	rest, _ := strings.CutPrefix(p.options.Issuer, "https://")
	_, path, _ := strings.Cut(rest, "/")
	tenant, _, _ := strings.Cut(path, "/")
	return "https://sts.windows.net/" + tenant + "/"
}

// holdsRole: the "roles" claim, or else "groups", holds role (as one string or in a list of strings).
func holdsRole(claims map[string]json.RawMessage, role string) bool {
	for _, name := range []string{"roles", "groups"} {
		raw, ok := claims[name]
		if !ok {
			continue
		}
		var one string
		if json.Unmarshal(raw, &one) == nil {
			return one == role
		}
		var list []string
		return json.Unmarshal(raw, &list) == nil && slices.Contains(list, role)
	}
	return false
}

// checkAuthAge refuses, with MaxAuthAge set, a token whose "auth_time" is missing or older than that.
func (p *Provider) checkAuthAge(claims map[string]json.RawMessage, now time.Time) error {
	if p.options.MaxAuthAge <= 0 {
		return nil
	}
	authTime, ok := timeClaim(claims, "auth_time")
	if !ok {
		return fmt.Errorf("%w: no auth_time, and the sign-in must be at most %s old", ErrSignInTooOld, p.options.MaxAuthAge)
	}
	if now.Sub(authTime) > p.options.MaxAuthAge+skew {
		return fmt.Errorf("%w: older than %s", ErrSignInTooOld, p.options.MaxAuthAge)
	}
	return nil
}

// checkPageParty refuses a token for the page's audience that names another client in any party claim ("azp", or
// without one "client_id" or "cid": the command-line client's token for the page's audience must not pass as the
// page's), or has a party claim that is not a string.
func (p *Provider) checkPageParty(claims map[string]json.RawMessage) error {
	for _, name := range partyClaims {
		party, ok := partyClaim(claims, name)
		if !ok || (party != "" && p.options.ClientID != "" && party != p.options.ClientID) {
			return invalid("for the page's audience but issued to another client")
		}
	}
	return nil
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want && want != "" {
			return true
		}
	}
	return false
}

func stringClaim(claims map[string]json.RawMessage, name string) string {
	var value string
	if raw, ok := claims[name]; ok {
		_ = json.Unmarshal(raw, &value)
	}
	return value
}

func timeClaim(claims map[string]json.RawMessage, name string) (time.Time, bool) {
	raw, ok := claims[name]
	if !ok {
		return time.Time{}, false
	}
	var seconds float64
	if err := json.Unmarshal(raw, &seconds); err != nil || seconds <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(seconds), 0), true
}

// key returns the issuer's signing key with that ID.
//
// A cached key is returned at once. When the keys are older than keysFor a new set is read in the background, tried
// again every refreshGap while that fails, and the old set keeps verifying for keysStaleFor. The caller waits for a
// fetch only when there is nothing usable to answer from: no keys at all, keys too old, or a key ID the cached set
// does not hold (and then only one fetch every refreshGap, so forged key IDs cannot make the relay call the issuer
// at will).
func (p *Provider) key(ctx context.Context, keyID string) (*rsa.PublicKey, error) {
	p.mu.Lock()
	now := p.options.Now()
	usable := p.keys != nil && now.Sub(p.keysAt) < keysStaleFor
	if !usable {
		p.keys = nil
	}
	if key, ok := p.keys[keyID]; ok {
		if now.Sub(p.keysAt) >= keysFor && now.Sub(p.keysTried) >= refreshGap {
			p.readKeysLocked(now)
		}
		p.mu.Unlock()
		return key, nil
	}
	gap := refreshGap
	if !usable {
		gap = retryGap
	}
	if p.keysRead == nil && !p.keysTried.IsZero() && now.Sub(p.keysTried) < gap {
		p.mu.Unlock()
		if usable {
			return nil, unlisted()
		}
		return nil, fmt.Errorf("%w: its keys could not be read a moment ago", ErrUnavailable)
	}
	reading := p.readKeysLocked(now)
	p.mu.Unlock()

	err := reading.wait(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if key, ok := p.keys[keyID]; ok {
		return key, nil
	}
	if err != nil && !usable {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil, unlisted()
}

func unlisted() error { return invalid("signed with a key the issuer does not list") }

// jwk is one key of a key set.
type jwk struct {
	Type  string `json:"kty"`
	Use   string `json:"use"`
	KeyID string `json:"kid"`
	N     string `json:"n"`
	E     string `json:"e"`
}

// readKeysLocked starts reading the issuer's keys, unless that is under way, and returns the fetch.
func (p *Provider) readKeysLocked(now time.Time) *flight {
	if p.keysRead != nil {
		return p.keysRead
	}
	reading := &flight{done: make(chan struct{})}
	p.keysRead, p.keysTried = reading, now
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), fetchWait)
		defer cancel()
		keys, err := p.readKeys(ctx)
		p.mu.Lock()
		if err == nil {
			p.keys, p.keysAt = keys, p.options.Now()
		}
		p.keysRead = nil
		p.mu.Unlock()
		reading.err = err
		close(reading.done)
	}()
	return reading
}

// readKeys fetches the key set the discovery document points at. It holds no lock.
func (p *Provider) readKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	metadata, err := p.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.fetch(ctx, metadata.JWKSURI, &set); err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, entry := range set.Keys {
		if key, ok := entry.rsaKey(); ok {
			keys[entry.KeyID] = key
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the issuer's key set holds no RSA signing key")
	}
	return keys, nil
}

// rsaKey returns the entry as an RSA signing key of at least 2048 bits.
func (k jwk) rsaKey() (*rsa.PublicKey, bool) {
	if k.Type != "RSA" || (k.Use != "" && k.Use != "sig") {
		return nil, false
	}
	modulus, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, false
	}
	exponent, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(exponent) == 0 || len(exponent) > 4 {
		return nil, false
	}
	e := 0
	for _, b := range exponent {
		e = e<<8 | int(b)
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: e}
	if key.N.BitLen() < 2048 || e < 3 {
		return nil, false
	}
	return key, true
}
