package mcphttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// The relay's routes this service reads its keys and metadata from (internal/agentauth).
const (
	relayMetadataPath = "/.well-known/oauth-authorization-server"
	relayJWKSPath     = "/.well-known/jwks.json"
	// accessTokenType is the type of the relay's access tokens (RFC 9068).
	accessTokenType = "at+jwt"
	// agentPrefix starts an agent's subject in the relay's tokens.
	agentPrefix = "wag:"
	// clockSkew is the clock difference tolerated on exp and nbf.
	clockSkew = 30 * time.Second
	// keyRefreshEvery is how often, at most, the key set is fetched again for a key ID it does not hold.
	keyRefreshEvery = 30 * time.Second
	// fetchLimit bounds what is read of the relay's metadata and key set.
	fetchLimit = 64 << 10
	// The token's claims kept for the session (TokenInfo.Extra).
	extraToken        = "token"
	extraAgent        = "agent"
	extraRegistration = "registration"
	extraUser         = "user"
	extraClient       = "via_client"
)

// errToken is every refusal of a token: the reason stays here (the challenge says invalid_token, nothing more).
var errToken = fmt.Errorf("%w: the access token cannot be used here", auth.ErrInvalidToken)

// errKeysUnavailable: the relay's key set could not be read and the token names a key this service does not hold;
// the request is answered 503, so that an agent keeps a token that may well be good.
var errKeysUnavailable = errors.New("the relay's keys cannot be read now")

// keySet is the relay's key set, fetched from the relay (after its metadata said it is the issuer the tokens name):
// at first use, when a token names a key it does not hold (at most every keyRefreshEvery after a fetch that worked,
// and failureBackoff after one that did not), and when the keys are older than keyMaxAge, so that a key the relay
// dropped stops being trusted. One fetch at a time, on a context of its own; keys held keep working while the relay
// cannot be read.
type keySet struct {
	relay, issuer string
	// gateway: the keys are a wag-gateway's (--gateway), found through its RFC 8414 metadata at the issuer.
	gateway bool
	client  *http.Client
	now     func() time.Time
	logger  func(error)

	mu       sync.Mutex
	keys     map[string]publicKey
	fetched  time.Time
	failed   time.Time
	inflight chan struct{}
}

// Timings of the key set.
const (
	keyMaxAge      = 10 * time.Minute
	failureBackoff = 5 * time.Second
	fetchWait      = 10 * time.Second
)

// key is the key called kid: held, or fetched (once, for every caller waiting) when it is not held or the keys are
// old. errToken when the relay has no such key; errKeysUnavailable when the relay cannot be asked.
func (k *keySet) key(ctx context.Context, kid string) (publicKey, error) {
	for {
		key, wait, err := k.decide(kid)
		if wait == nil {
			return key, err
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return publicKey{}, errKeysUnavailable
		}
	}
}

// decide answers from what is held, or starts a fetch (or joins the one running) and says what to wait for.
func (k *keySet) decide(kid string) (publicKey, chan struct{}, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	held, ok := k.keys[kid]
	fresh := !k.fetched.IsZero() && now.Sub(k.fetched) < keyMaxAge
	switch {
	case ok && fresh:
		return held, nil, nil
	case k.inflight != nil:
		return publicKey{}, k.inflight, nil
	case !k.failed.IsZero() && now.Sub(k.failed) < failureBackoff:
		// A held key that is fresh was answered above; one past keyMaxAge is never used while the keys cannot be read
		// (fail closed), so that a key the issuer dropped stops working.
		return publicKey{}, nil, errKeysUnavailable
	case fresh && now.Sub(k.fetched) < keyRefreshEvery:
		return publicKey{}, nil, errToken
	}
	k.inflight = make(chan struct{})
	go k.refresh(k.inflight)
	return publicKey{}, k.inflight, nil
}

// refresh fetches the key set on a context of its own and wakes those waiting on done.
func (k *keySet) refresh(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchWait)
	defer cancel()
	keys, err := k.fetch(ctx)
	k.mu.Lock()
	if err != nil {
		k.failed = k.now()
	} else {
		k.keys, k.fetched, k.failed = keys, k.now(), time.Time{}
	}
	k.inflight = nil
	k.mu.Unlock()
	// Logged before the waiters are woken: one of them answers at once.
	if err != nil && k.logger != nil {
		k.logger(err)
	}
	close(done)
}

// fetch reads the issuer's metadata, checks that it names the issuer, and reads its keys: the relay's ES256 keys, or
// a gateway's ES256 and EdDSA ones (at the jwks_uri of its metadata, on the issuer's own origin).
func (k *keySet) fetch(ctx context.Context) (map[string]publicKey, error) {
	var metadata struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	metadataURL, jwksURL := k.relay+relayMetadataPath, k.relay+relayJWKSPath
	if k.gateway {
		metadataURL = gatewayMetadataURL(k.issuer)
	}
	if err := k.get(ctx, metadataURL, &metadata); err != nil {
		return nil, err
	}
	if metadata.Issuer != k.issuer {
		return nil, fmt.Errorf("the metadata names the issuer %q, not --authorization-server %q", metadata.Issuer, k.issuer)
	}
	if k.gateway {
		if !sameOrigin(metadata.JWKSURI, k.issuer) {
			return nil, fmt.Errorf("the gateway's jwks_uri %q is not on its issuer's origin", metadata.JWKSURI)
		}
		jwksURL = metadata.JWKSURI
	}
	var set struct {
		Keys []jsonWebKey `json:"keys"`
	}
	if err := k.get(ctx, jwksURL, &set); err != nil {
		return nil, err
	}
	keys := map[string]publicKey{}
	for _, jwk := range set.Keys {
		if key, ok := jwk.public(k.gateway); ok && jwk.KeyID != "" {
			keys[jwk.KeyID] = key
		}
	}
	return keys, nil
}

// get reads address as JSON into out.
func (k *keySet) get(ctx context.Context, address string, out any) error {
	route := address
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return err
	}
	response, err := noRedirects(k.client).Do(req)
	if err != nil {
		return fmt.Errorf("%s cannot be read: %w", route, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", route, response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, fetchLimit)).Decode(out)
}

// accessClaims are the claims of the relay's access tokens this service reads.
type accessClaims struct {
	Issuer    string            `json:"iss"`
	Subject   string            `json:"sub"`
	Audience  audience          `json:"aud"`
	Expires   int64             `json:"exp"`
	NotBefore int64             `json:"nbf"`
	Agent     string            `json:"agent"`
	Scope     string            `json:"scope"`
	WAG       map[string]string `json:"wag"`
	// Act, ClientID and IDJAG are a person-via-client token's (ID-JAG): the client acting, and the grant it came from.
	Act *struct {
		Subject string `json:"sub"`
	} `json:"act"`
	ClientID string            `json:"client_id"`
	IDJAG    map[string]string `json:"idjag"`
}

// audience is aud: one string, or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// verifier checks the relay's access tokens for this service's resource.
type verifier struct {
	keys     *keySet
	resource string
	now      func() time.Time
}

// verify is the token's agent, as auth.TokenInfo: ES256 under a key of the relay's, type at+jwt, issued by the
// relay, for this resource and only it, within its time, naming one of the relay's agents. Anything else is
// errToken (401 invalid_token); a key set that cannot be read is an error of the service's (500).
func (v *verifier) verify(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	parts := strings.Split(token, ".")
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
		KeyID     string `json:"kid"`
	}
	if len(parts) != 3 || decode(parts[0], &header) != nil || header.Type != accessTokenType || header.KeyID == "" {
		return nil, errToken
	}
	key, err := v.keys.key(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}
	if !key.verifies(header.Algorithm, parts) {
		return nil, errToken
	}
	if v.keys.gateway {
		return v.gatewayInfo(token, parts[1])
	}
	var claims accessClaims
	if decode(parts[1], &claims) != nil || !v.current(claims) {
		return nil, errToken
	}
	info := &auth.TokenInfo{
		UserID: claims.Subject, Expiration: time.Unix(claims.Expires, 0), Scopes: strings.Fields(claims.Scope),
		Extra: map[string]any{extraToken: token, extraAgent: claims.Agent, extraRegistration: claims.WAG[extraRegistration]},
	}
	if claims.Act != nil {
		// A person via a client: their sessions are theirs through that client only.
		info.UserID = claims.Subject + " " + extraClient + "=" + claims.ClientID
		info.Extra[extraUser], info.Extra[extraClient], info.Extra[extraRegistration] = claims.Subject, claims.ClientID, claims.IDJAG[extraRegistration]
	}
	return info, nil
}

// whoFields name a token's holder in a log line: the agent, or the person and the client they act through.
func whoFields(info *auth.TokenInfo) []any {
	if info == nil {
		return nil
	}
	if client, _ := info.Extra[extraClient].(string); client != "" {
		return []any{extraUser, info.Extra[extraUser], extraClient, client}
	}
	return []any{"agent", info.UserID}
}

// current: the relay's, for this resource only, within its time, and an agent's or a person's via a client.
func (v *verifier) current(claims accessClaims) bool {
	now := v.now()
	return claims.Issuer == v.keys.issuer && len(claims.Audience) == 1 && claims.Audience[0] == v.resource && claims.Expires != 0 &&
		now.Before(time.Unix(claims.Expires, 0).Add(clockSkew)) && !now.Add(clockSkew).Before(time.Unix(claims.NotBefore, 0)) &&
		(agentToken(claims) || personToken(claims))
}

// agentToken: an agent's, sub wag:<agent>, a registration, no actor.
func agentToken(claims accessClaims) bool {
	return claims.Act == nil && claims.Agent != "" && claims.Subject == agentPrefix+claims.Agent && claims.WAG[extraRegistration] != ""
}

// personToken: a person's via a client (ID-JAG): sub a person (never wag:), act the client the token names, a
// registration; no agent. The relay checks again, at every use, that the client and the person's link still hold.
func personToken(claims accessClaims) bool {
	return claims.Act != nil && claims.Agent == "" && claims.Subject != "" && !strings.HasPrefix(claims.Subject, agentPrefix) &&
		claims.ClientID != "" && claims.Act.Subject == claims.ClientID && claims.IDJAG["client_id"] == claims.ClientID &&
		claims.IDJAG[extraRegistration] != ""
}

// decode decodes a JWT part into into.
func decode(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// errNoAgent: a request reached a tool without a verified token (it cannot, behind RequireBearerToken).
var errNoAgent = errors.New("this request carries no verified access token")

// errRedirected: the issuer answered a key or metadata fetch with a redirect, which is never followed (to another
// scheme or host).
var errRedirected = errors.New("the answer was a redirect, which is not followed")

// noRedirects is client (nil: the default transport) that follows no redirect and gives up after fetchWait.
func noRedirects(client *http.Client) *http.Client {
	refusing := &http.Client{Timeout: fetchWait}
	if client != nil {
		copied := *client
		refusing = &copied
		if refusing.Timeout == 0 || refusing.Timeout > fetchWait {
			refusing.Timeout = fetchWait
		}
	}
	refusing.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirected }
	return refusing
}
