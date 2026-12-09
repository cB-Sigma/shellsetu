package mcphttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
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
)

// errToken is every refusal of a token: the reason stays here (the challenge says invalid_token, nothing more).
var errToken = fmt.Errorf("%w: the access token cannot be used here", auth.ErrInvalidToken)

// keySet is the relay's key set, fetched from the relay when a token names a key it does not hold (at most every
// keyRefreshEvery), after the relay's metadata said it is the issuer the tokens name.
type keySet struct {
	relay, issuer string
	client        *http.Client
	now           func() time.Time

	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time
}

// key is the key called kid, fetched again when it is not held.
func (k *keySet) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key := k.keys[kid]; key != nil {
		return key, nil
	}
	if !k.fetched.IsZero() && k.now().Sub(k.fetched) < keyRefreshEvery {
		return nil, errToken
	}
	k.fetched = k.now()
	keys, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	k.keys = keys
	if key := keys[kid]; key != nil {
		return key, nil
	}
	return nil, errToken
}

// fetch reads the relay's metadata, checks that it is the issuer, and reads its ES256 keys.
func (k *keySet) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	var metadata struct {
		Issuer string `json:"issuer"`
	}
	if err := k.get(ctx, relayMetadataPath, &metadata); err != nil {
		return nil, err
	}
	if metadata.Issuer != k.issuer {
		return nil, fmt.Errorf("the relay's metadata names the issuer %q, not --authorization-server %q", metadata.Issuer, k.issuer)
	}
	var set struct {
		Keys []struct {
			KeyType string `json:"kty"`
			Curve   string `json:"crv"`
			X       string `json:"x"`
			Y       string `json:"y"`
			KeyID   string `json:"kid"`
		} `json:"keys"`
	}
	if err := k.get(ctx, relayJWKSPath, &set); err != nil {
		return nil, err
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, jwk := range set.Keys {
		x, errX := base64.RawURLEncoding.DecodeString(jwk.X)
		y, errY := base64.RawURLEncoding.DecodeString(jwk.Y)
		if jwk.KeyType != "EC" || jwk.Curve != "P-256" || errX != nil || errY != nil || jwk.KeyID == "" {
			continue
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if key.Curve.IsOnCurve(key.X, key.Y) {
			keys[jwk.KeyID] = key
		}
	}
	return keys, nil
}

// get reads route of the relay as JSON into out.
func (k *keySet) get(ctx context.Context, route string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(k.relay, "/")+route, http.NoBody)
	if err != nil {
		return err
	}
	response, err := k.client.Do(req)
	if err != nil {
		return fmt.Errorf("the relay's %s cannot be read: %w", route, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the relay's %s answered %d", route, response.StatusCode)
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
	if len(parts) != 3 || decode(parts[0], &header) != nil || header.Algorithm != "ES256" || header.Type != accessTokenType || header.KeyID == "" {
		return nil, errToken
	}
	key, err := v.keys.key(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}
	var claims accessClaims
	if !signedBy(key, parts) || decode(parts[1], &claims) != nil || !v.current(claims) {
		return nil, errToken
	}
	return &auth.TokenInfo{
		UserID: claims.Subject, Expiration: time.Unix(claims.Expires, 0), Scopes: strings.Fields(claims.Scope),
		Extra: map[string]any{extraToken: token, extraAgent: claims.Agent, extraRegistration: claims.WAG[extraRegistration]},
	}, nil
}

// current: the relay's, for this resource only, within its time, and an agent's: sub wag:<agent>, a registration.
func (v *verifier) current(claims accessClaims) bool {
	now := v.now()
	return claims.Issuer == v.keys.issuer && len(claims.Audience) == 1 && claims.Audience[0] == v.resource && claims.Expires != 0 &&
		now.Before(time.Unix(claims.Expires, 0).Add(clockSkew)) && !now.Add(clockSkew).Before(time.Unix(claims.NotBefore, 0)) &&
		claims.Agent != "" && claims.Subject == agentPrefix+claims.Agent && claims.WAG[extraRegistration] != ""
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
