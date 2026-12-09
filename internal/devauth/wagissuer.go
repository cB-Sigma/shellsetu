package devauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"time"
)

// WAGIssuer stands in for a Workload Identity Provider that signs Workload Authorization Grants (the platform an
// agent runs on, e.g. Claude Managed Agents): an ES256 key, its JWK Set, and grants minted on demand with whatever
// claims, header or lifetime a test needs. It never contacts anyone.
type WAGIssuer struct {
	// Issuer is the issuer identifier (iss).
	Issuer string
	// Audience is the aud a grant names unless the test says otherwise: the relay's issuer identifier.
	Audience string
	// KeyID is the kid of the signing key.
	KeyID string
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	key *ecdsa.PrivateKey
}

// NewWAGIssuer makes a stand-in issuer with a fresh P-256 key.
func NewWAGIssuer(issuer, audience string) (*WAGIssuer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &WAGIssuer{Issuer: issuer, Audience: audience, KeyID: "wag-key-1", key: key}, nil
}

// JWKS is the issuer's JWK Set, for a registration's "jwks".
func (i *WAGIssuer) JWKS() json.RawMessage {
	encoded, _ := i.key.PublicKey.Bytes()
	set, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": i.KeyID,
		"x": base64.RawURLEncoding.EncodeToString(encoded[1:33]), "y": base64.RawURLEncoding.EncodeToString(encoded[33:65]),
	}}})
	return set
}

// Handler serves the JWK Set at /jwks.json, for a registration that names a jwks_uri.
func (i *WAGIssuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(i.JWKS())
	})
	return mux
}

// Grant is what a minted grant differs in from a well-formed one.
type Grant struct {
	// Claims replace or add claims; a nil value removes the claim.
	Claims map[string]any
	// Header replaces or adds header members; a nil value removes one.
	Header map[string]any
	// Lifetime is exp - iat (default 30 s).
	Lifetime time.Duration
	// Alg signs with something other than ES256: "none" (no signature) or "HS256" (keyed with the issuer's x
	// coordinate, as an attacker who read the JWK Set might try).
	Alg string
}

// Mint signs a grant: by default a Managed Agents-style one, for the configured audience, valid for 30 seconds.
func (i *WAGIssuer) Mint(g Grant) string {
	now := time.Now
	if i.Now != nil {
		now = i.Now
	}
	lifetime := g.Lifetime
	if lifetime == 0 {
		lifetime = 30 * time.Second
	}
	issued := now()
	claims := map[string]any{
		"iss": i.Issuer, "sub": "wimse://example.test/agent/agent-1", "aud": []string{i.Audience},
		"iat": issued.Unix(), "nbf": issued.Unix(), "exp": issued.Add(lifetime).Unix(), "jti": randomText(16),
		"tenant": "tenant-1", "workspace": "wrkspc_1", "agent_id": "agent-1", "platform": "managed_agents",
	}
	alg := g.Alg
	if alg == "" {
		alg = "ES256"
	}
	header := map[string]any{"alg": alg, "typ": "oauth-wag+jwt", "kid": i.KeyID}
	return i.signed(merged(header, g.Header), merged(claims, g.Claims), alg)
}

// merged is base with changes applied: a nil value removes the key.
func merged(base, changes map[string]any) map[string]any {
	out := maps.Clone(base)
	for key, value := range changes {
		if value == nil {
			delete(out, key)
			continue
		}
		out[key] = value
	}
	return out
}

// signed writes the JWT with alg.
func (i *WAGIssuer) signed(header, claims map[string]any, alg string) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	switch alg {
	case "none":
		return input + "."
	case "HS256":
		encoded, _ := i.key.PublicKey.Bytes()
		mac := hmac.New(sha256.New, encoded[1:33])
		mac.Write([]byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	digest := sha256.Sum256([]byte(input))
	r, s, _ := ecdsa.Sign(rand.Reader, i.key, digest[:])
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}
