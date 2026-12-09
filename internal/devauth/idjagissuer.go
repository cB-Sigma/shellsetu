package devauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// IDJAGIssuer stands in for an enterprise identity provider that issues Identity Assertion JWT Authorization Grants
// (ID-JAG) to clients after a person signed in: an ES256 key, its JWK Set, and grants minted on demand. It never
// contacts anyone.
type IDJAGIssuer struct {
	// Issuer is the identity provider's issuer identifier (https).
	Issuer string
	// Audience is the authorization server the grants are for: the relay's issuer.
	Audience string
	key      jose.JSONWebKey
}

// NewIDJAGIssuer makes a stand-in identity provider with a fresh P-256 key.
func NewIDJAGIssuer(issuer, audience string) (*IDJAGIssuer, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &IDJAGIssuer{Issuer: issuer, Audience: audience, key: jose.JSONWebKey{Key: private, KeyID: "idjag-key-1", Algorithm: "ES256", Use: "sig"}}, nil
}

// JWKS is the identity provider's JWK Set, for a registration's "jwks".
func (i *IDJAGIssuer) JWKS() json.RawMessage {
	return publicSet(i.key)
}

// Handler serves the JWK Set at /jwks.json.
func (i *IDJAGIssuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(i.JWKS())
	})
	return mux
}

// Mint signs an ID-JAG for the person subject, to clientID, with whatever options a test needs.
func (i *IDJAGIssuer) Mint(subject, clientID string, options ...idjag.SignOption) (string, error) {
	return idjag.Sign(i.key, i.Issuer, subject, i.Audience, clientID, options...)
}

// IDJAGClient stands in for a client that authenticates with private_key_jwt: its id and ES256 key.
type IDJAGClient struct {
	ID  string
	key jose.JSONWebKey
}

// NewIDJAGClient makes a client with a fresh P-256 key.
func NewIDJAGClient(id string) (*IDJAGClient, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &IDJAGClient{ID: id, key: jose.JSONWebKey{Key: private, KeyID: id + "-key", Algorithm: "ES256", Use: "sig"}}, nil
}

// JWKS is the client's public JWK Set, for its entry's "jwks".
func (c *IDJAGClient) JWKS() json.RawMessage {
	return publicSet(c.key)
}

// Assertion is a client assertion (RFC 7523) for audience, valid for a minute, with a fresh jti; changes replace
// claims (a nil value removes one).
func (c *IDJAGClient) Assertion(audience string, changes map[string]any) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := map[string]any{"iss": c.ID, "sub": c.ID, "aud": audience, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": randomText(16)}
	for name, value := range changes {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// publicSet is key's public half as a JWK Set.
func publicSet(key jose.JSONWebKey) json.RawMessage {
	set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	return set
}
