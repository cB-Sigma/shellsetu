package devauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/ssh"
)

// Gateway stands in for a wag-gateway (github.com/cB-Sigma/wag-gateway v0.3.0) as its jwt backend issues access
// tokens, with "prefixed" subjects: the documented shapes of an agent's token (sub "<registration>:<sub>",
// client_id "wag:<registration>", a "wag" object) and of a person's via a client (sub the gateway user, act, an
// "idjag" object). It signs with an Ed25519 key, or a P-256 one, its key ID the key's thumbprint as the gateway's
// is, serves its RFC 8414 metadata and key set, and never contacts anyone.
type Gateway struct {
	// Issuer is the gateway's issuer identifier.
	Issuer string
	key    jose.JSONWebKey
	signer http.Handler
}

// NewGateway makes a stand-in gateway with a fresh key: EdDSA when ed is set, else ES256.
func NewGateway(issuer string, ed bool) (*Gateway, error) {
	var signer crypto.Signer
	var err error
	if ed {
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	} else {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	return NewGatewayWithKey(issuer, signer)
}

// NewGatewayWithKey makes a stand-in gateway that signs with signer (Ed25519 or P-256): a test's own key.
func NewGatewayWithKey(issuer string, signer crypto.Signer) (*Gateway, error) {
	algorithm := jose.ES256
	if _, ok := signer.(ed25519.PrivateKey); ok {
		algorithm = jose.EdDSA
	}
	public := jose.JSONWebKey{Key: signer.Public()}
	thumbprint, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return &Gateway{Issuer: issuer, key: jose.JSONWebKey{Key: signer, KeyID: base64.RawURLEncoding.EncodeToString(thumbprint),
		Algorithm: string(algorithm), Use: "sig"}}, nil
}

// JWKS is the gateway's key set.
func (g *Gateway) JWKS() json.RawMessage { return publicSet(g.key) }

// KeyID is the gateway's key ID.
func (g *Gateway) KeyID() string { return g.key.KeyID }

// Handler serves the gateway's metadata (at the RFC 8414 address for its issuer) and key set (<issuer>/jwks.json),
// relative to the issuer's host.
func (g *Gateway) Handler() http.Handler {
	base := issuerPath(g.Issuer)
	root := strings.TrimSuffix(g.Issuer, slash)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server"+base, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerContentType, "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": g.Issuer, "jwks_uri": root + "/jwks.json", "token_endpoint": root + "/token"})
	})
	mux.HandleFunc("GET "+base+"/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerContentType, "application/jwk-set+json")
		_, _ = w.Write(g.JWKS())
	})
	if g.signer != nil {
		mux.Handle("POST "+base+"/ssh/sign", g.signer)
	}
	return mux
}

// slash separates an issuer identifier's path.
const slash = "/"

// issuerPath is the path of an issuer identifier, without a trailing slash.
func issuerPath(issuer string) string {
	rest := issuer[strings.Index(issuer, "://")+3:]
	if at := strings.Index(rest, slash); at >= 0 {
		return strings.TrimSuffix(rest[at:], slash)
	}
	return ""
}

// SetKeyID publishes and signs with keyID instead of the key's thumbprint (tests: a gateway whose key ID differs).
func (g *Gateway) SetKeyID(keyID string) { g.key.KeyID = keyID }

// SignSSH has the stand-in serve POST <issuer>/ssh/sign as wag-gateway does: it signs the public key for the
// principals asked, with ca, permit-pty only, for at most five minutes and never past the token's exp. It checks
// nothing else (the relay's checks are what is tested).
func (g *Gateway) SignSSH(ca ssh.Signer) { g.signer = &sshSigner{ca: ca} }

// sshSigner is the stand-in's /ssh/sign.
type sshSigner struct{ ca ssh.Signer }

func (s *sshSigner) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var body struct {
		PublicKey  string   `json:"public_key"`
		Principals []string `json:"principals"`
	}
	_, token, _ := strings.Cut(req.Header.Get("Authorization"), " ")
	parts := strings.Split(token, ".")
	var claims struct {
		Expires int64 `json:"exp"`
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[min(1, len(parts)-1)])
	if json.Unmarshal(raw, &claims) != nil || json.NewDecoder(req.Body).Decode(&body) != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
	if err != nil || len(body.Principals) == 0 {
		http.Error(w, `{"error":"invalid_request","error_description":"no key or principals"}`, http.StatusBadRequest)
		return
	}
	now := time.Now()
	before := min(now.Add(5*time.Minute).Unix(), claims.Expires)
	certificate := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "wag-gateway stand-in", ValidPrincipals: body.Principals,
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(before), Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}}
	if err := certificate.SignCert(rand.Reader, s.ca); err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set(headerContentType, "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"certificate": string(ssh.MarshalAuthorizedKey(certificate)), "principals": body.Principals})
}

// The claims a gateway token names more than twice.
const (
	claimIss      = "iss"
	claimSub      = "sub"
	claimClientID = "client_id"
)

// GatewayToken is what a token says; zero members are left out as the gateway leaves them out.
type GatewayToken struct {
	Audience string
	// Lifetime defaults to five minutes.
	Lifetime time.Duration
	// Changes replace claims after the shape is made (a nil value removes one).
	Changes map[string]any
	// Header adds to or replaces the JOSE header (typ, crit, …).
	Header map[string]any
}

// AgentToken is an agent's access token for the agent sub of registration, with the wag object's other members.
func (g *Gateway) AgentToken(registration, sub string, wag map[string]any, token GatewayToken) (string, error) {
	object := map[string]any{claimIss: "https://wip.example.test", claimSub: sub, "registration": registration, "policy": "agents"}
	for name, value := range wag {
		object[name] = value
	}
	claims := g.base(token)
	claims[claimSub], claims[claimClientID], claims["wag"] = registration+":"+sub, "wag:"+registration, object
	return g.sign(claims, token)
}

// PersonToken is a person's access token: the gateway's user user, via client, signed in at identityProvider.
func (g *Gateway) PersonToken(user, client, identityProvider string, token GatewayToken) (string, error) {
	claims := g.base(token)
	claims[claimSub], claims[claimClientID], claims["act"] = user, client, map[string]string{claimSub: client}
	claims["idjag"] = map[string]any{"identity_provider": identityProvider, claimIss: "https://idp.example.test", claimSub: "u-" + user,
		"user": user, claimClientID: client, "policy": "people"}
	return g.sign(claims, token)
}

// base are the claims every token has.
func (g *Gateway) base(token GatewayToken) map[string]any {
	lifetime := token.Lifetime
	if lifetime == 0 {
		lifetime = 5 * time.Minute
	}
	now := time.Now()
	return map[string]any{claimIss: g.Issuer, "aud": token.Audience, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(lifetime).Unix(),
		"jti": randomText(16), "scope": "ssh"}
}

// sign signs claims, changed, as an at+jwt under the gateway's key.
func (g *Gateway) sign(claims map[string]any, token GatewayToken) (string, error) {
	for name, value := range token.Changes {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	options := (&jose.SignerOptions{}).WithType("at+jwt").WithHeader(jose.HeaderKey("kid"), g.key.KeyID)
	for name, value := range token.Header {
		options = options.WithHeader(jose.HeaderKey(name), value)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(g.key.Algorithm), Key: g.key.Key}, options)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(claims)
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}
