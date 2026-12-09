package mcphttp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// With --gateway the service takes the access tokens of a wag-gateway (github.com/cB-Sigma/wag-gateway, its jwt
// backend) instead of the relay's: the relay then runs in gateway mode and takes the same tokens. Their shapes, and
// nothing else: an agent's (sub "<registration>:<sub>", client_id "wag:<registration>", a "wag" object, no act) or a
// person's via a client (sub the gateway's user, act {"sub": client}, client_id that client, an "idjag" object naming
// the same user and client). Every claim is known; a token with another is refused. The relay maps both to its own
// agents and people, and checks them again.

// publicKey is a key of the issuer's with the algorithm it signs with.
type publicKey struct {
	ec        *ecdsa.PublicKey
	ed        ed25519.PublicKey
	algorithm string
}

// verifies: alg is the key's, and the signature over the JWS's first two parts holds under it.
func (k publicKey) verifies(alg string, parts []string) bool {
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || alg != k.algorithm {
		return false
	}
	input := []byte(parts[0] + "." + parts[1])
	switch {
	case k.ec != nil && len(signature) == 64:
		digest := sha256.Sum256(input)
		return ecdsa.Verify(k.ec, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	case k.ed != nil:
		return ed25519.Verify(k.ed, input, signature)
	}
	return false
}

// jsonWebKey is a JWK as this service reads one: P-256 (ES256) and, from a gateway, Ed25519 (EdDSA).
type jsonWebKey struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	X       string `json:"x"`
	Y       string `json:"y"`
	KeyID   string `json:"kid"`
}

// public is the key, when it is one this service takes.
func (j jsonWebKey) public(withEdDSA bool) (publicKey, bool) {
	x, errX := base64.RawURLEncoding.DecodeString(j.X)
	switch {
	case errX != nil:
		return publicKey{}, false
	case j.KeyType == "EC" && j.Curve == "P-256":
		y, errY := base64.RawURLEncoding.DecodeString(j.Y)
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		return publicKey{ec: key, algorithm: "ES256"}, errY == nil && len(x) == 32 && len(y) == 32 && key.Curve.IsOnCurve(key.X, key.Y)
	case withEdDSA && j.KeyType == "OKP" && j.Curve == "Ed25519" && len(x) == ed25519.PublicKeySize:
		return publicKey{ed: ed25519.PublicKey(x), algorithm: "EdDSA"}, true
	}
	return publicKey{}, false
}

// gatewayMetadataURL is where RFC 8414 puts an issuer's metadata: the well-known path, then the issuer's path.
func gatewayMetadataURL(issuer string) string {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host + relayMetadataPath + strings.TrimSuffix(parsed.Path, "/")
}

// sameOrigin: address is on issuer's scheme and host.
func sameOrigin(address, issuer string) bool {
	a, errA := url.Parse(address)
	b, errB := url.Parse(issuer)
	return errA == nil && errB == nil && a.Scheme == b.Scheme && a.Host == b.Host && a.User == nil
}

// gatewayClaims are a gateway token's claims, every one of them.
type gatewayClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	Expires   int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	JTI       string `json:"jti"`
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	WAG       *struct {
		Issuer       string `json:"iss"`
		Subject      string `json:"sub"`
		Tenant       string `json:"tenant"`
		Workspace    string `json:"workspace"`
		AgentID      string `json:"agent_id"`
		Platform     string `json:"platform"`
		AudTenant    string `json:"aud_tenant"`
		Registration string `json:"registration"`
		Policy       string `json:"policy"`
	} `json:"wag"`
	Person *struct {
		IdentityProvider string `json:"identity_provider"`
		Issuer           string `json:"iss"`
		Subject          string `json:"sub"`
		Tenant           string `json:"tenant"`
		User             string `json:"user"`
		ClientID         string `json:"client_id"`
		Policy           string `json:"policy"`
		EmailLink        string `json:"email_link"`
	} `json:"idjag"`
	Act *struct {
		Subject string `json:"sub"`
	} `json:"act"`
}

// gatewayInfo is a gateway token's holder, as auth.TokenInfo, once its signature held.
func (v *verifier) gatewayInfo(token, payload string) (*auth.TokenInfo, error) {
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, errToken
	}
	var claims gatewayClaims
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	now := v.now()
	if decoder.Decode(&claims) != nil || claims.Issuer != v.keys.issuer || claims.Audience != v.resource || claims.JTI == "" ||
		claims.Expires == 0 || !now.Before(time.Unix(claims.Expires, 0).Add(clockSkew)) || now.Add(clockSkew).Before(time.Unix(claims.NotBefore, 0)) {
		return nil, errToken
	}
	info := &auth.TokenInfo{UserID: claims.Subject, Expiration: time.Unix(claims.Expires, 0), Scopes: strings.Fields(claims.Scope),
		Extra: map[string]any{extraToken: token}}
	switch {
	case gatewayAgent(claims):
		info.Extra[extraAgent], info.Extra[extraRegistration] = claims.Subject, claims.WAG.Registration
	case gatewayPerson(claims):
		info.UserID = claims.Subject + " " + extraClient + "=" + claims.ClientID
		info.Extra[extraUser], info.Extra[extraClient], info.Extra[extraRegistration] = claims.Subject, claims.ClientID, claims.Person.IdentityProvider
	default:
		return nil, errToken
	}
	return info, nil
}

// gatewayAgent: an agent's token, with a prefixed subject.
func gatewayAgent(c gatewayClaims) bool {
	w := c.WAG
	return w != nil && c.Person == nil && c.Act == nil && w.Registration != "" && w.Subject != "" && w.Issuer != "" &&
		c.Subject == w.Registration+":"+w.Subject && c.ClientID == agentPrefix+w.Registration
}

// gatewayPerson: a person's token via a client.
func gatewayPerson(c gatewayClaims) bool {
	p := c.Person
	return p != nil && c.WAG == nil && c.Act != nil && c.ClientID != "" && c.Act.Subject == c.ClientID && p.ClientID == c.ClientID &&
		c.Subject != "" && p.User == c.Subject && p.IdentityProvider != "" && p.Issuer != "" && p.Subject != ""
}
