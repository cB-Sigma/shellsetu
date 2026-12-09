package agentauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"sync/atomic"
	"time"

	"github.com/cb-sigma/shellsetu/internal/certs/kms"
)

// The log keys that name the signing key.
const (
	keyKeySource = "key_source"
	keyKey       = "key"
)

// ErrKeyNotReady: the signing key's public half has not been read from its key service yet, or, in gateway mode, the
// login key has not yet been checked against a key set fetched from the gateway.
var ErrKeyNotReady = errors.New("the relay's signing key is not ready")

// signer signs the relay's tokens with ES256: a P-256 key in memory, or one in a cloud key service.
type signer interface {
	// public is the key's public half and its RFC 7638 thumbprint; ok is false until it is known.
	public() (key *ecdsa.PublicKey, kid string, ok bool)
	// sign signs a SHA-256 digest and answers the signature as JWS writes it: r and s, 32 bytes each.
	sign(ctx context.Context, digest []byte) ([]byte, error)
}

// fileSigner holds a key read from a file.
type fileSigner struct {
	key *ecdsa.PrivateKey
	kid string
}

func newFileSigner(key *ecdsa.PrivateKey) *fileSigner {
	return &fileSigner{key: key, kid: thumbprint(&key.PublicKey)}
}

func (s *fileSigner) public() (*ecdsa.PublicKey, string, bool) { return &s.key.PublicKey, s.kid, true }

func (s *fileSigner) sign(_ context.Context, digest []byte) ([]byte, error) {
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest)
	if err != nil {
		return nil, err
	}
	return rawSignature(r, sv), nil
}

// loadedPublic is a key service's public key once read.
type loadedPublic struct {
	key *ecdsa.PublicKey
	kid string
}

// serviceSigner signs through a key service. Its public half is read in the background (start), never at startup;
// every signature is checked against it before use.
type serviceSigner struct {
	backend kms.Backend
	logger  *slog.Logger
	loaded  atomic.Pointer[loadedPublic]
}

func (s *serviceSigner) public() (*ecdsa.PublicKey, string, bool) {
	if loaded := s.loaded.Load(); loaded != nil {
		return loaded.key, loaded.kid, true
	}
	return nil, "", false
}

// start reads the public key until it has it or ctx ends: at once, then every retryEvery.
func (s *serviceSigner) start(ctx context.Context, retryEvery time.Duration) {
	for {
		if s.load(ctx) || waitOrDone(ctx, retryEvery) {
			return
		}
	}
}

// load reads and checks the public key once; it reports whether it is known now.
func (s *serviceSigner) load(ctx context.Context) bool {
	callCtx, cancel := context.WithTimeout(ctx, kms.CallWait)
	defer cancel()
	key, err := s.backend.PublicKey(callCtx)
	public, ok := key.Public.(*ecdsa.PublicKey)
	switch {
	case err != nil:
		s.logger.Warn("the relay's signing key cannot be read yet; WAG tokens wait for it", keyKeySource, s.backend.Name(), keyKey, s.backend.Reference(), "cause", err.Error())
		return false
	case !ok || key.Scheme != kms.SchemeECDSAP256 || public.Curve != elliptic.P256():
		s.logger.Warn("the relay's signing key is not a P-256 (ES256) key; WAG tokens are refused until it is", keyKeySource, s.backend.Name(), keyKey, s.backend.Reference())
		return false
	}
	loaded := &loadedPublic{key: public, kid: thumbprint(public)}
	s.loaded.Store(loaded)
	s.logger.Info("the relay's signing key is ready", keyKeySource, s.backend.Name(), keyKey, s.backend.Reference(), "kid", loaded.kid)
	return true
}

func (s *serviceSigner) sign(ctx context.Context, digest []byte) ([]byte, error) {
	loaded := s.loaded.Load()
	if loaded == nil {
		return nil, ErrKeyNotReady
	}
	callCtx, cancel := context.WithTimeout(ctx, kms.CallWait)
	defer cancel()
	der, err := s.backend.Sign(callCtx, kms.SchemeECDSAP256, digest)
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(loaded.key, digest, der) {
		return nil, errors.New("the key service's signature does not verify")
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		return nil, err
	}
	return rawSignature(parsed.R, parsed.S), nil
}

// waitOrDone waits for d and reports whether ctx ended first.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}

// rawSignature writes r and s as JWS does for ES256: each as 32 big-endian bytes, side by side.
func rawSignature(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

// jwk is a P-256 public key as a JSON Web Key.
func jwk(key *ecdsa.PublicKey, kid string) map[string]string {
	x, y := coordinates(key)
	return map[string]string{"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "use": "sig", "alg": "ES256"}
}

// thumbprint is the key's RFC 7638 JWK thumbprint: SHA-256 of its required members in lexicographic order.
func thumbprint(key *ecdsa.PublicKey) string {
	x, y := coordinates(key)
	canonical, _ := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}{"P-256", "EC", x, y})
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// coordinates are the key's x and y, base64url-encoded at 32 bytes each.
func coordinates(key *ecdsa.PublicKey) (x, y string) {
	encoded, _ := key.Bytes()
	return base64.RawURLEncoding.EncodeToString(encoded[1:33]), base64.RawURLEncoding.EncodeToString(encoded[33:65])
}

// digestOf is the SHA-256 digest JWS signs for ES256.
func digestOf(input string) []byte {
	sum := crypto.SHA256.New()
	sum.Write([]byte(input))
	return sum.Sum(nil)
}
