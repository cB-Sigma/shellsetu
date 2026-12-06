// Package kms keeps the local CA's private key in a cloud key service (AWS KMS, Google Cloud KMS, Azure Key Vault):
// the relay asks the service for the key's public half once, and for every signature; the private key never leaves
// the service, so a compromised relay can sign while it is compromised but cannot copy the key.
//
// Each provider is a Backend (aws.go, gcp.go, azure.go, each behind a build tag that is on by default). Source
// turns one into what the local CA signs with: an ssh.Signer over a crypto.Signer whose every call is bounded, and
// whose every signature is verified against the public key before it is used.
package kms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
)

// CallWait bounds every call to a key service.
const CallWait = 5 * time.Second

// minRSABits is the smallest RSA key accepted.
const minRSABits = 3072

// Scheme is how a key signs: the algorithm the service is asked for, and what SSH calls the signature.
type Scheme int

// The schemes a CA key in a key service may have. Nothing else is accepted: no SHA-1, no RSA-PSS (OpenSSH certificates
// are PKCS #1 v1.5), no curve but P-256 and P-384.
const (
	SchemeNone Scheme = iota
	// SchemeECDSAP256: ECDSA on P-256 over a SHA-256 digest (ecdsa-sha2-nistp256).
	SchemeECDSAP256
	// SchemeECDSAP384: ECDSA on P-384 over a SHA-384 digest (ecdsa-sha2-nistp384).
	SchemeECDSAP384
	// SchemeRSASHA256: RSA PKCS #1 v1.5 over a SHA-256 digest (rsa-sha2-256).
	SchemeRSASHA256
	// SchemeRSASHA512: RSA PKCS #1 v1.5 over a SHA-512 digest (rsa-sha2-512).
	SchemeRSASHA512
	// SchemeEd25519: pure Ed25519 over the whole message (ssh-ed25519).
	SchemeEd25519
)

// Hash is the digest the scheme signs; 0 for Ed25519, which signs the message itself.
func (s Scheme) Hash() crypto.Hash {
	switch s {
	case SchemeECDSAP256, SchemeRSASHA256:
		return crypto.SHA256
	case SchemeECDSAP384:
		return crypto.SHA384
	case SchemeRSASHA512:
		return crypto.SHA512
	}
	return 0
}

// sshAlgorithm is the SSH signature algorithm of an RSA scheme; empty for the others, whose key type says it.
func (s Scheme) sshAlgorithm() string {
	switch s {
	case SchemeRSASHA256:
		return ssh.KeyAlgoRSASHA256
	case SchemeRSASHA512:
		return ssh.KeyAlgoRSASHA512
	}
	return ""
}

// Key is a key's public half and how it signs.
type Key struct {
	Public crypto.PublicKey
	Scheme Scheme
}

// Backend is one key in one key service.
type Backend interface {
	// Name is the key source: "awskms", "gcpkms" or "azurekv".
	Name() string
	// Reference names the key, for the log.
	Reference() string
	// PublicKey reads the key's public half and decides its scheme. A key that cannot be a CA key (its type, its
	// size, its use) is a *certs.MisconfiguredError.
	PublicKey(ctx context.Context) (Key, error)
	// Sign signs input with the key: a digest of scheme's hash, or for Ed25519 the message. ECDSA signatures come
	// back in ASN.1 DER.
	Sign(ctx context.Context, scheme Scheme, input []byte) ([]byte, error)
}

// Misconfigured is the error for a key that cannot be the CA key: it says why, and it is not retried any sooner.
func Misconfigured(format string, args ...any) error {
	return fmt.Errorf("%w: %w", certs.ErrUnavailable, &certs.MisconfiguredError{Reason: fmt.Sprintf(format, args...)})
}

// Unavailable wraps a key service's error as the issuer being unreachable.
func Unavailable(err error) error { return fmt.Errorf("%w: %w", certs.ErrUnavailable, err) }

// CheckPublicKey accepts a public key as a CA key for scheme, or says why not.
func CheckPublicKey(public crypto.PublicKey, scheme Scheme) error {
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		if (scheme == SchemeECDSAP256 && key.Curve == elliptic.P256()) || (scheme == SchemeECDSAP384 && key.Curve == elliptic.P384()) {
			return nil
		}
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return Misconfigured("the key is RSA of %d bits; a CA key in a key service must be ECDSA P-256 or P-384, RSA of at least %d bits, or Ed25519 where the service has it", key.N.BitLen(), minRSABits)
		}
		if scheme == SchemeRSASHA256 || scheme == SchemeRSASHA512 {
			return nil
		}
	case ed25519.PublicKey:
		if scheme == SchemeEd25519 {
			return nil
		}
	}
	return Misconfigured("the key's public half (%T) does not match how it signs", public)
}

// Source is a CA key in a key service, as the local CA uses it (certs.KeySource): its public key is read once, the
// first time it is needed, and every signing asks the service.
type Source struct {
	backend Backend
	logger  *slog.Logger

	// loaded is the key once it has been read; nil before. It is read without a lock, so that Known (and with it the
	// CA's public key route) never waits for a read that is under way.
	loaded atomic.Pointer[loadedKey]

	// loading is held while the key is read from the service, one read at a time.
	loading sync.Mutex
	// tried says the first read has been attempted: only its failure is warned about here (later ones are the
	// issuer check's to log). Guarded by loading.
	tried bool
}

// loadedKey is a key read from the service: how it signs, and its public half as SSH writes it.
type loadedKey struct {
	key    Key
	public ssh.PublicKey
}

// NewSource builds the source; nothing is asked of the service yet. Nil logger: slog.Default().
func NewSource(backend Backend, logger *slog.Logger) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	return &Source{backend: backend, logger: logger}
}

// Name is the key source's name.
func (s *Source) Name() string { return s.backend.Name() }

// Address names the key, for the log.
func (s *Source) Address() string { return s.backend.Name() + ":" + s.backend.Reference() }

// Known is the CA's public key once it has been read; nil before. It never waits.
func (s *Source) Known() ssh.PublicKey {
	if loaded := s.loaded.Load(); loaded != nil {
		return loaded.public
	}
	return nil
}

// Load reads the public key, once: later calls answer what was read. A key that cannot be a CA key is refused, and
// asked about again next time (it may have been fixed in the service).
func (s *Source) Load(ctx context.Context) (ssh.PublicKey, error) {
	if loaded := s.loaded.Load(); loaded != nil {
		return loaded.public, nil
	}
	s.loading.Lock()
	defer s.loading.Unlock()
	if loaded := s.loaded.Load(); loaded != nil {
		return loaded.public, nil
	}
	ctx, cancel := context.WithTimeout(ctx, CallWait)
	defer cancel()
	key, public, err := s.read(ctx)
	first := !s.tried
	s.tried = true
	if err != nil {
		if first {
			s.logger.Warn("the CA public key could not be read from the key service; nothing is signed until it is",
				"key_source", s.backend.Name(), "key", s.backend.Reference(), "cause", certs.Describe(err))
		}
		return nil, err
	}
	s.loaded.Store(&loadedKey{key: key, public: public})
	s.logger.Info("the CA public key was read from the key service",
		"key_source", s.backend.Name(), "key", s.backend.Reference(), "ca_key_type", public.Type(), "ca_fingerprint", ssh.FingerprintSHA256(public))
	return public, nil
}

// read asks the service for the public key and accepts it as a CA key, or says why not.
func (s *Source) read(ctx context.Context) (Key, ssh.PublicKey, error) {
	key, err := s.backend.PublicKey(ctx)
	if err != nil {
		return Key{}, nil, err
	}
	if err := CheckPublicKey(key.Public, key.Scheme); err != nil {
		return Key{}, nil, err
	}
	public, err := ssh.NewPublicKey(key.Public)
	if err != nil {
		return Key{}, nil, Misconfigured("the key's public half cannot be an SSH key: %v", err)
	}
	return key, public, nil
}

// Signer is an SSH signer that asks the service, each call bounded by CallWait and by ctx.
func (s *Source) Signer(ctx context.Context) (ssh.Signer, error) {
	if _, err := s.Load(ctx); err != nil {
		return nil, err
	}
	return NewSSHSigner(ctx, s.backend, s.loaded.Load().key)
}

// NewSSHSigner wraps backend's key as an SSH signer. An RSA key signs with its scheme's algorithm only, never ssh-rsa
// (SHA-1).
func NewSSHSigner(ctx context.Context, backend Backend, key Key) (ssh.Signer, error) {
	signer, err := ssh.NewSignerFromSigner(&CryptoSigner{ctx: ctx, backend: backend, key: key})
	if err != nil {
		return nil, Misconfigured("the key cannot sign SSH certificates: %v", err)
	}
	algorithm := key.Scheme.sshAlgorithm()
	if algorithm == "" {
		return signer, nil
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, Misconfigured("the RSA key cannot choose its signature algorithm")
	}
	return ssh.NewSignerWithAlgorithms(algorithmSigner, []string{algorithm})
}

// CryptoSigner is a crypto.Signer whose private key is in a key service. It signs only what its scheme says, and
// checks every signature against the public key before answering it.
type CryptoSigner struct {
	ctx     context.Context
	backend Backend
	key     Key
}

// Public is the key's public half.
func (c *CryptoSigner) Public() crypto.PublicKey { return c.key.Public }

// errWrongHash: the caller asked for a digest the key does not sign.
var errWrongHash = errors.New("the key service's key does not sign that digest")

// errBadSignature: what the service answered does not verify with the key's public half.
var errBadSignature = errors.New("the key service answered a signature that does not verify with the CA's public key")

// Sign asks the service, bounded by CallWait.
func (c *CryptoSigner) Sign(_ io.Reader, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != c.key.Scheme.Hash() {
		return nil, errWrongHash
	}
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errWrongHash
	}
	ctx, cancel := context.WithTimeout(c.ctx, CallWait)
	defer cancel()
	signature, err := c.backend.Sign(ctx, c.key.Scheme, input)
	if err != nil {
		return nil, err
	}
	if !verifies(c.key, input, signature) {
		return nil, errBadSignature
	}
	return signature, nil
}

// verifies checks a signature the service made against the key's public half.
func verifies(key Key, input, signature []byte) bool {
	switch public := key.Public.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(public, input, signature)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(public, key.Scheme.Hash(), input, signature) == nil
	case ed25519.PublicKey:
		return ed25519.Verify(public, input, signature)
	}
	return false
}

// ECDSAToDER turns an ECDSA signature written as r and s side by side, each size bytes (IEEE P1363, as JWS and Azure
// Key Vault write it), into ASN.1 DER, as crypto.Signer answers it.
func ECDSAToDER(raw []byte, size int) ([]byte, error) {
	if len(raw) != 2*size {
		return nil, fmt.Errorf("an ECDSA signature of %d bytes, not %d", len(raw), 2*size)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:size]), new(big.Int).SetBytes(raw[size:])})
}

// Providers are the key sources this build has: each provider's file registers its constructor.
var providers = map[string]func(reference string) Backend{}

// register adds a provider; called from each provider's init.
func register(name string, build func(reference string) Backend) { providers[name] = build }

// New is the backend for a key in source named by reference; nil when this build has no such provider.
func New(source, reference string) Backend {
	build, ok := providers[source]
	if !ok {
		return nil
	}
	return build(reference)
}

// unsupported is a key source this build was made without (the build tag no_<source>): every use says so.
type unsupported struct{ source, reference string }

// Unsupported is the key source for a provider this build does not have.
func Unsupported(source, reference string) certs.KeySource { return unsupported{source, reference} }

func (u unsupported) Address() string { return u.source + ":" + u.reference }

func (u unsupported) Known() ssh.PublicKey { return nil }

func (u unsupported) Load(context.Context) (ssh.PublicKey, error) {
	return nil, Misconfigured("this build of the relay has no %s support (it was built with the tag no_%s)", u.source, u.source)
}

func (u unsupported) Signer(ctx context.Context) (ssh.Signer, error) {
	_, err := u.Load(ctx)
	return nil, err
}
