package kms

// The provider-neutral core: verification, the CryptoSigner and the P1363 conversion, tested over a key in memory, with
// no build tag, so that a build without one or more providers (no_awskms, no_gcpkms, no_azurekv) still tests them.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
)

const (
	testPerson     = "ada@example.test"
	testPrincipal  = "deploy"
	nameEd25519    = "Ed25519"
	nameP256       = "ECDSA P-256"
	nameP384       = "ECDSA P-384"
	nameRSA3072    = "RSA 3072"
	refusedRSA2048 = "RSA 2048"
)

// tokenLater is a token expiry far enough away that it never shortens a certificate.
var tokenLater = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

// localKey is a private key the fake services sign with, standing in for the one inside the real service.
type localKey struct {
	private crypto.Signer
}

func newKey(t *testing.T, kind string) localKey {
	t.Helper()
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case nameEd25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case nameP256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case nameP384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case nameRSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case refusedRSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return localKey{private: key}
}

// sign signs as the service would: ECDSA in DER, RSA PKCS #1 v1.5, Ed25519 over the message.
func (k localKey) sign(input []byte, hash crypto.Hash) ([]byte, error) {
	return k.private.Sign(rand.Reader, input, hash)
}

func newSSHKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(newKey(t, nameEd25519).private)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

// memoryBackend is a key service that holds the key in memory: no provider's SDK.
type memoryBackend struct {
	key    localKey
	scheme Scheme
	// corrupt flips a byte of every signature; p1363 answers ECDSA as r||s and converts it back, as Azure's path does.
	corrupt, p1363 bool
	// hold, when set, keeps PublicKey from answering until it is closed; entered is closed once it is waiting.
	hold, entered chan struct{}
	signs         atomic.Int32
}

func (m *memoryBackend) Name() string      { return "memory" }
func (m *memoryBackend) Reference() string { return "test-key" }

func (m *memoryBackend) PublicKey(ctx context.Context) (Key, error) {
	if m.hold != nil {
		close(m.entered)
		select {
		case <-m.hold:
		case <-ctx.Done():
			return Key{}, Unavailable(ctx.Err())
		}
	}
	return Key{Public: m.key.private.Public(), Scheme: m.scheme}, nil
}

func (m *memoryBackend) Sign(_ context.Context, scheme Scheme, input []byte) ([]byte, error) {
	m.signs.Add(1)
	signature, err := m.key.sign(input, scheme.Hash())
	if err != nil {
		return nil, err
	}
	if m.p1363 {
		if signature, err = viaP1363(signature, m.key.private.Public().(*ecdsa.PublicKey)); err != nil {
			return nil, err
		}
	}
	if m.corrupt {
		signature[len(signature)/2] ^= 0xff
	}
	return signature, nil
}

// viaP1363 rewrites a DER signature as r||s and back with ECDSAToDER.
func viaP1363(der []byte, public *ecdsa.PublicKey) ([]byte, error) {
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		return nil, err
	}
	size := (public.Curve.Params().BitSize + 7) / 8
	return ECDSAToDER(append(parsed.R.FillBytes(make([]byte, size)), parsed.S.FillBytes(make([]byte, size))...), size)
}

// signThrough signs a certificate with the local CA over backend and returns it, checked as sshd would check it.
func signThrough(t *testing.T, backend Backend, key localKey) (*ssh.Certificate, error) {
	t.Helper()
	local := certs.NewLocal(certs.LocalOptions{Source: NewSource(backend, nil), TTL: time.Hour, Principals: []string{testPrincipal}})
	certificate, err := local.Sign(context.Background(), certs.Request{TokenExpires: tokenLater, PublicKey: newSSHKey(t), User: testPerson})
	if err != nil {
		return nil, err
	}
	ca, err := ssh.NewPublicKey(key.private.Public())
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(authority ssh.PublicKey) bool { return bytes.Equal(authority.Marshal(), ca.Marshal()) }}
	if !checker.IsUserAuthority(certificate.SignatureKey) || checker.CheckCert(testPrincipal, certificate) != nil {
		t.Fatalf("not a certificate sshd accepts: %v", checker.CheckCert(testPrincipal, certificate))
	}
	return certificate, nil
}

func TestTheCoreSignsWithEveryScheme(t *testing.T) {
	cases := []struct {
		kind, format string
		scheme       Scheme
		p1363        bool
	}{
		{nameP256, ssh.KeyAlgoECDSA256, SchemeECDSAP256, false},
		{nameP384 + " from r||s", ssh.KeyAlgoECDSA384, SchemeECDSAP384, true},
		{nameRSA3072, ssh.KeyAlgoRSASHA256, SchemeRSASHA256, false},
		{nameEd25519, ssh.KeyAlgoED25519, SchemeEd25519, false},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			key := newKey(t, strings.TrimSuffix(c.kind, " from r||s"))
			certificate, err := signThrough(t, &memoryBackend{key: key, scheme: c.scheme, p1363: c.p1363}, key)
			if err != nil || certificate.Signature.Format != c.format {
				t.Errorf("%v: signature %v, want %s", err, certificate, c.format)
			}
		})
	}
}

func TestTheCoreNeverUsesASignatureThatDoesNotVerify(t *testing.T) {
	key := newKey(t, nameP256)
	_, err := signThrough(t, &memoryBackend{key: key, scheme: SchemeECDSAP256, corrupt: true}, key)
	if !errors.Is(err, certs.ErrUnavailable) || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("a corrupted signature: %v", err)
	}
	// A key whose public half does not match its scheme is not loaded.
	if _, err := NewSource(&memoryBackend{key: key, scheme: SchemeRSASHA256}, nil).Load(context.Background()); !errors.Is(err, certs.ErrUnavailable) {
		t.Errorf("a P-256 key that says it is RSA: %v", err)
	}
	small := newKey(t, refusedRSA2048)
	if _, err := NewSource(&memoryBackend{key: small, scheme: SchemeRSASHA256}, nil).Load(context.Background()); err == nil || !strings.Contains(err.Error(), "RSA of 2048 bits") {
		t.Errorf("RSA 2048: %v", err)
	}
}

func TestTheCryptoSignerSignsOnlyItsOwnDigest(t *testing.T) {
	key := newKey(t, nameP256)
	signer := &CryptoSigner{ctx: context.Background(), backend: &memoryBackend{key: key}, key: Key{Public: key.private.Public(), Scheme: SchemeECDSAP256}}
	if _, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.SHA512); !errors.Is(err, errWrongHash) {
		t.Errorf("SHA-512 on a P-256 key: %v", err)
	}
	if _, err := signer.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err != nil {
		t.Errorf("its own digest: %v", err)
	}
	rsaKey := newKey(t, nameRSA3072)
	rsaBackend := &memoryBackend{key: rsaKey}
	rsaSigner := &CryptoSigner{ctx: context.Background(), backend: rsaBackend, key: Key{Public: rsaKey.private.Public(), Scheme: SchemeRSASHA512}}
	if _, err := rsaSigner.Sign(rand.Reader, make([]byte, 64), &rsa.PSSOptions{Hash: crypto.SHA512}); !errors.Is(err, errWrongHash) {
		t.Errorf("PSS: %v", err)
	}
	if _, err := rsaSigner.Sign(rand.Reader, make([]byte, 20), crypto.SHA1); !errors.Is(err, errWrongHash) {
		t.Errorf("SHA-1: %v", err)
	}
	if rsaBackend.signs.Load() != 0 {
		t.Errorf("the service was asked %d times for a digest the key does not sign", rsaBackend.signs.Load())
	}
	// An RSA key never signs ssh-rsa (SHA-1).
	sshSigner, err := NewSSHSigner(context.Background(), rsaBackend, Key{Public: rsaKey.private.Public(), Scheme: SchemeRSASHA512})
	if err != nil {
		t.Fatal(err)
	}
	if algorithms := sshSigner.(ssh.MultiAlgorithmSigner).Algorithms(); len(algorithms) != 1 || algorithms[0] != ssh.KeyAlgoRSASHA512 {
		t.Errorf("RSA algorithms %v", algorithms)
	}
}

func TestECDSAToDER(t *testing.T) {
	key := newKey(t, nameP384)
	digest := make([]byte, 48)
	der, err := key.sign(digest, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		t.Fatal(err)
	}
	raw := append(parsed.R.FillBytes(make([]byte, 48)), parsed.S.FillBytes(make([]byte, 48))...)
	back, err := ECDSAToDER(raw, 48)
	if err != nil || !ecdsa.VerifyASN1(key.private.Public().(*ecdsa.PublicKey), digest, back) {
		t.Errorf("converted signature does not verify: %v", err)
	}
	if _, err := ECDSAToDER(raw[:95], 48); err == nil {
		t.Error("a short signature was converted")
	}
}

// TestKnownDoesNotWaitForALoad: while the public key is being read from a service that is slow to answer, Known (the
// CA public key route) answers at once, nil; once the read is done it answers the key.
func TestKnownDoesNotWaitForALoad(t *testing.T) {
	key := newKey(t, nameP256)
	backend := &memoryBackend{key: key, scheme: SchemeECDSAP256, hold: make(chan struct{}), entered: make(chan struct{})}
	source := NewSource(backend, nil)
	loaded := make(chan error, 1)
	go func() {
		_, err := source.Load(context.Background())
		loaded <- err
	}()
	<-backend.entered
	known := make(chan ssh.PublicKey, 1)
	go func() { known <- source.Known() }()
	select {
	case public := <-known:
		if public != nil {
			t.Errorf("a key before it was read: %v", public)
		}
	case <-time.After(time.Second):
		t.Fatal("Known waited for the read")
	}
	close(backend.hold)
	if err := <-loaded; err != nil {
		t.Fatal(err)
	}
	ca, _ := ssh.NewPublicKey(key.private.Public())
	if public := source.Known(); public == nil || !bytes.Equal(public.Marshal(), ca.Marshal()) {
		t.Errorf("after the read: %v", public)
	}
}
