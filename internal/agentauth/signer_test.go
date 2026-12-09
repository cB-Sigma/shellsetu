package agentauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log/slog"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/certs/kms"
)

// keyService is a stand-in key service: key signs, and answer, when set, replaces its signatures.
type keyService struct {
	key    *ecdsa.PrivateKey
	answer []byte
}

func (k *keyService) Name() string      { return "awskms" }
func (k *keyService) Reference() string { return "test" }

func (k *keyService) PublicKey(context.Context) (kms.Key, error) {
	scheme := kms.SchemeECDSAP256
	if k.key.Curve != elliptic.P256() {
		scheme = kms.SchemeECDSAP384
	}
	return kms.Key{Public: &k.key.PublicKey, Scheme: scheme}, nil
}

func (k *keyService) Sign(_ context.Context, _ kms.Scheme, digest []byte) ([]byte, error) {
	if k.answer != nil {
		return k.answer, nil
	}
	return ecdsa.SignASN1(rand.Reader, k.key, digest)
}

func TestAKeyServiceSignatureIsCheckedBeforeUse(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	service := &keyService{key: key}
	signer := &serviceSigner{backend: service, logger: slog.New(slog.DiscardHandler)}
	if _, err := signer.sign(context.Background(), digestOf("x")); err != errKeyNotReady {
		t.Fatalf("before load: %v", err)
	}
	if !signer.load(context.Background()) {
		t.Fatal("the key was not loaded")
	}
	signature, err := signer.sign(context.Background(), digestOf("x"))
	if err != nil || len(signature) != 64 {
		t.Fatalf("%x %v", signature, err)
	}
	service.answer, _ = ecdsa.SignASN1(rand.Reader, other, digestOf("x"))
	if _, err := signer.sign(context.Background(), digestOf("x")); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("another key's signature was used: %v", err)
	}
}

func TestAKeyServiceKeyMustBeP256(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	logs := &bytes.Buffer{}
	signer := &serviceSigner{backend: &keyService{key: key}, logger: slog.New(slog.NewTextHandler(logs, nil))}
	if signer.load(context.Background()) || !strings.Contains(logs.String(), "not a P-256") {
		t.Errorf("a P-384 key was taken: %s", logs)
	}
	if _, _, ok := signer.public(); ok {
		t.Error("a P-384 key is published")
	}
}

func TestTheThumbprintIsStable(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	first, second := thumbprint(&key.PublicKey), thumbprint(&key.PublicKey)
	if first != second || len(first) != 43 || jwk(&key.PublicKey, first)["kid"] != first {
		t.Errorf("%q %q", first, second)
	}
}
