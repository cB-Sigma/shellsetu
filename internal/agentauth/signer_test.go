package agentauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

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

func TestTheThumbprintIsRFC7638s(t *testing.T) {
	// The oracle: go-jose's RFC 7638 thumbprint, checked first against the RFC's own example (section 3.1, an RSA
	// key) so that it is known to compute what the RFC says.
	var example jose.JSONWebKey
	if err := example.UnmarshalJSON([]byte(rfc7638Example)); err != nil {
		t.Fatal(err)
	}
	if sum, err := example.Thumbprint(crypto.SHA256); err != nil || base64.RawURLEncoding.EncodeToString(sum) != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("the oracle does not reproduce RFC 7638's example: %v", err)
	}
	for i := 0; i < 20; i++ {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		oracle := jose.JSONWebKey{Key: &key.PublicKey}
		sum, err := oracle.Thumbprint(crypto.SHA256)
		if want := base64.RawURLEncoding.EncodeToString(sum); err != nil || thumbprint(&key.PublicKey) != want || jwk(&key.PublicKey, want)["kid"] != want {
			t.Fatalf("thumbprint %q, want %q (%v)", thumbprint(&key.PublicKey), want, err)
		}
	}
}

// rfc7638Example is the RSA key of RFC 7638, section 3.1, whose SHA-256 thumbprint the RFC gives.
const rfc7638Example = `{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`
