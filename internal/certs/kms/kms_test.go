//go:build !no_awskms && !no_gcpkms && !no_azurekv

package kms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/googleapis/gax-go/v2"
	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
)

const (
	testARN      = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testGCPName  = "projects/my-project/locations/global/keyRings/ssh/cryptoKeys/ca/cryptoKeyVersions/1"
	testAzureURL = "https://my-vault.vault.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef"
)

// spki is the public half as a SubjectPublicKeyInfo, as the services answer it; every test key has one.
func (k localKey) spki() []byte {
	der, _ := x509.MarshalPKIXPublicKey(k.private.Public())
	return der
}

// hashOf is the digest size's hash, as a fake service reads it from the request.
func hashOf(algorithm string) crypto.Hash {
	switch {
	case strings.Contains(algorithm, "384"):
		return crypto.SHA384
	case strings.Contains(algorithm, "512") && !strings.Contains(algorithm, "ED25519"):
		return crypto.SHA512
	case strings.Contains(algorithm, "ED25519"):
		return 0
	}
	return crypto.SHA256
}

// fakeAWS answers as AWS KMS does.
type fakeAWS struct {
	key     localKey
	spec    types.KeySpec
	usage   types.KeyUsageType
	lookups atomic.Int32
	signs   atomic.Int32
	corrupt bool
	block   bool
	last    *awskms.SignInput
}

func (f *fakeAWS) GetPublicKey(_ context.Context, input *awskms.GetPublicKeyInput, _ ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error) {
	f.lookups.Add(1)
	if *input.KeyId != testARN {
		return nil, errors.New("NotFoundException")
	}
	return &awskms.GetPublicKeyOutput{KeyId: input.KeyId, KeySpec: f.spec, KeyUsage: f.usage, PublicKey: f.key.spki()}, nil
}

func (f *fakeAWS) Sign(ctx context.Context, input *awskms.SignInput, _ ...func(*awskms.Options)) (*awskms.SignOutput, error) {
	f.signs.Add(1)
	f.last = input
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if (input.SigningAlgorithm == types.SigningAlgorithmSpecEd25519Sha512) != (input.MessageType == types.MessageTypeRaw) {
		return nil, errors.New("ValidationException: Ed25519 needs RAW, the others DIGEST")
	}
	signature, err := f.key.sign(input.Message, hashOf(string(input.SigningAlgorithm)))
	if f.corrupt {
		signature[len(signature)/2] ^= 0xff
	}
	return &awskms.SignOutput{Signature: signature, SigningAlgorithm: input.SigningAlgorithm}, err
}

// fakeGCP answers as Cloud KMS does.
type fakeGCP struct {
	key       localKey
	algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	last      *kmspb.AsymmetricSignRequest
}

func (f *fakeGCP) GetPublicKey(_ context.Context, request *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	if request.GetName() != testGCPName {
		return nil, errors.New("NOT_FOUND")
	}
	return &kmspb.PublicKey{Pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: f.key.spki()})), Algorithm: f.algorithm, Name: request.GetName()}, nil
}

func (f *fakeGCP) AsymmetricSign(_ context.Context, request *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	f.last = request
	digest := request.GetDigest()
	var (
		signature []byte
		err       error
	)
	switch {
	case request.GetData() != nil:
		signature, err = f.key.sign(request.GetData(), 0)
	case digest.GetSha256() != nil:
		signature, err = f.key.sign(digest.GetSha256(), crypto.SHA256)
	case digest.GetSha384() != nil:
		signature, err = f.key.sign(digest.GetSha384(), crypto.SHA384)
	case digest.GetSha512() != nil:
		signature, err = f.key.sign(digest.GetSha512(), crypto.SHA512)
	}
	return &kmspb.AsymmetricSignResponse{Signature: signature, Name: request.GetName()}, err
}

// fakeAzure answers as Key Vault does: ECDSA signatures as r and s side by side.
type fakeAzure struct {
	key        localKey
	web        *azkeys.JSONWebKey
	name       string
	algorithms []azkeys.SignatureAlgorithm
}

func azureWebKey(t *testing.T, key localKey) *azkeys.JSONWebKey {
	t.Helper()
	switch public := key.private.Public().(type) {
	case *ecdsa.PublicKey:
		kty, crv := azkeys.KeyTypeECHSM, azkeys.CurveName(public.Curve.Params().Name)
		size := (public.Curve.Params().BitSize + 7) / 8
		return &azkeys.JSONWebKey{Kty: &kty, Crv: &crv, X: public.X.FillBytes(make([]byte, size)), Y: public.Y.FillBytes(make([]byte, size))}
	case *rsa.PublicKey:
		kty := azkeys.KeyTypeRSA
		return &azkeys.JSONWebKey{Kty: &kty, N: public.N.Bytes(), E: big.NewInt(int64(public.E)).Bytes()}
	}
	t.Fatal("no such key in Key Vault")
	return nil
}

func (f *fakeAzure) GetKey(_ context.Context, name, version string, _ *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	f.name = name + "/" + version
	return azkeys.GetKeyResponse{KeyBundle: azkeys.KeyBundle{Key: f.web}}, nil
}

func (f *fakeAzure) Sign(_ context.Context, name, version string, parameters azkeys.SignParameters, _ *azkeys.SignOptions) (azkeys.SignResponse, error) {
	f.algorithms = append(f.algorithms, *parameters.Algorithm)
	signature, err := f.key.sign(parameters.Value, hashOf(string(*parameters.Algorithm)))
	if err != nil {
		return azkeys.SignResponse{}, err
	}
	if public, ok := f.key.private.Public().(*ecdsa.PublicKey); ok {
		var parsed struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(signature, &parsed); err != nil {
			return azkeys.SignResponse{}, err
		}
		size := (public.Curve.Params().BitSize + 7) / 8
		signature = append(parsed.R.FillBytes(make([]byte, size)), parsed.S.FillBytes(make([]byte, size))...)
	}
	return azkeys.SignResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: signature}}, nil
}

// signWith has the local CA sign a certificate through backend and checks that sshd would accept it: signed by the
// key's public half, for the principal, now.
func signWith(t *testing.T, backend Backend, key localKey) *ssh.Certificate {
	t.Helper()
	source := NewSource(backend, nil)
	local := certs.NewLocal(certs.LocalOptions{Source: source, TTL: time.Hour, Principals: []string{testPrincipal}})
	if err := local.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	user, err := ssh.NewSignerFromSigner(newKey(t, nameEd25519).private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := local.Sign(context.Background(), certs.Request{TokenExpires: tokenLater, PublicKey: user.PublicKey(), User: testPerson})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	parsed, err := ssh.ParsePublicKey(certificate.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	certificate = parsed.(*ssh.Certificate)
	ca, err := ssh.NewPublicKey(key.private.Public())
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(authority ssh.PublicKey) bool { return bytes.Equal(authority.Marshal(), ca.Marshal()) }}
	if !checker.IsUserAuthority(certificate.SignatureKey) || checker.CheckCert(testPrincipal, certificate) != nil {
		t.Fatalf("not a certificate sshd accepts: %v", checker.CheckCert(testPrincipal, certificate))
	}
	if !bytes.Equal(local.PublicKey().Marshal(), ca.Marshal()) {
		t.Error("the CA public key the relay answers is not the service's")
	}
	return certificate
}

func TestAWSKMSSignsCertificates(t *testing.T) {
	cases := []struct {
		kind, format string
		spec         types.KeySpec
	}{
		{nameP256, ssh.KeyAlgoECDSA256, types.KeySpecEccNistP256},
		{nameP384, ssh.KeyAlgoECDSA384, types.KeySpecEccNistP384},
		{nameRSA3072, ssh.KeyAlgoRSASHA512, types.KeySpecRsa3072},
		{nameEd25519, ssh.KeyAlgoED25519, types.KeySpecEccNistEdwards25519},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			key := newKey(t, c.kind)
			fake := &fakeAWS{key: key, spec: c.spec, usage: types.KeyUsageTypeSignVerify}
			certificate := signWith(t, NewAWS(testARN, fake), key)
			if certificate.Signature.Format != c.format {
				t.Errorf("signature %s, want %s", certificate.Signature.Format, c.format)
			}
			if fake.lookups.Load() != 1 || fake.signs.Load() != 1 {
				t.Errorf("asked for the public key %d times, signed %d times", fake.lookups.Load(), fake.signs.Load())
			}
		})
	}
}

func TestGCPKMSSignsCertificates(t *testing.T) {
	cases := []struct {
		kind, format string
		algorithm    kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	}{
		{nameP256, ssh.KeyAlgoECDSA256, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256},
		{nameP384, ssh.KeyAlgoECDSA384, kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384},
		{nameRSA3072, ssh.KeyAlgoRSASHA256, kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256},
		{nameEd25519, ssh.KeyAlgoED25519, kmspb.CryptoKeyVersion_EC_SIGN_ED25519},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			key := newKey(t, c.kind)
			fake := &fakeGCP{key: key, algorithm: c.algorithm}
			if certificate := signWith(t, NewGCP(testGCPName, fake), key); certificate.Signature.Format != c.format {
				t.Errorf("signature %s, want %s", certificate.Signature.Format, c.format)
			}
			if (c.kind == nameEd25519) != (fake.last.GetData() != nil) {
				t.Errorf("Ed25519 signs the message, the others a digest: %v", fake.last)
			}
		})
	}
}

func TestAzureKeyVaultSignsCertificates(t *testing.T) {
	cases := []struct {
		kind, format string
		algorithm    azkeys.SignatureAlgorithm
	}{
		{nameP256, ssh.KeyAlgoECDSA256, azkeys.SignatureAlgorithmES256},
		{nameP384, ssh.KeyAlgoECDSA384, azkeys.SignatureAlgorithmES384},
		{nameRSA3072, ssh.KeyAlgoRSASHA512, azkeys.SignatureAlgorithmRS512},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			key := newKey(t, c.kind)
			fake := &fakeAzure{key: key, web: azureWebKey(t, key)}
			if certificate := signWith(t, NewAzure(testAzureURL, fake), key); certificate.Signature.Format != c.format {
				t.Errorf("signature %s, want %s", certificate.Signature.Format, c.format)
			}
			if fake.name != "ssh-ca/0123456789abcdef0123456789abcdef" || len(fake.algorithms) != 1 || fake.algorithms[0] != c.algorithm {
				t.Errorf("asked %s for %v", fake.name, fake.algorithms)
			}
		})
	}
}

// refusedAtLoad checks that backend's key is refused as a CA key, saying why.
func refusedAtLoad(t *testing.T, name string, backend Backend, reason string) {
	t.Helper()
	_, err := NewSource(backend, nil).Load(context.Background())
	var misconfigured *certs.MisconfiguredError
	if !errors.As(err, &misconfigured) || !errors.Is(err, certs.ErrUnavailable) || !strings.Contains(misconfigured.Reason, reason) {
		t.Errorf("%s: %v, want a refusal saying %q", name, err, reason)
	}
}

func TestKeysThatCannotBeACAKeyAreRefused(t *testing.T) {
	p256, small := newKey(t, nameP256), newKey(t, refusedRSA2048)
	refusedAtLoad(t, "AWS RSA 2048", NewAWS(testARN, &fakeAWS{key: small, spec: types.KeySpecRsa2048, usage: types.KeyUsageTypeSignVerify}), "RSA_2048")
	refusedAtLoad(t, "AWS P-521", NewAWS(testARN, &fakeAWS{key: p256, spec: types.KeySpecEccNistP521, usage: types.KeyUsageTypeSignVerify}), "ECC_NIST_P521")
	refusedAtLoad(t, "AWS secp256k1", NewAWS(testARN, &fakeAWS{key: p256, spec: types.KeySpecEccSecgP256k1, usage: types.KeyUsageTypeSignVerify}), "ECC_SECG_P256K1")
	refusedAtLoad(t, "AWS encryption key", NewAWS(testARN, &fakeAWS{key: p256, spec: types.KeySpecEccNistP256, usage: types.KeyUsageTypeEncryptDecrypt}), "not SIGN_VERIFY")
	refusedAtLoad(t, "AWS spec and key disagree", NewAWS(testARN, &fakeAWS{key: p256, spec: types.KeySpecEccNistP384, usage: types.KeyUsageTypeSignVerify}), "does not match")
	refusedAtLoad(t, "GCP RSA-PSS", NewGCP(testGCPName, &fakeGCP{key: newKey(t, nameRSA3072), algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256}), "RSA_SIGN_PSS_3072_SHA256")
	refusedAtLoad(t, "GCP RSA 2048", NewGCP(testGCPName, &fakeGCP{key: small, algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256}), "RSA_SIGN_PKCS1_2048_SHA256")
	refusedAtLoad(t, "GCP secp256k1", NewGCP(testGCPName, &fakeGCP{key: p256, algorithm: kmspb.CryptoKeyVersion_EC_SIGN_SECP256K1_SHA256}), "EC_SIGN_SECP256K1_SHA256")
	refusedAtLoad(t, "Azure RSA 2048", NewAzure(testAzureURL, &fakeAzure{web: azureWebKey(t, small)}), "RSA of 2048 bits")
	p521 := azureWebKey(t, p256)
	curve := azkeys.CurveNameP521
	p521.Crv = &curve
	refusedAtLoad(t, "Azure P-521", NewAzure(testAzureURL, &fakeAzure{web: p521}), "on P-521")
	noSign := azureWebKey(t, p256)
	verify := azkeys.KeyOperationVerify
	noSign.KeyOps = []*azkeys.KeyOperation{&verify}
	refusedAtLoad(t, "Azure verify-only", NewAzure(testAzureURL, &fakeAzure{web: noSign}), "does not allow the sign operation")
	oct := azkeys.KeyTypeOct
	refusedAtLoad(t, "Azure secret key", NewAzure(testAzureURL, &fakeAzure{web: &azkeys.JSONWebKey{Kty: &oct}}), "is oct")
	refusedAtLoad(t, "a build without the provider", unsupportedBackend{}, "no awskms support")
}

// unsupportedBackend wraps Unsupported as a Backend for refusedAtLoad.
type unsupportedBackend struct{}

func (unsupportedBackend) Name() string      { return NameAWS }
func (unsupportedBackend) Reference() string { return testARN }
func (unsupportedBackend) PublicKey(ctx context.Context) (Key, error) {
	_, err := Unsupported(NameAWS, testARN).Load(ctx)
	return Key{}, err
}
func (unsupportedBackend) Sign(context.Context, Scheme, []byte) ([]byte, error) { return nil, nil }

func TestASignatureThatDoesNotVerifyIsNotUsed(t *testing.T) {
	key := newKey(t, nameP256)
	fake := &fakeAWS{key: key, spec: types.KeySpecEccNistP256, usage: types.KeyUsageTypeSignVerify, corrupt: true}
	local := certs.NewLocal(certs.LocalOptions{Source: NewSource(NewAWS(testARN, fake), nil), TTL: time.Hour, Principals: []string{testPrincipal}})
	_, err := local.Sign(context.Background(), certs.Request{TokenExpires: tokenLater, PublicKey: newSSHKey(t), User: testPerson})
	if !errors.Is(err, certs.ErrUnavailable) || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("a corrupted signature: %v", err)
	}
}

func TestASigningIsBoundedByItsContext(t *testing.T) {
	key := newKey(t, nameP256)
	fake := &fakeAWS{key: key, spec: types.KeySpecEccNistP256, usage: types.KeyUsageTypeSignVerify, block: true}
	local := certs.NewLocal(certs.LocalOptions{Source: NewSource(NewAWS(testARN, fake), nil), TTL: time.Hour, Principals: []string{testPrincipal}})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := local.Sign(ctx, certs.Request{TokenExpires: tokenLater, PublicKey: newSSHKey(t), User: testPerson}); !errors.Is(err, certs.ErrUnavailable) || time.Since(started) > 2*time.Second {
		t.Errorf("a service that does not answer: %v after %s", err, time.Since(started))
	}
	if fake.signs.Load() != 1 {
		t.Errorf("asked %d times", fake.signs.Load())
	}
}

func TestAPolicyRefusalAsksNothingOfTheService(t *testing.T) {
	fake := &fakeAWS{key: newKey(t, nameP256), spec: types.KeySpecEccNistP256, usage: types.KeyUsageTypeSignVerify}
	local := certs.NewLocal(certs.LocalOptions{Source: NewSource(NewAWS(testARN, fake), nil), TTL: time.Hour, Principals: []string{testPrincipal}})
	var refused *certs.Refused
	if _, err := local.Sign(context.Background(), certs.Request{TokenExpires: tokenLater, PublicKey: newSSHKey(t), User: testPerson, Principals: []string{"root"}}); !errors.As(err, &refused) {
		t.Errorf("root: %v", err)
	}
	if fake.signs.Load() != 0 || fake.lookups.Load() != 0 {
		t.Errorf("the service was asked: %d lookups, %d signatures", fake.lookups.Load(), fake.signs.Load())
	}
	if local.PublicKey() != nil {
		t.Error("a public key before the service answered one")
	}
}

func TestTheProvidersAreRegistered(t *testing.T) {
	for source, reference := range map[string]string{NameAWS: testARN, NameGCP: testGCPName, NameAzure: testAzureURL} {
		backend := New(source, reference)
		if backend == nil || backend.Name() != source || backend.Reference() != reference {
			t.Errorf("%s: %v", source, backend)
		}
	}
	if New("vault", "x") != nil {
		t.Error("an unknown source has a backend")
	}
	if source := NewSource(New(NameAWS, testARN), nil); source.Address() != NameAWS+":"+testARN {
		t.Errorf("address %s", source.Address())
	}
}

// flakyAWS fails its first public-key read, then answers.
type flakyAWS struct {
	*fakeAWS
	failures atomic.Int32
}

func (f *flakyAWS) GetPublicKey(ctx context.Context, input *awskms.GetPublicKeyInput, options ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error) {
	if f.failures.Add(1) <= 2 {
		return nil, errors.New("AccessDeniedException: not authorized to perform kms:GetPublicKey")
	}
	return f.fakeAWS.GetPublicKey(ctx, input, options...)
}

func TestOnlyTheFirstFailedReadIsWarnedAboutAndTheFingerprintFollows(t *testing.T) {
	logs := &bytes.Buffer{}
	key := newKey(t, nameP256)
	fake := &flakyAWS{fakeAWS: &fakeAWS{key: key, spec: types.KeySpecEccNistP256, usage: types.KeyUsageTypeSignVerify}}
	source := NewSource(NewAWS(testARN, fake), slog.New(slog.NewTextHandler(logs, nil)))
	for range 2 {
		if _, err := source.Load(context.Background()); !errors.Is(err, certs.ErrUnavailable) {
			t.Fatalf("a failed read: %v", err)
		}
	}
	public, err := source.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	logged := logs.String()
	if strings.Count(logged, "level=WARN") != 1 || !strings.Contains(logged, "AccessDeniedException") || !strings.Contains(logged, "key_source=awskms") {
		t.Errorf("warnings:\n%s", logged)
	}
	if !strings.Contains(logged, "ca_fingerprint="+ssh.FingerprintSHA256(public)) {
		t.Errorf("no fingerprint:\n%s", logged)
	}
}
