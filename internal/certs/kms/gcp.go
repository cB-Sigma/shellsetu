//go:build !no_gcpkms

package kms

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"sync"

	gcpkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
)

// NameGCP is Google Cloud KMS's key source.
const NameGCP = "gcpkms"

func init() { register(NameGCP, func(reference string) Backend { return NewGCP(reference, nil) }) }

// gcpAPI is what the relay asks of Cloud KMS: the key version's public half, and signatures.
type gcpAPI interface {
	GetPublicKey(ctx context.Context, request *kmspb.GetPublicKeyRequest, options ...gax.CallOption) (*kmspb.PublicKey, error)
	AsymmetricSign(ctx context.Context, request *kmspb.AsymmetricSignRequest, options ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error)
}

// GCP is a Cloud KMS key version (purpose ASYMMETRIC_SIGN), named by its resource name. The client is built the first
// time it is needed, with Application Default Credentials (the environment, a workload identity, the metadata
// server); the relay itself has no credential setting.
type GCP struct {
	name string

	mu  sync.Mutex
	api gcpAPI
}

// NewGCP is the key version name; api, when set, stands in for the service (tests).
func NewGCP(name string, api gcpAPI) *GCP { return &GCP{name: name, api: api} }

// Name is NameGCP.
func (g *GCP) Name() string { return NameGCP }

// Reference is the key version's resource name.
func (g *GCP) Reference() string { return g.name }

// newGCPClient builds the Cloud KMS client (a variable: tests see the context it is given).
var newGCPClient = func(ctx context.Context) (gcpAPI, error) {
	client, err := gcpkms.NewKeyManagementClient(ctx)
	if err != nil {
		return nil, err
	}
	return client, nil
}

// client is the Cloud KMS client, built the first time. Its context is ctx without its cancellation: the client
// outlives the request that built it, and the token sources it makes (workload identity federation) refresh with
// that context, so a cancelled one would fail every refresh after the first token expires.
func (g *GCP) client(ctx context.Context) (gcpAPI, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.api != nil {
		return g.api, nil
	}
	client, err := newGCPClient(context.WithoutCancel(ctx))
	if err != nil {
		return nil, Unavailable(err)
	}
	g.api = client
	return g.api, nil
}

// gcpSchemes are the algorithms accepted, and the scheme each signs with. Cloud KMS fixes the digest with the
// algorithm, so an RSA key's SSH algorithm follows it.
var gcpSchemes = map[kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm]Scheme{
	kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256:        SchemeECDSAP256,
	kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384:        SchemeECDSAP384,
	kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256: SchemeRSASHA256,
	kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256: SchemeRSASHA256,
	kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512: SchemeRSASHA512,
	kmspb.CryptoKeyVersion_EC_SIGN_ED25519:            SchemeEd25519,
}

// noRetry turns off the client's own retries for a signature: a failed signing is answered, not repeated.
var noRetry = gax.WithRetry(func() gax.Retryer { return nil })

// PublicKey asks Cloud KMS for the key version's public half (cloudkms.cryptoKeyVersions.viewPublicKey).
func (g *GCP) PublicKey(ctx context.Context) (Key, error) {
	api, err := g.client(ctx)
	if err != nil {
		return Key{}, err
	}
	answer, err := api.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: g.name})
	if err != nil {
		return Key{}, Unavailable(err)
	}
	scheme, ok := gcpSchemes[answer.GetAlgorithm()]
	if !ok {
		return Key{}, Misconfigured("the Cloud KMS key is %s; a CA key must be EC_SIGN_P256_SHA256, EC_SIGN_P384_SHA384, RSA_SIGN_PKCS1_3072_SHA256, RSA_SIGN_PKCS1_4096_SHA256, RSA_SIGN_PKCS1_4096_SHA512 or EC_SIGN_ED25519", answer.GetAlgorithm())
	}
	block, _ := pem.Decode([]byte(answer.GetPem()))
	if block == nil {
		return Key{}, Misconfigured("Cloud KMS answered a public key that cannot be read")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Key{}, Misconfigured("Cloud KMS answered a public key that cannot be read")
	}
	return Key{Public: public, Scheme: scheme}, nil
}

// Sign asks Cloud KMS for a signature (cloudkms.cryptoKeyVersions.useToSign): over the digest, or for Ed25519 over
// the message.
func (g *GCP) Sign(ctx context.Context, scheme Scheme, input []byte) ([]byte, error) {
	api, err := g.client(ctx)
	if err != nil {
		return nil, err
	}
	request := &kmspb.AsymmetricSignRequest{Name: g.name}
	switch scheme {
	case SchemeEd25519:
		request.Data = input
	case SchemeECDSAP384:
		request.Digest = &kmspb.Digest{Digest: &kmspb.Digest_Sha384{Sha384: input}}
	case SchemeRSASHA512:
		request.Digest = &kmspb.Digest{Digest: &kmspb.Digest_Sha512{Sha512: input}}
	default:
		request.Digest = &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: input}}
	}
	answer, err := api.AsymmetricSign(ctx, request, noRetry)
	if err != nil {
		return nil, Unavailable(err)
	}
	return answer.GetSignature(), nil
}
