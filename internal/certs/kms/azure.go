//go:build !no_azurekv

package kms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"math/big"
	"net/url"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
)

// NameAzure is Azure Key Vault's key source.
const NameAzure = "azurekv"

func init() { register(NameAzure, func(reference string) Backend { return NewAzure(reference, nil) }) }

// azureAPI is what the relay asks of Key Vault: the key's public half, and signatures.
type azureAPI interface {
	GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error)
	Sign(ctx context.Context, name, version string, parameters azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error)
}

// Azure is a Key Vault or Managed HSM key version, named by its URL. The client is built the first time it is needed,
// with DefaultAzureCredential (the environment, a workload identity, a managed identity); the relay itself has no
// credential setting. Key Vault has no Ed25519 keys.
type Azure struct {
	reference            string
	vault, name, version string

	mu  sync.Mutex
	api azureAPI
}

// NewAzure is the key at reference, https://<vault>.vault.azure.net/keys/<name>/<version>; api, when set, stands in
// for the service (tests).
func NewAzure(reference string, api azureAPI) *Azure {
	a := &Azure{reference: reference, api: api}
	if parsed, err := url.Parse(reference); err == nil {
		a.vault = parsed.Scheme + "://" + parsed.Host
		parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
		if len(parts) == 3 {
			a.name, a.version = parts[1], parts[2]
		}
	}
	return a
}

// Name is NameAzure.
func (a *Azure) Name() string { return NameAzure }

// Reference is the key's URL.
func (a *Azure) Reference() string { return a.reference }

func (a *Azure) client() (azureAPI, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.api != nil {
		return a.api, nil
	}
	credential, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, Unavailable(err)
	}
	options := &azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Retry: policy.RetryOptions{MaxRetries: 1, TryTimeout: CallWait}}}
	client, err := azkeys.NewClient(a.vault, credential, options)
	if err != nil {
		return nil, Unavailable(err)
	}
	a.api = client
	return a.api, nil
}

// azureCurves are the curves accepted, with their scheme and the size of r and s.
var azureCurves = map[azkeys.CurveName]struct {
	scheme Scheme
	curve  elliptic.Curve
}{
	azkeys.CurveNameP256: {SchemeECDSAP256, elliptic.P256()},
	azkeys.CurveNameP384: {SchemeECDSAP384, elliptic.P384()},
}

// azureAlgorithms are the signature algorithms asked for.
var azureAlgorithms = map[Scheme]azkeys.SignatureAlgorithm{
	SchemeECDSAP256: azkeys.SignatureAlgorithmES256,
	SchemeECDSAP384: azkeys.SignatureAlgorithmES384,
	SchemeRSASHA512: azkeys.SignatureAlgorithmRS512,
}

// PublicKey asks Key Vault for the key's public half (keys/get).
func (a *Azure) PublicKey(ctx context.Context) (Key, error) {
	api, err := a.client()
	if err != nil {
		return Key{}, err
	}
	answer, err := api.GetKey(ctx, a.name, a.version, nil)
	if err != nil {
		return Key{}, Unavailable(err)
	}
	web := answer.Key
	if web == nil || web.Kty == nil {
		return Key{}, Misconfigured("Key Vault answered no key")
	}
	if !azureMaySign(web.KeyOps) {
		return Key{}, Misconfigured("the Key Vault key does not allow the sign operation")
	}
	switch *web.Kty {
	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		return azureECKey(web)
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(web.N), E: int(new(big.Int).SetBytes(web.E).Int64())}
		return Key{Public: public, Scheme: SchemeRSASHA512}, nil
	}
	return Key{}, Misconfigured("the Key Vault key is %s; a CA key must be EC (P-256 or P-384) or RSA of at least %d bits", *web.Kty, minRSABits)
}

// azureMaySign: a key whose operations are listed must list sign.
func azureMaySign(operations []*azkeys.KeyOperation) bool {
	if len(operations) == 0 {
		return true
	}
	for _, operation := range operations {
		if operation != nil && *operation == azkeys.KeyOperationSign {
			return true
		}
	}
	return false
}

func azureECKey(web *azkeys.JSONWebKey) (Key, error) {
	if web.Crv == nil {
		return Key{}, Misconfigured("the Key Vault EC key names no curve")
	}
	known, ok := azureCurves[*web.Crv]
	if !ok {
		return Key{}, Misconfigured("the Key Vault key is on %s; a CA key must be on P-256 or P-384", *web.Crv)
	}
	public := &ecdsa.PublicKey{Curve: known.curve, X: new(big.Int).SetBytes(web.X), Y: new(big.Int).SetBytes(web.Y)}
	return Key{Public: public, Scheme: known.scheme}, nil
}

// Sign asks Key Vault for a signature over the digest (keys/sign). Key Vault writes an ECDSA signature as r and s
// side by side; it is turned into DER here.
func (a *Azure) Sign(ctx context.Context, scheme Scheme, input []byte) ([]byte, error) {
	algorithm, ok := azureAlgorithms[scheme]
	if !ok {
		return nil, Misconfigured("Key Vault cannot sign with this key's scheme")
	}
	api, err := a.client()
	if err != nil {
		return nil, err
	}
	answer, err := api.Sign(ctx, a.name, a.version, azkeys.SignParameters{Algorithm: &algorithm, Value: input}, nil)
	if err != nil {
		return nil, Unavailable(err)
	}
	switch scheme {
	case SchemeECDSAP256:
		return ECDSAToDER(answer.Result, 32)
	case SchemeECDSAP384:
		return ECDSAToDER(answer.Result, 48)
	}
	return answer.Result, nil
}
