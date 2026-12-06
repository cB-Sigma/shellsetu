//go:build !no_awskms

package kms

import (
	"context"
	"crypto/x509"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// NameAWS is AWS KMS's key source.
const NameAWS = "awskms"

func init() { register(NameAWS, func(reference string) Backend { return NewAWS(reference, nil) }) }

// awsAPI is what the relay asks of AWS KMS: the key's public half, and signatures.
type awsAPI interface {
	GetPublicKey(ctx context.Context, input *awskms.GetPublicKeyInput, options ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, input *awskms.SignInput, options ...func(*awskms.Options)) (*awskms.SignOutput, error)
}

// AWS is an asymmetric AWS KMS key (KeyUsage SIGN_VERIFY), named by its ARN. The client is built the first time it is
// needed, with the SDK's default credential chain (environment, shared files, web identity as with IRSA, the
// container or instance role) and the ARN's region; the relay itself has no credential setting.
type AWS struct {
	arn string

	mu  sync.Mutex
	api awsAPI
}

// NewAWS is the key arn; api, when set, stands in for the service (tests).
func NewAWS(arn string, api awsAPI) *AWS { return &AWS{arn: arn, api: api} }

// Name is NameAWS.
func (a *AWS) Name() string { return NameAWS }

// Reference is the key's ARN.
func (a *AWS) Reference() string { return a.arn }

// client builds the KMS client once: two attempts at most, so a signing is never retried silently more than once.
func (a *AWS) client(ctx context.Context) (awsAPI, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.api != nil {
		return a.api, nil
	}
	region := strings.Split(a.arn, ":")[3]
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region), awsconfig.WithRetryMaxAttempts(2))
	if err != nil {
		return nil, Unavailable(err)
	}
	a.api = awskms.NewFromConfig(cfg)
	return a.api, nil
}

// awsSchemes are the key specs accepted, and the scheme each signs with.
var awsSchemes = map[types.KeySpec]Scheme{
	types.KeySpecEccNistP256:         SchemeECDSAP256,
	types.KeySpecEccNistP384:         SchemeECDSAP384,
	types.KeySpecRsa3072:             SchemeRSASHA512,
	types.KeySpecRsa4096:             SchemeRSASHA512,
	types.KeySpecEccNistEdwards25519: SchemeEd25519,
}

// awsAlgorithms are the signing algorithms asked for.
var awsAlgorithms = map[Scheme]types.SigningAlgorithmSpec{
	SchemeECDSAP256: types.SigningAlgorithmSpecEcdsaSha256,
	SchemeECDSAP384: types.SigningAlgorithmSpecEcdsaSha384,
	SchemeRSASHA512: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
	SchemeEd25519:   types.SigningAlgorithmSpecEd25519Sha512,
}

// awsMessageLimit is the most KMS signs as a raw message (Ed25519, which signs the whole certificate).
const awsMessageLimit = 4096

// PublicKey asks KMS for the key's public half (kms:GetPublicKey).
func (a *AWS) PublicKey(ctx context.Context) (Key, error) {
	api, err := a.client(ctx)
	if err != nil {
		return Key{}, err
	}
	answer, err := api.GetPublicKey(ctx, &awskms.GetPublicKeyInput{KeyId: aws.String(a.arn)})
	if err != nil {
		return Key{}, Unavailable(err)
	}
	if answer.KeyUsage != types.KeyUsageTypeSignVerify {
		return Key{}, Misconfigured("the AWS KMS key's usage is %s, not SIGN_VERIFY", answer.KeyUsage)
	}
	scheme, ok := awsSchemes[answer.KeySpec]
	if !ok {
		return Key{}, Misconfigured("the AWS KMS key is %s; a CA key must be ECC_NIST_P256, ECC_NIST_P384, RSA_3072, RSA_4096 or ECC_NIST_EDWARDS25519", answer.KeySpec)
	}
	public, err := x509.ParsePKIXPublicKey(answer.PublicKey)
	if err != nil {
		return Key{}, Misconfigured("AWS KMS answered a public key that cannot be read")
	}
	return Key{Public: public, Scheme: scheme}, nil
}

// Sign asks KMS for a signature (kms:Sign): over the digest, or for Ed25519 over the message.
func (a *AWS) Sign(ctx context.Context, scheme Scheme, input []byte) ([]byte, error) {
	api, err := a.client(ctx)
	if err != nil {
		return nil, err
	}
	request := &awskms.SignInput{KeyId: aws.String(a.arn), Message: input, MessageType: types.MessageTypeDigest, SigningAlgorithm: awsAlgorithms[scheme]}
	if scheme == SchemeEd25519 {
		if len(input) > awsMessageLimit {
			return nil, Misconfigured("the certificate is longer than the %d bytes AWS KMS signs with Ed25519; grant fewer principals", awsMessageLimit)
		}
		request.MessageType = types.MessageTypeRaw
	}
	answer, err := api.Sign(ctx, request)
	if err != nil {
		return nil, Unavailable(err)
	}
	return answer.Signature, nil
}
