package sshclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Identity is what the user signs in with: a private key, its passphrase when encrypted, and optionally the OpenSSH
// user certificate issued for that key.
type Identity struct {
	PrivateKey  string
	Passphrase  string
	Certificate string
}

// IdentityInfo describes an identity without revealing the private key.
type IdentityInfo struct {
	KeyType     string
	Fingerprint string
	PublicKey   string
	Certificate *CertificateInfo
}

// CertificateInfo is the part of a user certificate worth showing.
type CertificateInfo struct {
	KeyID      string
	Serial     string
	Principals []string
	// ValidAfter and ValidBefore are Unix seconds; 0 means no bound.
	ValidAfter    int64
	ValidBefore   int64
	CAFingerprint string
	Extensions    []string
}

// ParseIdentity turns an identity into the signer SSH authenticates with (the certificate's signer when one is given)
// and its description. Errors carry passphrase_required, bad_passphrase or bad_identity and never quote key text.
func ParseIdentity(identity Identity) (ssh.Signer, *IdentityInfo, *Error) {
	keyText := []byte(strings.TrimSpace(identity.PrivateKey) + "\n")
	signer, err := ssh.ParsePrivateKey(keyText)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if identity.Passphrase == "" {
			return nil, nil, newError(CodePassphraseRequired, "the private key is encrypted; enter its passphrase")
		}
		signer, err = ssh.ParsePrivateKeyWithPassphrase(keyText, []byte(identity.Passphrase))
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, nil, newError(CodeBadPassphrase, "the passphrase is wrong")
		}
	}
	if err != nil {
		// The library's message can describe the input, so it is replaced by a fixed one.
		return nil, nil, newError(CodeBadIdentity, "the private key can't be read: expected an OpenSSH or PEM private key (ed25519, rsa or ecdsa)")
	}

	public := signer.PublicKey()
	info := &IdentityInfo{
		KeyType:     public.Type(),
		Fingerprint: ssh.FingerprintSHA256(public),
		PublicKey:   authorizedKey(public),
	}
	if strings.TrimSpace(identity.Certificate) == "" {
		return signer, info, nil
	}

	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(identity.Certificate))
	if err != nil {
		return nil, nil, newError(CodeBadIdentity, "the certificate can't be read: expected one line starting with a ...-cert-v01@openssh.com type")
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		return nil, nil, newError(CodeBadIdentity, "that is a public key, not a certificate (a certificate's type ends in -cert-v01@openssh.com)")
	}
	if cert.CertType != ssh.UserCert {
		return nil, nil, newError(CodeBadIdentity, "that is a host certificate; a user certificate is needed")
	}
	if !bytes.Equal(cert.Key.Marshal(), public.Marshal()) {
		return nil, nil, newError(CodeBadIdentity, "the certificate was issued for another key (%s), not this one (%s)",
			ssh.FingerprintSHA256(cert.Key), info.Fingerprint)
	}
	certSigner, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		return nil, nil, newError(CodeBadIdentity, "the certificate can't be used with this key")
	}
	info.Certificate = certificateInfo(cert)
	return certSigner, info, nil
}

func certificateInfo(cert *ssh.Certificate) *CertificateInfo {
	info := &CertificateInfo{
		KeyID:         cert.KeyId,
		Serial:        strconv.FormatUint(cert.Serial, 10),
		Principals:    slices.Clone(cert.ValidPrincipals),
		ValidAfter:    int64(cert.ValidAfter),
		CAFingerprint: ssh.FingerprintSHA256(cert.SignatureKey),
		Extensions:    make([]string, 0, len(cert.Permissions.Extensions)),
	}
	if info.Principals == nil {
		info.Principals = []string{}
	}
	// ssh-keygen writes "forever" as the largest uint64.
	if cert.ValidBefore != ssh.CertTimeInfinity {
		info.ValidBefore = int64(cert.ValidBefore)
	}
	for name := range cert.Permissions.Extensions {
		info.Extensions = append(info.Extensions, name)
	}
	slices.Sort(info.Extensions)
	return info
}

// GenerateKey makes an Ed25519 key pair: the private key as OpenSSH PEM text and the public key as an authorized_keys
// line.
func GenerateKey() (privateKey, publicKey string, err error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return "", "", err
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(block)), authorizedKey(sshPublic), nil
}

// HostKey is the HostKeyInfo of the contract.
type HostKey struct {
	Type          string
	Fingerprint   string
	IsCertificate bool
	CAFingerprint string
	PublicKey     string
}

// describeHostKey reports the key a server presented. A host certificate counts as one only when it is valid for host
// right now and its CA signature verifies: the SSH handshake proves only that the server holds the certified key, so
// without this check a server could name any CA it liked. A certificate that fails is reported as its plain key.
func describeHostKey(host string, key ssh.PublicKey) HostKey {
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		return HostKey{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), PublicKey: authorizedKey(key)}
	}
	described := HostKey{
		Type:        cert.Key.Type(),
		Fingerprint: ssh.FingerprintSHA256(cert.Key),
		PublicKey:   authorizedKey(cert.Key),
	}
	checker := ssh.CertChecker{}
	if cert.CertType == ssh.HostCert && checker.CheckCert(host, cert) == nil {
		described.Type = cert.Type()
		described.IsCertificate = true
		described.CAFingerprint = ssh.FingerprintSHA256(cert.SignatureKey)
	}
	return described
}

func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}
