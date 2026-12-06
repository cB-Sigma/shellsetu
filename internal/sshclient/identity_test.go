package sshclient

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func ed25519PEM(t *testing.T, passphrase string) (string, ssh.Signer) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), signer
}

func signCert(t *testing.T, ca ssh.Signer, key ssh.PublicKey, certType uint32, principals []string, validBefore uint64) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             key,
		Serial:          42,
		CertType:        certType,
		KeyId:           "alice@example",
		ValidPrincipals: principals,
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     validBefore,
		Permissions:     ssh.Permissions{Extensions: map[string]string{"permit-pty": "", "permit-port-forwarding": ""}},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestParseIdentityKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaDER, err := x509.MarshalECPrivateKey(ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	openSSHKey, _ := ed25519PEM(t, "")
	cases := map[string]struct{ text, keyType string }{
		"ed25519 openssh": {openSSHKey, "ssh-ed25519"},
		"rsa pkcs1":       {string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})), "ssh-rsa"},
		"rsa pkcs8":       {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})), "ssh-rsa"},
		"ecdsa sec1":      {string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecdsaDER})), "ecdsa-sha2-nistp256"},
		// Pasted text often arrives with surrounding blank lines and without the final newline.
		"padded": {"\n\n  " + strings.TrimSpace(openSSHKey) + "  ", "ssh-ed25519"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) { checkPlainKey(t, tc.text, tc.keyType) })
	}
}

// checkPlainKey parses a private key without a certificate and checks how it is described.
func checkPlainKey(t *testing.T, text, keyType string) {
	t.Helper()
	signer, info, failure := ParseIdentity(Identity{PrivateKey: text})
	if failure != nil {
		t.Fatalf("ParseIdentity: %v", failure)
	}
	if info.KeyType != keyType || signer.PublicKey().Type() != keyType {
		t.Errorf("key type = %q, want %q", info.KeyType, keyType)
	}
	if !strings.HasPrefix(info.Fingerprint, "SHA256:") || !strings.HasPrefix(info.PublicKey, keyType+" ") {
		t.Errorf("fingerprint %q, public key %q", info.Fingerprint, info.PublicKey)
	}
	if info.Certificate != nil {
		t.Error("certificate reported for a plain key")
	}
}

func TestParseIdentityPassphrase(t *testing.T) {
	encrypted, _ := ed25519PEM(t, "correct horse")
	cases := []struct {
		passphrase string
		want       Code
	}{
		{"", CodePassphraseRequired},
		{"wrong", CodeBadPassphrase},
		{"correct horse", ""},
	}
	for _, tc := range cases {
		_, _, failure := ParseIdentity(Identity{PrivateKey: encrypted, Passphrase: tc.passphrase})
		var got Code
		if failure != nil {
			got = failure.Code
		}
		if got != tc.want {
			t.Errorf("passphrase %q: code %q, want %q", tc.passphrase, got, tc.want)
		}
	}
}

func TestParseIdentityNeverQuotesTheKey(t *testing.T) {
	_, _, failure := ParseIdentity(Identity{PrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0LW1hdGVyaWFs\n-----END OPENSSH PRIVATE KEY-----"})
	if failure == nil || failure.Code != CodeBadIdentity {
		t.Fatalf("got %v, want bad_identity", failure)
	}
	if strings.Contains(failure.Message, "c2VjcmV0") {
		t.Errorf("the message quotes the key: %q", failure.Message)
	}
}

func TestParseIdentityCertificate(t *testing.T) {
	keyText, key := ed25519PEM(t, "")
	_, other := ed25519PEM(t, "")
	_, ca := ed25519PEM(t, "")
	expires := uint64(time.Now().Add(time.Hour).Unix())
	line := func(key ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(key)) }

	signer, info, failure := ParseIdentity(Identity{
		PrivateKey:  keyText,
		Certificate: line(signCert(t, ca, key.PublicKey(), ssh.UserCert, []string{"root", "deploy"}, expires)) + " alice@laptop",
	})
	if failure != nil {
		t.Fatalf("ParseIdentity: %v", failure)
	}
	if signer.PublicKey().Type() != ssh.CertAlgoED25519v01 {
		t.Errorf("signer presents %q, want the certificate", signer.PublicKey().Type())
	}
	cert := info.Certificate
	if cert == nil {
		t.Fatal("no certificate info")
	}
	if info.KeyType != "ssh-ed25519" || info.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Errorf("key described as %q %q", info.KeyType, info.Fingerprint)
	}
	checkCertificateInfo(t, cert, expires, ca.PublicKey())

	_, info, failure = ParseIdentity(Identity{
		PrivateKey:  keyText,
		Certificate: line(signCert(t, ca, key.PublicKey(), ssh.UserCert, []string{"root"}, ssh.CertTimeInfinity)),
	})
	if failure != nil || info.Certificate.ValidBefore != 0 {
		t.Errorf("a certificate without expiry: %+v, %v", info, failure)
	}

	rejected := map[string]string{
		"for another key":  line(signCert(t, ca, other.PublicKey(), ssh.UserCert, []string{"root"}, expires)),
		"host certificate": line(signCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"root"}, expires)),
		"plain public key": line(key.PublicKey()),
		"not a key":        "hello",
	}
	for name, certificate := range rejected {
		if _, _, failure := ParseIdentity(Identity{PrivateKey: keyText, Certificate: certificate}); failure == nil || failure.Code != CodeBadIdentity {
			t.Errorf("%s: got %v, want bad_identity", name, failure)
		}
	}
}

// checkCertificateInfo checks what is reported of the certificate signCert makes for root and deploy.
func checkCertificateInfo(t *testing.T, cert *CertificateInfo, expires uint64, ca ssh.PublicKey) {
	t.Helper()
	if cert.KeyID != "alice@example" || cert.Serial != "42" || strings.Join(cert.Principals, ",") != "root,deploy" {
		t.Errorf("certificate = %+v", cert)
	}
	if cert.ValidBefore != int64(expires) || cert.CAFingerprint != ssh.FingerprintSHA256(ca) {
		t.Errorf("validity or CA wrong: %+v", cert)
	}
	if strings.Join(cert.Extensions, ",") != "permit-port-forwarding,permit-pty" {
		t.Errorf("extensions = %v", cert.Extensions)
	}
}

func TestGenerateKeyRoundTrips(t *testing.T) {
	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, info, failure := ParseIdentity(Identity{PrivateKey: private})
	if failure != nil {
		t.Fatalf("the generated key doesn't parse: %v", failure)
	}
	if info.PublicKey != public || info.KeyType != "ssh-ed25519" {
		t.Errorf("public key %q, parsed %q", public, info.PublicKey)
	}
}

func TestDescribeHostKey(t *testing.T) {
	_, host := ed25519PEM(t, "")
	_, ca := ed25519PEM(t, "")
	plainFingerprint := ssh.FingerprintSHA256(host.PublicKey())

	plain := describeHostKey("db-1", host.PublicKey())
	if plain.IsCertificate || plain.Type != "ssh-ed25519" || plain.Fingerprint != plainFingerprint || plain.CAFingerprint != "" {
		t.Errorf("plain key = %+v", plain)
	}

	valid := signCert(t, ca, host.PublicKey(), ssh.HostCert, []string{"db-1"}, uint64(time.Now().Add(time.Hour).Unix()))
	certified := describeHostKey("db-1", valid)
	if !certified.IsCertificate || certified.Type != ssh.CertAlgoED25519v01 || certified.CAFingerprint != ssh.FingerprintSHA256(ca.PublicKey()) {
		t.Errorf("certified key = %+v", certified)
	}
	if certified.Fingerprint != plainFingerprint || !strings.HasPrefix(certified.PublicKey, "ssh-ed25519 ") {
		t.Errorf("a certificate must still be described by its key: %+v", certified)
	}

	forged := *valid
	forged.ValidPrincipals = []string{"db-2"}
	untrusted := map[string]*ssh.Certificate{
		"other host":       valid,
		"expired":          signCert(t, ca, host.PublicKey(), ssh.HostCert, []string{"db-2"}, uint64(time.Now().Add(-time.Second).Unix())),
		"user certificate": signCert(t, ca, host.PublicKey(), ssh.UserCert, []string{"db-2"}, ssh.CertTimeInfinity),
		"bad signature":    &forged,
	}
	for name, cert := range untrusted {
		if got := describeHostKey("db-2", cert); got.IsCertificate || got.CAFingerprint != "" || got.Type != "ssh-ed25519" {
			t.Errorf("%s: reported as a trusted certificate: %+v", name, got)
		}
	}
}
