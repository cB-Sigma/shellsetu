package sshclient

import (
	"crypto/rand"
	"math"
	"regexp"
	"testing"

	"golang.org/x/crypto/ssh"
)

// auditFingerprint is the form in which sshd's log names a key at login: "SHA256:" and 43 characters of unpadded
// base64.
var auditFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// TestAnIdentityNamesItsCertificateTheWaySSHDsLogDoes: the page tells the relay which certificate a session logs in
// with by the two things sshd logs at login: the serial in decimal, and the fingerprint of the certificate's public
// key, which is the fingerprint of the key itself (not of the certificate as a whole). Both come from ParseIdentity.
func TestAnIdentityNamesItsCertificateTheWaySSHDsLogDoes(t *testing.T) {
	keyText, key := ed25519PEM(t, "")
	_, ca := ed25519PEM(t, "")
	cases := []struct {
		serial uint64
		want   string
	}{
		{0, "0"},
		{42, "42"},
		{1 << 53, "9007199254740992"},
		{(1 << 53) + 1, "9007199254740993"},
		{math.MaxUint64, "18446744073709551615"},
	}
	for _, c := range cases {
		cert := &ssh.Certificate{Key: key.PublicKey(), Serial: c.serial, CertType: ssh.UserCert, KeyId: "audit", ValidPrincipals: []string{"root"}, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		_, info, failure := ParseIdentity(Identity{PrivateKey: keyText, Certificate: string(ssh.MarshalAuthorizedKey(cert))})
		if failure != nil || info.Certificate == nil {
			t.Fatalf("serial %d: %v", c.serial, failure)
		}
		if info.Certificate.Serial != c.want {
			t.Errorf("serial %d is told as %q, want %q", c.serial, info.Certificate.Serial, c.want)
		}
		if info.Fingerprint != ssh.FingerprintSHA256(cert.Key) || !auditFingerprint.MatchString(info.Fingerprint) {
			t.Errorf("serial %d: fingerprint %q, want that of the certificate's public key, %q", c.serial, info.Fingerprint, ssh.FingerprintSHA256(cert.Key))
		}
		if info.Fingerprint == ssh.FingerprintSHA256(cert) {
			t.Errorf("serial %d: the fingerprint is that of the whole certificate, which no log names", c.serial)
		}
	}
}
