package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	testRole       = "ssh-administrator"
	testSignPath   = "ssh/sign/administrator-access"
	otherUser      = "grace@example.test"
	fieldPublicKey = "publicKey"
	fieldCode      = "code"
	issuedLine     = `msg="certificate issued"`
	configPath     = "/api/v1/config"
	keyCerts       = "certificates"
	keySigning     = "signing"
)

// testSigner is a new Ed25519 key as an SSH signer: a CA, or the key a page would make.
func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// authorizedKey is a public key in the form the page sends.
func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// keyBody is the request body for a public key.
func keyBody(key string) string {
	encoded, _ := json.Marshal(map[string]string{fieldPublicKey: key})
	return string(encoded)
}

// withVault gives the relay a Vault to sign with: the stand-in, reached through the real client.
func (s *signedIn) withVault(role string) *devauth.Vault {
	s.t.Helper()
	vault := &devauth.Vault{Issuer: s.issuer, Audience: s.issuer.ClientID, Mount: "jwt", Role: testRole, SignPath: testSignPath, CA: testSigner(s.t), Principal: "root"}
	server := httptest.NewServer(vault.Handler())
	s.t.Cleanup(server.Close)
	issuer := certs.NewVault(certs.VaultOptions{Addr: server.URL, JWTMount: "jwt", JWTRole: role, SignPath: testSignPath, Logger: s.relay.logger})
	s.access.Certificates = certs.NewService(issuer, s.relay.logger)
	return vault
}

// withStepCA gives the relay a step-ca to sign with: the stand-in, over TLS, with its root pinned.
func (s *signedIn) withStepCA() *devauth.StepCA {
	s.t.Helper()
	fake, err := devauth.NewStepCA(s.issuer, s.issuer.ClientID, testSigner(s.t))
	if err != nil {
		s.t.Fatal(err)
	}
	server := fake.Start()
	s.t.Cleanup(server.Close)
	issuer := certs.NewStepCA(certs.StepCAOptions{URL: server.URL, Provisioner: "test", RootFingerprint: fake.RootFingerprint()})
	s.access.Certificates = certs.NewService(issuer, s.relay.logger)
	return fake
}

// sign asks the relay to sign key with token and returns the status and the answer.
func (s *signedIn) sign(token string, key ssh.PublicKey) (int, map[string]any) {
	s.t.Helper()
	return s.request(http.MethodPost, certificatesPath, token, keyBody(authorizedKey(key)))
}

// signed asks the relay to sign a new key for the test user and returns the key and the certificate.
func (s *signedIn) signed(token string) (ssh.PublicKey, *ssh.Certificate) {
	s.t.Helper()
	key := testSigner(s.t).PublicKey()
	status, body := s.sign(token, key)
	if status != http.StatusOK {
		s.t.Fatalf("sign: %d %v\n%s", status, body, s.logs)
	}
	return key, certificateOf(s.t, body, key)
}

// certificateOf checks an answer of the route and returns its certificate.
func certificateOf(t *testing.T, body map[string]any, key ssh.PublicKey) *ssh.Certificate {
	t.Helper()
	text, _ := body["certificate"].(string)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	certificate, ok := parsed.(*ssh.Certificate)
	if err != nil || !ok || string(certificate.Key.Marshal()) != string(key.Marshal()) {
		t.Fatalf("not a certificate for the key: %v", body)
	}
	serial, _ := body["serial"].(string)
	validBefore, _ := body["validBefore"].(string)
	expires, err := time.Parse(time.RFC3339, validBefore)
	if serial == "" || !validCertificateSerial(serial) || err != nil || expires.Unix() != int64(certificate.ValidBefore) {
		t.Errorf("serial %q, validBefore %q for %d", serial, validBefore, certificate.ValidBefore)
	}
	return certificate
}

func rsaKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := ssh.NewPublicKey(&key.PublicKey)
	return public
}

func ecdsaKey(t *testing.T, curve elliptic.Curve) ssh.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := ssh.NewPublicKey(&key.PublicKey)
	return public
}

func TestACertificateRequestIsValidated(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	vault := s.withVault(testRole)
	good := authorizedKey(testSigner(t).PublicKey())
	certificate := &ssh.Certificate{Key: testSigner(t).PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"root"}, ValidBefore: ssh.CertTimeInfinity}
	if err := certificate.SignCert(rand.Reader, testSigner(t)); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, body, code string
	}{
		{name: "not JSON", body: "ssh-ed25519 AAAA", code: codeRequestInvalid},
		{name: "no key", body: `{}`, code: codeRequestInvalid},
		{name: "not a string", body: `{"publicKey": 5}`, code: codeRequestInvalid},
		{name: "too large", body: keyBody(good + " " + strings.Repeat("x", 2000)), code: codeRequestTooLarge},
		{name: "not a key", body: keyBody("ssh-ed25519 AAAA"), code: codePublicKeyInvalid},
		{name: "options before the key", body: keyBody(`command="id" ` + good), code: codePublicKeyInvalid},
		{name: "two keys", body: keyBody(good + "\n" + good), code: codePublicKeyInvalid},
		{name: "RSA", body: keyBody(authorizedKey(rsaKey(t))), code: codePublicKeyUnsupported},
		{name: "ECDSA P-384", body: keyBody(authorizedKey(ecdsaKey(t, elliptic.P384()))), code: codePublicKeyUnsupported},
		{name: "a certificate", body: keyBody(authorizedKey(certificate)), code: codePublicKeyUnsupported},
	}
	for _, c := range cases {
		status, body := s.request(http.MethodPost, certificatesPath, s.issuer.UserToken(), c.body)
		if status != http.StatusBadRequest || body[fieldCode] != c.code {
			t.Errorf("%s: %d %v, want 400 %s", c.name, status, body, c.code)
		}
	}
	if counts := vault.Counts(); counts.Logins != 0 {
		t.Errorf("Vault was asked for a request that was refused: %+v", counts)
	}
}

func TestACertificateNeedsASignInAndAnIssuer(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	key := testSigner(t).PublicKey()
	if status, body := s.sign(s.issuer.UserToken(), key); status != http.StatusNotFound || body[fieldCode] != codeCertificatesOff {
		t.Errorf("without an issuer: %d %v", status, body)
	}
	s.withVault(testRole)
	if status, body := s.sign("", key); status != http.StatusUnauthorized || body[fieldCode] != codeSignInRequired {
		t.Errorf("without a token: %d %v", status, body)
	}
	if status, _ := s.request(http.MethodPost, certificatesPath, s.issuer.UserToken(), keyBody(authorizedKey(key)), "Origin", "https://elsewhere.example"); status != http.StatusForbidden {
		t.Errorf("another site's page: %d", status)
	}
	trial := httptest.NewServer(NewRouter(Deps{}))
	defer trial.Close()
	response, err := http.Post(trial.URL+certificatesPath, "application/json", strings.NewReader(keyBody(authorizedKey(key))))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Errorf("without sign-in: %d", response.StatusCode)
	}
}

func TestVaultSignsThroughTheRelayAndNoTokenIsLeft(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	vault := s.withVault(testRole)
	token := s.issuer.UserToken()
	_, certificate := s.signed(token)
	if certificate.KeyId != "vault-jwt-"+testUser {
		t.Errorf("key ID %q", certificate.KeyId)
	}
	// ECDSA P-256 is the other key a page may make.
	s.signed(s.issuer.UserToken())
	p256 := ecdsaKey(t, elliptic.P256())
	if status, body := s.sign(token, p256); status != http.StatusOK {
		t.Errorf("P-256: %d %v", status, body)
	}
	counts := vault.Counts()
	if counts.Logins != 3 || counts.Signed != 3 || counts.Revoked != 3 || counts.Tokens != 0 || counts.BrowserLogins != 0 {
		t.Errorf("Vault saw %+v; want three logins from the relay, each revoked", counts)
	}
	logged := s.logs.String()
	want := issuedLine + " user=" + testUser + " serial=1 valid_before="
	if !strings.Contains(logged, want) || !strings.Contains(logged, " issuer=vault\n") {
		t.Errorf("no issued line %q in:\n%s", want, logged)
	}
	if strings.Contains(logged, token) || strings.Contains(logged, "cert-v01") || strings.Contains(logged, "hvs.") {
		t.Errorf("a token or a certificate was logged:\n%s", logged)
	}
}

func TestStepCASignsThroughTheRelayAndRefusesAReusedToken(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	fake := s.withStepCA()
	token := s.issuer.UserToken()
	_, certificate := s.signed(token)
	if certificate.KeyId != testUser || strings.Join(certificate.ValidPrincipals, ",") != "root" {
		t.Errorf("key ID %q, principals %v", certificate.KeyId, certificate.ValidPrincipals)
	}
	status, body := s.sign(token, testSigner(t).PublicKey())
	if status != http.StatusForbidden || body[fieldCode] != codeCertificateRefused || body["reason"] != "token already used" {
		t.Errorf("the same token again: %d %v", status, body)
	}
	if counts := fake.Counts(); counts.Signed != 1 || counts.Reused != 1 {
		t.Errorf("step-ca saw %+v", counts)
	}
	// A new token is a new signing.
	s.signed(s.issuer.UserToken())
	if !strings.Contains(s.logs.String(), " issuer=step-ca\n") || strings.Contains(s.logs.String(), token) {
		t.Errorf("log:\n%s", s.logs)
	}
}

func TestAnIssuerRefusalIs403AndAnIssuerDownIs503(t *testing.T) {
	refusing := newSignedIn(t, signedInOptions{})
	refusing.withVault("no-such-role")
	status, body := refusing.sign(refusing.issuer.UserToken(), testSigner(t).PublicKey())
	if status != http.StatusForbidden || body[fieldCode] != codeCertificateRefused || body["reason"] != "role not found" {
		t.Errorf("refused: %d %v", status, body)
	}

	s := newSignedIn(t, signedInOptions{})
	vault := s.withVault(testRole)
	s.access.Certificates.CheckNow(context.Background())
	if signing := s.pageSigning(); signing != certs.SigningRelay {
		t.Errorf("after a good check the page is told %q", signing)
	}
	vault.SetDown(true)
	status, body = s.sign(s.issuer.UserToken(), testSigner(t).PublicKey())
	if status != http.StatusServiceUnavailable || body[fieldCode] != codeIssuerUnavailable {
		t.Errorf("down: %d %v", status, body)
	}
	// The relay has seen it cannot reach Vault: the next page signs by itself.
	if signing := s.pageSigning(); signing != certs.SigningBrowser {
		t.Errorf("after a failed signing the page is told %q", signing)
	}
}

// pageSigning is what the page's settings say about who signs.
func (s *signedIn) pageSigning() any {
	_, body := s.request(http.MethodGet, configPath, "", "")
	certificates, _ := body[keyCerts].(map[string]any)
	return certificates[keySigning]
}

func TestThePageIsToldWhoSigns(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	_, body := s.request(http.MethodGet, configPath, "", "")
	certificates, _ := body[keyCerts].(map[string]any)
	if _, has := certificates[keySigning]; has {
		t.Errorf("a relay that signs nothing says who signs: %v", certificates)
	}
	s.withVault(testRole)
	_, body = s.request(http.MethodGet, configPath, "", "")
	certificates, _ = body[keyCerts].(map[string]any)
	if certificates["issuer"] != certs.NameVault || certificates[keySigning] != certs.SigningBrowser || certificates["vaultAddr"] != "https://vault.example" {
		t.Errorf("before the check: %v", certificates)
	}

	s.access.Page.Certificates = nil
	s.withStepCA()
	_, body = s.request(http.MethodGet, configPath, "", "")
	certificates, _ = body[keyCerts].(map[string]any)
	if len(certificates) != 2 || certificates["issuer"] != certs.NameStepCA || certificates[keySigning] != certs.SigningRelay {
		t.Errorf("step-ca without Vault: %v", certificates)
	}
}

func TestCertificatesAreRateLimitedPerPerson(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	vault := s.withVault(testRole)
	for range signingsPerWindow {
		s.signed(s.issuer.UserToken())
	}
	status, body := s.sign(s.issuer.UserToken(), testSigner(t).PublicKey())
	if status != http.StatusTooManyRequests || body[fieldCode] != codeCertificateRateLimit {
		t.Errorf("one more: %d %v", status, body)
	}
	// Someone else is not held up by it.
	other := s.issuer.Sign(s.issuer.Claims(otherUser, s.issuer.ClientID, time.Hour))
	s.signed(other)
	if counts := vault.Counts(); counts.Signed != signingsPerWindow+1 {
		t.Errorf("Vault signed %d", counts.Signed)
	}
}

func TestASigningLimitForgetsOldSignings(t *testing.T) {
	var limit signingLimit
	start := time.Now()
	for range signingsPerWindow {
		limit.allow(testUser, start)
	}
	if limit.allow(testUser, start.Add(time.Second)) || !limit.allow(testUser, start.Add(signingWindow)) {
		t.Error("the limit does not follow its window")
	}
}

// claimFor is the claim a page makes for a certificate.
func claimFor(certificate *ssh.Certificate) []any {
	return []any{fieldSerial, certificateSerialText(certificate), fieldFingerprint, ssh.FingerprintSHA256(certificate.Key)}
}

func certificateSerialText(certificate *ssh.Certificate) string {
	encoded, _ := json.Marshal(certificate.Serial)
	return string(encoded)
}

func TestAClaimOnACertificateThisRelayIssuedIsVerified(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.withVault(testRole)
	_, certificate := s.signed(s.issuer.UserToken())
	socket := s.carried(listedOne, s.claimedTicket(listedOne, claimFor(certificate)...), "")
	session := s.recorded(oneSession)[0]
	if !session.CertificateVerified || session.CertificateSerial != certificateSerialText(certificate) {
		t.Errorf("recorded %+v", session)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
}

// TestAClaimIsVerifiedOnlyForTheSamePersonKeyAndTime: without an access service the relay's log is the record, and
// cert_verified=true is in it only for a certificate this relay issued to this person that is still valid.
func TestAClaimIsVerifiedOnlyForTheSamePersonKeyAndTime(t *testing.T) {
	s := newSignedIn(t, signedInOptions{withoutDirectory: true, infoOnly: true})
	vault := s.withVault(testRole)
	_, certificate := s.signed(s.issuer.UserToken())
	serial, fingerprint := certificateSerialText(certificate), ssh.FingerprintSHA256(certificate.Key)
	other := s.issuer.Sign(s.issuer.Claims(otherUser, s.issuer.ClientID, time.Hour))
	vault.SetTTL(time.Second)
	_, shortLived := s.signed(s.issuer.UserToken())
	time.Sleep(1100 * time.Millisecond)
	cases := []struct {
		name, token, serial, fingerprint string
		verified                         bool
	}{
		{name: "the same person, serial and key", token: s.issuer.UserToken(), serial: serial, fingerprint: fingerprint, verified: true},
		{name: "another person", token: other, serial: serial, fingerprint: fingerprint},
		{name: "another key", token: s.issuer.UserToken(), serial: serial, fingerprint: otherFingerprint},
		{name: "a serial never issued", token: s.issuer.UserToken(), serial: "4242", fingerprint: fingerprint},
		{name: "expired", token: s.issuer.UserToken(), serial: certificateSerialText(shortLived), fingerprint: ssh.FingerprintSHA256(shortLived.Key)},
	}
	for i, c := range cases {
		status, body := s.request(http.MethodPost, ticketsPath, c.token, ticketRequest(configured, fieldSerial, c.serial, fieldFingerprint, c.fingerprint))
		ticket, _ := body["ticket"].(string)
		if status != http.StatusOK {
			t.Fatalf("%s: ticket %d %v", c.name, status, body)
		}
		socket := s.carried(configured, ticket, "")
		line := nthOpenedLine(t, s.logs, i)
		if strings.Contains(line, "cert_verified=true") != c.verified || !strings.Contains(line, "cert_serial="+c.serial) {
			t.Errorf("%s: %s", c.name, line)
		}
		_ = socket.Close(websocket.StatusNormalClosure, "")
	}
}

// nthOpenedLine waits for the relay's n-th "relay opened" line (from 0) and returns it.
func nthOpenedLine(t *testing.T, logs *lockedBuffer, n int) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var opened []string
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, openedLine) {
				opened = append(opened, line)
			}
		}
		if len(opened) > n {
			return opened[n]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no opened line %d:\n%s", n, logs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestCertificateVerifiedIsLeftOutUnlessTrue: against a service written against 1.2.0 that refuses any field it does
// not know, an unverified claim is recorded (the field was not sent), and a verified one is not (it was).
func TestCertificateVerifiedIsLeftOutUnlessTrue(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.withVault(testRole)
	s.accessService.RejectUnknownFields, s.accessService.AcceptCertificateClaims = true, true
	socket := s.carried(listedOne, s.claimedTicket(listedOne, fieldSerial, claimedSerial, fieldFingerprint, claimedFingerprint), "")
	recorded := s.recorded(oneSession)[0]
	if recorded.CertificateVerified || recorded.CertificateSerial != claimedSerial {
		t.Errorf("recorded %+v", recorded)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")

	_, certificate := s.signed(s.issuer.UserToken())
	refused, _, err := s.dial(listedTwo, s.claimedTicket(listedTwo, claimFor(certificate)...))
	if err != nil {
		t.Fatal(err)
	}
	defer refused.CloseNow()
	if code := closeCode(t, refused); code != closeAccessUnknown {
		t.Errorf("close code %d: the strict service took certificateVerified", code)
	}
}

func TestTheIssuedBookStaysBounded(t *testing.T) {
	var book issuedBook
	now := time.Now()
	for i := range maxIssued + 10 {
		book.remember(issuedCertificate{serial: strconv.Itoa(i), fingerprint: "f", user: testUser, validBefore: now.Add(time.Duration(i+1) * time.Second)}, now)
	}
	if len(book.held) > maxIssued {
		t.Errorf("%d certificates held", len(book.held))
	}
	book.remember(issuedCertificate{serial: "late", fingerprint: "f", user: testUser, validBefore: now.Add(48 * time.Hour)}, now.Add(24*time.Hour))
	if len(book.held) != 1 {
		t.Errorf("expired certificates kept: %d", len(book.held))
	}
}
