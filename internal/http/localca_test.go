package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// withLocalCA gives the relay its own CA key to sign with; the person's own name is a principal in example.test.
func (s *signedIn) withLocalCA() ssh.Signer {
	s.t.Helper()
	ca := testSigner(s.t)
	issuer := certs.NewLocal(certs.LocalOptions{Signer: ca, KeyFile: "/etc/ca/key", TTL: time.Hour, Principals: []string{"deploy"}, UserPrincipal: true, UserDomain: "example.test"})
	s.access.Certificates = certs.NewService(issuer, s.relay.logger)
	return ca
}

// signAsking asks the relay to sign key with token for the principals named.
func (s *signedIn) signAsking(token string, key ssh.PublicKey, principals ...string) (int, map[string]any) {
	s.t.Helper()
	encoded, _ := json.Marshal(map[string]any{fieldPublicKey: authorizedKey(key), "principals": principals})
	return s.request(http.MethodPost, certificatesPath, token, string(encoded))
}

func TestTheLocalCASignsThroughTheRelayWithinItsPolicy(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	ca := s.withLocalCA()
	key, certificate := s.signed(s.issuer.UserToken())
	if string(certificate.SignatureKey.Marshal()) != string(ca.PublicKey().Marshal()) || strings.Join(certificate.ValidPrincipals, ",") != "deploy,ada" {
		t.Errorf("certificate: signed by %s for %v", ssh.FingerprintSHA256(certificate.SignatureKey), certificate.ValidPrincipals)
	}
	if !strings.Contains(s.logs.String(), issuedLine) || !strings.Contains(s.logs.String(), "issuer=local") {
		t.Errorf("no audit line for the local CA:\n%s", s.logs)
	}

	// The page may narrow the principals, never widen them.
	status, body := s.signAsking(s.issuer.UserToken(), key, "ada")
	if narrowed := certificateOf(t, body, key); status != http.StatusOK || strings.Join(narrowed.ValidPrincipals, ",") != "ada" {
		t.Errorf("narrowed: %d %v", status, narrowed.ValidPrincipals)
	}
	for _, asked := range [][]string{{"root"}, {"ada", "root"}, {"grace"}} {
		status, body := s.signAsking(s.issuer.UserToken(), key, asked...)
		if status != http.StatusForbidden || body[fieldCode] != codeCertificateRefused {
			t.Errorf("asked for %v: %d %v", asked, status, body)
		}
	}

	// Someone outside the domain gets no certificate for their own name.
	other := s.issuer.Sign(s.issuer.Claims("eve@elsewhere.test", s.issuer.ClientID, time.Hour))
	if status, body := s.sign(other, testSigner(t).PublicKey()); status != http.StatusForbidden || body[fieldCode] != codeCertificateRefused {
		t.Errorf("another domain: %d %v", status, body)
	}
}

func TestTheLocalCAIsSignedThroughTheRelayOnlyAndAnswersItsPublicKey(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	if status, body := s.request(http.MethodGet, caPublicKeyPath, "", ""); status != http.StatusNotFound || body[fieldCode] != codeCertificatesOff {
		t.Errorf("without a local CA: %d %v", status, body)
	}
	s.withVault(testRole)
	if status, _ := s.request(http.MethodGet, caPublicKeyPath, "", ""); status != http.StatusNotFound {
		t.Errorf("with Vault: %d", status)
	}

	s.access.Page.Certificates = nil
	ca := s.withLocalCA()
	_, body := s.request(http.MethodGet, configPath, "", "")
	certificates, _ := body[keyCerts].(map[string]any)
	if len(certificates) != 2 || certificates["issuer"] != certs.NameLocal || certificates[keySigning] != certs.SigningRelay {
		t.Errorf("the page is told: %v", certificates)
	}

	response, err := http.Get(s.server.URL + caPublicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text, _ := io.ReadAll(response.Body)
	parsed, comment, _, _, err := ssh.ParseAuthorizedKey(text)
	if response.StatusCode != http.StatusOK || err != nil || string(parsed.Marshal()) != string(ca.PublicKey().Marshal()) || comment != "shellsetu-ca" {
		t.Errorf("CA public key: %d %q", response.StatusCode, text)
	}
	if !strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") || strings.Contains(string(text), "PRIVATE") {
		t.Errorf("content type %q", response.Header.Get("Content-Type"))
	}
}

// TestTheLocalCAReadsTheTokensClaimsThroughTheRelay: with the email claim, a required group and a short token, what
// the relay verified reaches the local CA: email_verified only as the boolean true, the group from the token, and the
// certificate ending LocalTokenGrace after the token.
func TestTheLocalCAReadsTheTokensClaimsThroughTheRelay(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.access.Verifier = oidc.New(oidc.Options{Issuer: s.issuer.URL, Audience: s.issuer.ClientID, UserClaim: "email", KeepClaims: []string{"groups"}})
	s.access.Certificates = certs.NewService(certs.NewLocal(certs.LocalOptions{
		Signer: testSigner(t), KeyFile: "/etc/ca/key", TTL: 8 * time.Hour, Principals: []string{"deploy"}, UserPrincipal: true,
		UserDomain: "example.test", VerifiedEmail: true, RequiredClaim: certs.RequiredClaim{Name: "groups", Value: "ssh-admins"},
	}), s.relay.logger)
	token := func(email string, verified any, groups ...string) string {
		claims := s.issuer.Claims(email, s.issuer.ClientID, 30*time.Minute)
		claims["email"] = email
		if verified != nil {
			claims["email_verified"] = verified
		}
		if groups != nil {
			claims["groups"] = groups
		}
		return s.issuer.Sign(claims)
	}
	started := time.Now()
	_, certificate := s.signed(token("ada@example.test", true, "staff", "ssh-admins"))
	if strings.Join(certificate.ValidPrincipals, ",") != "deploy,ada" {
		t.Errorf("principals %v", certificate.ValidPrincipals)
	}
	if end := time.Unix(int64(certificate.ValidBefore), 0); end.Before(started.Add(35*time.Minute-2*time.Second)) || end.After(time.Now().Add(35*time.Minute+time.Second)) {
		t.Errorf("valid until %s: not 5 minutes after the token", end)
	}
	refused := map[string]string{
		"email_verified as a string": token("ada@example.test", "true", "ssh-admins"),
		"email_verified false":       token("ada@example.test", false, "ssh-admins"),
		"no email_verified":          token("ada@example.test", nil, "ssh-admins"),
		"not in the group":           token("ada@example.test", true, "staff"),
		"Root":                       token("Root@example.test", true, "ssh-admins"),
	}
	for name, signedToken := range refused {
		if status, body := s.sign(signedToken, testSigner(t).PublicKey()); status != http.StatusForbidden || body[fieldCode] != codeCertificateRefused {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
}
