package certs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs/policy"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

// tokenLater is a token expiry far enough away that it never shortens a certificate.
var tokenLater = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

const (
	testPerson = "ada@example.test"
	testDomain = "example.test"
)

// localWith is a local CA with a fresh key and a fixed clock; adjust changes the options first.
func localWith(t *testing.T, now time.Time, adjust func(*LocalOptions)) (*Local, ssh.Signer) {
	t.Helper()
	ca := testSigner(t)
	options := LocalOptions{Signer: ca, KeyFile: "/etc/ca/key", TTL: 8 * time.Hour, Principals: []string{"deploy"}, Now: func() time.Time { return now }}
	if adjust != nil {
		adjust(&options)
	}
	return NewLocal(options), ca
}

// verified checks that certificate is a user certificate signed by ca that sshd would accept for principal at now.
func verified(t *testing.T, certificate *ssh.Certificate, ca ssh.PublicKey, principal string, now time.Time) error {
	t.Helper()
	checker := &ssh.CertChecker{
		IsUserAuthority: func(authority ssh.PublicKey) bool { return bytes.Equal(authority.Marshal(), ca.Marshal()) },
		Clock:           func() time.Time { return now },
	}
	if !checker.IsUserAuthority(certificate.SignatureKey) {
		return errors.New("not signed by the CA")
	}
	return checker.CheckCert(principal, certificate)
}

func TestTheLocalCASignsWhatItsPolicySays(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	local, ca := localWith(t, now, nil)
	key := testSigner(t).PublicKey()
	certificate, err := local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: testPerson, IDToken: "t"})
	if err != nil {
		t.Fatal(err)
	}
	// Through its wire form, as a server would see it.
	parsed, err := ssh.ParsePublicKey(certificate.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	certificate = parsed.(*ssh.Certificate)
	if err := verified(t, certificate, ca.PublicKey(), "deploy", now); err != nil {
		t.Errorf("not accepted for deploy: %v", err)
	}
	if verified(t, certificate, ca.PublicKey(), "root", now) == nil {
		t.Error("accepted for root, which the policy does not grant")
	}
	if verified(t, certificate, testSigner(t).PublicKey(), "deploy", now) == nil {
		t.Error("accepted for another CA")
	}
	checks := map[string]bool{
		"user certificate":      certificate.CertType == ssh.UserCert,
		"for the key":           bytes.Equal(certificate.Key.Marshal(), key.Marshal()),
		"principals":            strings.Join(certificate.ValidPrincipals, ",") == "deploy",
		"backdated by a minute": certificate.ValidAfter == uint64(now.Add(-time.Minute).Unix()),
		"valid for the TTL":     certificate.ValidBefore == uint64(now.Add(8*time.Hour).Unix()),
		"only permit-pty":       len(certificate.Extensions) == 1 && certificate.Extensions[policy.ExtensionPTY] == "",
		"no critical options":   len(certificate.CriticalOptions) == 0,
		"serial not zero":       certificate.Serial != 0,
		"key ID":                certificate.KeyId == "shellsetu user="+testPerson+" serial="+strconv.FormatUint(certificate.Serial, 10),
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("%s: %+v", name, certificate)
		}
	}
	// Expired after its TTL, not valid before its start.
	if verified(t, certificate, ca.PublicKey(), "deploy", now.Add(8*time.Hour+time.Second)) == nil || verified(t, certificate, ca.PublicKey(), "deploy", now.Add(-2*time.Minute)) == nil {
		t.Error("valid outside its window")
	}
}

func TestTheLocalCASerialsAreRandom(t *testing.T) {
	local, _ := localWith(t, time.Now(), nil)
	seen := map[uint64]bool{}
	for range 64 {
		certificate, err := local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: testSigner(t).PublicKey(), User: testPerson})
		if err != nil {
			t.Fatal(err)
		}
		if certificate.Serial == 0 || seen[certificate.Serial] {
			t.Fatalf("serial %d repeated or zero", certificate.Serial)
		}
		seen[certificate.Serial] = true
	}
	// A zero from the random source is drawn again; a source that gives nothing is a failure, not serial 0.
	zeros := io.MultiReader(bytes.NewReader(make([]byte, 8)), rand.Reader)
	if serial, err := randomSerial(zeros); err != nil || serial == 0 {
		t.Errorf("after a zero: %d %v", serial, err)
	}
	if _, err := randomSerial(bytes.NewReader(make([]byte, 64))); err == nil {
		t.Error("only zeros gave a serial")
	}
	if _, err := randomSerial(bytes.NewReader(nil)); err == nil {
		t.Error("an empty source gave a serial")
	}
}

func TestTheLocalCANeverSignsBeyondItsPolicy(t *testing.T) {
	now := time.Now()
	local, _ := localWith(t, now, func(o *LocalOptions) { o.UserPrincipal, o.UserDomain = true, testDomain })
	key := testSigner(t).PublicKey()
	sign := func(user string, asked ...string) (*ssh.Certificate, error) {
		return local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: user, Principals: asked})
	}
	certificate, err := sign(testPerson)
	if err != nil || strings.Join(certificate.ValidPrincipals, ",") != "deploy,ada" {
		t.Fatalf("policy: %v %v", certificate, err)
	}
	// The domain is compared in ASCII without case.
	if certificate, err = sign("ada@EXAMPLE.test"); err != nil || strings.Join(certificate.ValidPrincipals, ",") != "deploy,ada" {
		t.Errorf("the domain in capitals: %v %v", certificate, err)
	}
	// The name is the account's, in lowercase: sshd compares principals with the account name exactly.
	if certificate, err = sign("Ada.Lovelace@Example.TEST"); err != nil || strings.Join(certificate.ValidPrincipals, ",") != "deploy,ada.lovelace" {
		t.Errorf("a name in capitals: %v %v", certificate, err)
	}
	if certificate, err = sign(testPerson, "ada", "ada"); err != nil || strings.Join(certificate.ValidPrincipals, ",") != "ada" {
		t.Errorf("a narrower ask: %v %v", certificate, err)
	}
	many := make([]string, maxAskedPrincipals+1)
	for i := range many {
		many[i] = "deploy"
	}
	refusals := []struct {
		name, user string
		asked      []string
	}{
		{"a principal outside the policy", testPerson, []string{"root"}},
		{"one of several outside the policy", testPerson, []string{"ada", "root"}},
		{"someone else's name", testPerson, []string{"grace"}},
		{"too many asked", testPerson, many},
		{"another domain", "eve@elsewhere.test", nil},
		{"a domain that only ends the same", "eve@notexample.test", nil},
		{"no domain", "ada", nil},
		{"a name that is no user name", "-oProxyCommand=x@example.test", nil},
		{"a name with a space", "ada lovelace@example.test", nil},
		// Unicode case folding must not make another domain this one: U+212A KELVIN SIGN folds to "k", U+017F LONG S
		// to "s" (strings.EqualFold accepts both).
		{"a long s in the domain", "alice@example.te\u017ft", nil},
		{"a long s at the domain's start", "alice@\u017fxample.test", nil},
		{"two @", "a@b@example.test", nil},
		{"root in the domain", "root@example.test", nil},
		{"Root in the domain", "Root@example.test", nil},
	}
	for _, r := range refusals {
		var refused *Refused
		if _, err := sign(r.user, r.asked...); !errors.As(err, &refused) {
			t.Errorf("%s: %v, want a refusal", r.name, err)
		}
	}

	// The Kelvin sign (U+212A) folds to "k".
	kelvin, _ := localWith(t, now, func(o *LocalOptions) { o.UserPrincipal, o.UserDomain = true, "example.uk" })
	var lookalike *Refused
	if certificate, err := kelvin.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: "alice@example.u\u212a"}); !errors.As(err, &lookalike) {
		t.Errorf("the Kelvin sign in the domain: %v %v, want a refusal", certificate, err)
	}

	// Without the person's name and without fixed principals there is nothing to grant: refused, never empty.
	empty, _ := localWith(t, now, func(o *LocalOptions) { o.Principals = nil })
	var refused *Refused
	if _, err := empty.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: testPerson}); !errors.As(err, &refused) {
		t.Errorf("no principals: %v", err)
	}
}

func TestTheLocalCAGrantsOnlyConfiguredExtensionsAndOptions(t *testing.T) {
	local, _ := localWith(t, time.Now(), func(o *LocalOptions) {
		o.Extensions = []string{policy.ExtensionPTY, policy.ExtensionPortForwarding}
		o.SourceAddress = "203.0.113.7,10.42.0.0/16"
	})
	certificate, err := local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: testSigner(t).PublicKey(), User: testPerson})
	if err != nil {
		t.Fatal(err)
	}
	if len(certificate.Extensions) != 2 || certificate.Extensions[policy.ExtensionAgent] != "" || certificate.CriticalOptions["source-address"] != "203.0.113.7,10.42.0.0/16" {
		t.Errorf("extensions %v, options %v", certificate.Extensions, certificate.CriticalOptions)
	}
	if _, has := certificate.Extensions[policy.ExtensionAgent]; has {
		t.Error("agent forwarding granted")
	}
}

func TestKeyIDKeepsOnlyPrintableText(t *testing.T) {
	if id := KeyID("ada lovelace\n\x1b[31m@example.test", 7); id != "shellsetu user=ada_lovelace__[31m@example.test serial=7" {
		t.Errorf("key ID %q", id)
	}
	if id := KeyID(strings.Repeat("a", 500), 1); len(id) > keyIDLimit+40 {
		t.Errorf("unbounded key ID: %d", len(id))
	}
}

func TestTheLocalCAStartupCheck(t *testing.T) {
	local, ca := localWith(t, time.Now(), nil)
	logged, service := checkLogs(t, local)
	if !strings.Contains(logged, reachableLine+" issuer=local addr=/etc/ca/key") || service.Signing() != SigningRelay || service.Name() != NameLocal {
		t.Errorf("logged %q, signing %s", logged, service.Signing())
	}
	if !bytes.Equal(service.CAPublicKey().Marshal(), ca.PublicKey().Marshal()) {
		t.Error("the service does not answer the CA's public key")
	}
	if vault := NewService(vaultAt("http://127.0.0.1:1", nil), nil); vault.CAPublicKey() != nil {
		t.Error("Vault has a CA public key in the relay")
	}

	keyless := NewLocal(LocalOptions{KeyFile: "/nowhere", TTL: time.Hour, Principals: []string{"deploy"}})
	logged, _ = checkLogs(t, keyless)
	if !strings.Contains(logged, unreachableLine) || !strings.Contains(logged, "LOCAL_CA_KEY_FILE") || strings.Contains(logged, "pages_sign") {
		t.Errorf("without a key: %q", logged)
	}
	if _, err := keyless.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: testSigner(t).PublicKey(), User: testPerson}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("signing without a key: %v", err)
	}
}

// writeCAKey writes a new Ed25519 CA key in the OpenSSH format to dir/name, mode 0600, and returns it.
func writeCAKey(t *testing.T, dir, name string) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test-ca")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// TestACertificateFromTheLocalCALogsInToASSHServerThatTrustsIt: the key file read as the relay reads it at startup,
// the certificate signed, and a login with it to the development sshd, which trusts that CA (it is its ca_key).
func TestACertificateFromTheLocalCALogsInToASSHServerThatTrustsIt(t *testing.T) {
	dir := t.TempDir()
	ca := writeCAKey(t, dir, "ca_key")
	cfg, warnings := config.Load(func(key string) string {
		return map[string]string{
			"OIDC_ISSUER": "https://login.example.test", "OIDC_CLIENT_ID": "page-client", "CERT_ISSUER": "local",
			"LOCAL_CA_KEY_FILE": filepath.Join(dir, "ca_key"), "LOCAL_CA_USER_PRINCIPAL": "true", "LOCAL_CA_USER_DOMAIN": testDomain,
			"OIDC_USER_CLAIM": "email",
		}[key]
	})
	settings := cfg.Access.LocalCA
	// The one warning: no required claim limits who gets the user principal.
	unlimited := len(warnings) == 1 && strings.HasPrefix(warnings[0], "LOCAL_CA_USER_PRINCIPAL=true without LOCAL_CA_REQUIRED_CLAIM")
	if cfg.Access.Mode != config.AccessOn || !unlimited || settings == nil || settings.Key.Signer() == nil {
		t.Fatalf("mode %v, warnings %q, problems %q", cfg.Access.Mode, warnings, cfg.Access.Problems)
	}
	if !bytes.Equal(settings.Key.Signer().PublicKey().Marshal(), ca.PublicKey().Marshal()) {
		t.Fatal("another key was read")
	}
	local := NewLocal(optionsFrom(settings))

	server, err := devsshd.Start(devsshd.Options{StateDir: dir, Principal: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(server.HostPublicKey))
	if err != nil {
		t.Fatal(err)
	}

	user := testSigner(t)
	certificate, err := local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: user.PublicKey(), User: testPerson, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := ssh.NewCertSigner(certificate, user)
	if err != nil {
		t.Fatal(err)
	}
	login := func(name string) (*ssh.Client, error) {
		return ssh.Dial("tcp", server.Addr.String(), &ssh.ClientConfig{
			User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(identity)}, HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 10 * time.Second,
		})
	}
	client, err := login("ada")
	if err != nil {
		t.Fatalf("login with the local CA's certificate: %v", err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if output, err := session.Output("echo signed-by-the-relay"); err != nil || strings.TrimSpace(string(output)) != "signed-by-the-relay" {
		t.Errorf("command: %q %v", output, err)
	}

	// The same certificate is no good for a principal it was not signed for.
	if other, err := login("root"); err == nil {
		other.Close()
		t.Error("logged in as root with a certificate for ada")
	}
}

// optionsFrom is the local CA's options as cmd/server builds them from the settings.
func optionsFrom(settings *config.LocalCA) LocalOptions {
	return LocalOptions{
		Signer: settings.Key.Signer(), KeyFile: settings.KeyFile, TTL: settings.TTL, Principals: settings.Principals,
		UserPrincipal: settings.UserPrincipal, UserDomain: settings.UserDomain, VerifiedEmail: settings.VerifiedEmail,
		DenyUsers: settings.DenyUsers, RequiredClaim: RequiredClaim{Name: settings.RequiredClaim.Name, Value: settings.RequiredClaim.Value},
		Extensions: settings.Extensions,
	}
}

// localFromSettings is the local CA configured by settings (with sign-in, CERT_ISSUER=local and a fresh key file).
func localFromSettings(t *testing.T, settings map[string]string) *Local {
	t.Helper()
	dir := t.TempDir()
	writeCAKey(t, dir, "ca_key")
	values := map[string]string{"OIDC_ISSUER": "https://login.example.test", "OIDC_CLIENT_ID": "page-client", "CERT_ISSUER": "local",
		"LOCAL_CA_KEY_FILE": filepath.Join(dir, "ca_key")}
	for key, value := range settings {
		values[key] = value
	}
	cfg, warnings := config.Load(func(key string) string { return values[key] })
	if cfg.Access.Mode != config.AccessOn || cfg.Access.LocalCA == nil {
		t.Fatalf("mode %v, warnings %q", cfg.Access.Mode, warnings)
	}
	return NewLocal(optionsFrom(cfg.Access.LocalCA))
}

// claimSet stands in for a verified token's claims: name to the values it holds.
type claimSet map[string][]string

func (c claimSet) Has(name, value string) bool { return slices.Contains(c[name], value) }

// TestTheUserPrincipalNeedsAVerifiedName: from the email claim, only a verified address in the domain gives the
// person's own name, and never a denied one, in any case; a fixed principal does not make such a request pass.
func TestTheUserPrincipalNeedsAVerifiedName(t *testing.T) {
	local := localFromSettings(t, map[string]string{"OIDC_USER_CLAIM": "email", "LOCAL_CA_USER_PRINCIPAL": "true",
		"LOCAL_CA_USER_DOMAIN": testDomain, "LOCAL_CA_PRINCIPALS": "deploy", "LOCAL_CA_USER_DENY": "backup"})
	key := testSigner(t).PublicKey()
	sign := func(user string, verified bool) (*ssh.Certificate, error) {
		return local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: user, EmailVerified: verified})
	}
	certificate, err := sign(testPerson, true)
	if err != nil || strings.Join(certificate.ValidPrincipals, ",") != "deploy,ada" {
		t.Fatalf("a verified address: %v %v", certificate, err)
	}
	refusals := []struct {
		name, user string
		verified   bool
	}{
		{"an unverified address", testPerson, false},
		{"root", "root@" + testDomain, true},
		{"ROOT", "ROOT@" + testDomain, true},
		{"admin", "admin@" + testDomain, true},
		{"ec2-user", "ec2-user@" + testDomain, true},
		{"a name in LOCAL_CA_USER_DENY", "backup@" + testDomain, true},
		{"a name in LOCAL_CA_USER_DENY, in capitals", "Backup@" + testDomain, true},
	}
	// Cloud and distribution images' default users (usually with passwordless sudo) and service accounts: a shared
	// mailbox or a catch-all address in the domain must not make them anyone's.
	for _, name := range []string{"azureuser", "opc", "cloud-user", "fedora", "core", "rocky", "almalinux", "vagrant",
		"pi", "alpine", "arch", "www-data", "git", "postgres", "mysql", "ftp", "mail", "operator", "games", "halt", "shutdown", "lp",
		"news", "uucp", "man", "systemd-network", "systemd-resolve", "messagebus", "polkitd", "chrony", "nfsnobody"} {
		refusals = append(refusals, struct {
			name, user string
			verified   bool
		}{name, name + "@" + testDomain, true})
	}
	for _, r := range refusals {
		var refused *Refused
		if certificate, err := sign(r.user, r.verified); !errors.As(err, &refused) {
			t.Errorf("%s: %v %v, want a refusal", r.name, certificate, err)
		}
	}

	// Without a domain no user principal is ever granted (the settings refuse it; the signer does too).
	bare, _ := localWith(t, time.Now(), func(o *LocalOptions) { o.UserPrincipal = true })
	for _, user := range []string{"root", "alice", "alice@example.test", "alice@"} {
		var refused *Refused
		if _, err := bare.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: user, EmailVerified: true}); !errors.As(err, &refused) {
			t.Errorf("no domain, %s: %v", user, err)
		}
	}
}

// TestTheLocalCARequiresItsClaim: with LOCAL_CA_REQUIRED_CLAIM a token without the claim, with another value, or not
// a member of the array gets nothing, before any principal is looked at.
func TestTheLocalCARequiresItsClaim(t *testing.T) {
	local := localFromSettings(t, map[string]string{"LOCAL_CA_PRINCIPALS": "root", "LOCAL_CA_REQUIRED_CLAIM": "groups=ssh-admins"})
	key := testSigner(t).PublicKey()
	sign := func(claims ClaimSet) (*ssh.Certificate, error) {
		return local.Sign(context.Background(), Request{TokenExpires: tokenLater, PublicKey: key, User: testPerson, Claims: claims})
	}
	if certificate, err := sign(claimSet{"groups": {"staff", "ssh-admins"}}); err != nil || strings.Join(certificate.ValidPrincipals, ",") != "root" {
		t.Fatalf("a member: %v %v", certificate, err)
	}
	for name, claims := range map[string]ClaimSet{
		"no claims": nil, "no groups": claimSet{"roles": {"ssh-admins"}}, "another group": claimSet{"groups": {"staff"}},
		"a group that only starts the same": claimSet{"groups": {"ssh-admins-old"}},
	} {
		var refused *Refused
		if certificate, err := sign(claims); !errors.As(err, &refused) {
			t.Errorf("%s: %v %v, want a refusal", name, certificate, err)
		}
	}
}

// TestTheLocalCAsCertificateEndsWithTheSignIn: a certificate is valid for the TTL, but never longer than
// LocalTokenGrace after the token expires; a request whose token's expiry is unknown is refused.
func TestTheLocalCAsCertificateEndsWithTheSignIn(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	local, _ := localWith(t, now, nil)
	key := testSigner(t).PublicKey()
	sign := func(expires time.Time) (*ssh.Certificate, error) {
		return local.Sign(context.Background(), Request{TokenExpires: expires, PublicKey: key, User: testPerson})
	}
	certificate, err := sign(now.Add(30 * time.Minute))
	if err != nil || certificate.ValidBefore != uint64(now.Add(35*time.Minute).Unix()) {
		t.Errorf("a token for 30 more minutes: %v %v, want valid until %s", certificate, err, now.Add(35*time.Minute))
	}
	if certificate, err = sign(now.Add(10 * time.Hour)); err != nil || certificate.ValidBefore != uint64(now.Add(8*time.Hour).Unix()) {
		t.Errorf("a token longer than the TTL: %v %v", certificate, err)
	}
	var refused *Refused
	if _, err := sign(time.Time{}); !errors.As(err, &refused) {
		t.Errorf("no expiry: %v", err)
	}
}
