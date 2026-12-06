package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs/policy"
)

const testPassphrase = "correct horse battery staple"

// writeFile writes contents to a new file in a test directory with mode, and returns its path.
func writeFile(t *testing.T, name string, contents []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, contents, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// openSSHKey is key in the OpenSSH private key format; encrypted with passphrase when it is not empty.
func openSSHKey(t *testing.T, key any, passphrase string) []byte {
	t.Helper()
	var (
		block *pem.Block
		err   error
	)
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, "test-ca")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "test-ca", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func ed25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// dsaKey is a "DSA PRIVATE KEY" PEM block, as old ssh-keygen wrote them. The numbers need not make a working key:
// the relay must refuse it for what it is.
func dsaKey(t *testing.T) []byte {
	t.Helper()
	encoded, err := asn1.Marshal(struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8), big.NewInt(3)})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: encoded})
}

// withLocal is sign-in with CERT_ISSUER=local, a key file and the pairs given.
func withLocal(keyFile string, pairs ...string) map[string]string {
	return withAll(withAll(signInOnly(), keyCertIssuer, IssuerLocal, keyLocalKeyFile, keyFile, keyLocalPrincipals, "deploy"), pairs...)
}

func TestTheLocalCAsSettings(t *testing.T) {
	keyFile := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o600)
	cfg, warnings := Load(env(withLocal(keyFile)))
	local := cfg.Access.LocalCA
	if cfg.Access.Mode != AccessOn || cfg.Access.CertIssuer != IssuerLocal || len(warnings) != 0 || local == nil {
		t.Fatalf("mode %v, issuer %q, warnings %q, problems %q", cfg.Access.Mode, cfg.Access.CertIssuer, warnings, cfg.Access.Problems)
	}
	if local.Key.Signer() == nil || local.KeyFile != keyFile || local.TTL != DefaultLocalTTL || strings.Join(local.Principals, ",") != "deploy" ||
		local.UserPrincipal || strings.Join(local.Extensions, ",") != policy.ExtensionPTY || local.SourceAddress != "" {
		t.Errorf("defaults: %+v", local)
	}

	values := withLocal(keyFile, keyLocalTTL, "2h", keyLocalPrincipals, "deploy, ops,deploy", keyLocalUserPrincipal, "TRUE",
		keyLocalUserDomain, "Example.COM", keyUserClaim, claimEmail, keyLocalUserDeny, "backup, Oracle",
		keyLocalRequiredClaim, " groups = ssh-admins ", keyLocalExtensions, "permit-pty,permit-port-forwarding", keyLocalSourceAddress, "203.0.113.7, 10.42.1.0/16")
	cfg, warnings = Load(env(values))
	local = cfg.Access.LocalCA
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || local.TTL != 2*time.Hour || strings.Join(local.Principals, ",") != "deploy,ops" ||
		!local.UserPrincipal || local.UserDomain != "example.com" || !local.VerifiedEmail || local.TrustUserClaim ||
		strings.Join(local.DenyUsers, ",") != "backup,Oracle" || local.RequiredClaim != (RequiredClaim{Name: "groups", Value: "ssh-admins"}) ||
		len(local.Extensions) != 2 || local.SourceAddress != "203.0.113.7,10.42.0.0/16" {
		t.Errorf("read: %+v, warnings %q, problems %q", local, warnings, cfg.Access.Problems)
	}

	// The person's own name alone is a policy too: in a domain, from a verified address.
	cfg, _ = Load(env(withLocal(keyFile, keyLocalPrincipals, "", keyLocalUserPrincipal, "true", keyLocalUserDomain, "example.com", keyUserClaim, claimEmail)))
	if cfg.Access.Mode != AccessOn || !cfg.Access.LocalCA.VerifiedEmail {
		t.Errorf("user principal only: %q", cfg.Access.Problems)
	}
	// Or from another claim, when the operator states that people cannot choose it (Entra ID's UPN).
	cfg, _ = Load(env(withLocal(keyFile, keyLocalUserPrincipal, "true", keyLocalUserDomain, "example.com", keyUserClaim, "upn", keyLocalTrustClaim, "true")))
	if local := cfg.Access.LocalCA; cfg.Access.Mode != AccessOn || local.VerifiedEmail || !local.TrustUserClaim {
		t.Errorf("a trusted claim: %q %+v", cfg.Access.Problems, local)
	}
	// The value of a required claim is everything after the first "=".
	cfg, _ = Load(env(withLocal(keyFile, keyLocalRequiredClaim, "https://example.com/roles=a=b c")))
	if claim := cfg.Access.LocalCA.RequiredClaim; cfg.Access.Mode != AccessOn || claim != (RequiredClaim{Name: "https://example.com/roles", Value: "a=b c"}) {
		t.Errorf("a namespaced claim: %q %+v", cfg.Access.Problems, claim)
	}
}

// TestAnAdministrativePrincipalWithoutARequiredClaimIsWarnedAbout: root (or another account of DeniedUsers, in any
// case) for everyone who can sign in is allowed but warned about, unless a claim limits who gets it; so is the user
// principal.
func TestAnAdministrativePrincipalWithoutARequiredClaimIsWarnedAbout(t *testing.T) {
	keyFile := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o600)
	const warning = "LOCAL_CA_PRINCIPALS grants root to everyone who can sign in: set LOCAL_CA_REQUIRED_CLAIM"
	cfg, warnings := Load(env(withLocal(keyFile, keyLocalPrincipals, "deploy,root")))
	if cfg.Access.Mode != AccessOn || len(warnings) != 1 || !strings.Contains(warnings[0], warning) {
		t.Errorf("root without a claim: %v %q", cfg.Access.Mode, warnings)
	}
	if _, warnings := Load(env(withLocal(keyFile, keyLocalPrincipals, "Admin"))); len(warnings) != 1 || !strings.Contains(warnings[0], "grants Admin") {
		t.Errorf("Admin without a claim: %q", warnings)
	}
	cfg, warnings = Load(env(withLocal(keyFile, keyLocalPrincipals, "deploy,root", keyLocalRequiredClaim, "groups=ssh-admins")))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 {
		t.Errorf("root with a claim: %v %q", cfg.Access.Mode, warnings)
	}
	if _, warnings := Load(env(withLocal(keyFile))); len(warnings) != 0 {
		t.Errorf("deploy: %q", warnings)
	}

	// The user principal without a claim: a verified address proves only mailbox access, and many may receive one.
	const userWarning = "LOCAL_CA_USER_PRINCIPAL=true without LOCAL_CA_REQUIRED_CLAIM: everyone who can sign in with a name in LOCAL_CA_USER_DOMAIN"
	user := []string{keyLocalUserPrincipal, "true", keyLocalUserDomain, "example.com", keyUserClaim, claimEmail}
	cfg, warnings = Load(env(withLocal(keyFile, user...)))
	if cfg.Access.Mode != AccessOn || len(warnings) != 1 || !strings.Contains(warnings[0], userWarning) {
		t.Errorf("a user principal without a claim: %v %q", cfg.Access.Mode, warnings)
	}
	cfg, warnings = Load(env(withLocal(keyFile, append(user, keyLocalRequiredClaim, "groups=ssh")...)))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 {
		t.Errorf("a user principal with a claim: %v %q", cfg.Access.Mode, warnings)
	}
}

// TestTheLocalCAsSmallerChecks: the setting a key problem names, a passphrase an unencrypted key does not use, and a
// FIFO where the key file should be (refused without waiting for a writer).
func TestTheLocalCAsSmallerChecks(t *testing.T) {
	checkIssuer(t, withLocal("", keyLocalKey, "file:ca_key"), "", "LOCAL_CA_KEY is not an absolute path")
	keyFile := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o600)
	passphrase := writeFile(t, "p", []byte(testPassphrase), 0o600)
	cfg, warnings := Load(env(withLocal(keyFile, keyLocalPassphrase, passphrase)))
	if cfg.Access.Mode != AccessOn || len(warnings) != 1 || !strings.Contains(warnings[0], "LOCAL_CA_KEY_PASSPHRASE_FILE is set but the key in "+keyFile+" is not encrypted") {
		t.Errorf("an unused passphrase: %v %q", cfg.Access.Mode, warnings)
	}

	fifo := filepath.Join(t.TempDir(), "ca_key")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	done := make(chan Config, 1)
	go func() {
		cfg, _ := Load(env(withLocal(fifo)))
		done <- cfg
	}()
	select {
	case cfg := <-done:
		if cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(cfg.Access.Problems, "\n"), "not a regular file") {
			t.Errorf("a FIFO: %v %q", cfg.Access.Mode, cfg.Access.Problems)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading the settings waits on a FIFO")
	}
}

func TestTheLocalCAKeyNeverPrints(t *testing.T) {
	key := ed25519Key(t)
	keyFile := writeFile(t, "ca_key", openSSHKey(t, key, ""), 0o600)
	cfg, _ := Load(env(withLocal(keyFile)))
	seed := fmt.Sprintf("%x", key.Seed())
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if printed := fmt.Sprintf(format, cfg); strings.Contains(printed, seed) || strings.Contains(printed, fmt.Sprint([]byte(key.Seed()))) {
			t.Errorf("%s prints the key", format)
		}
	}
	if text, _ := cfg.Access.LocalCA.Key.MarshalText(); !strings.Contains(string(text), "redacted") {
		t.Errorf("MarshalText = %q", text)
	}
}

func TestTheLocalCAKeysThatAreAccepted(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := openSSHKey(t, ed25519Key(t), testPassphrase)
	passphrase := writeFile(t, "passphrase", []byte(testPassphrase+"\n"), 0o400)
	cases := map[string]map[string]string{
		"ECDSA P-256":               withLocal(writeFile(t, "ca_key", openSSHKey(t, ecdsaKey, ""), 0o400)),
		"group-readable 0640":       withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o640)),
		"group-readable 0440":       withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o440)),
		"RSA 3072":                  withLocal(writeFile(t, "ca_key", openSSHKey(t, rsaKey, ""), 0o600)),
		"encrypted, with its words": withLocal(writeFile(t, "ca_key", encrypted, 0o600), keyLocalPassphrase, passphrase),
	}
	for name, values := range cases {
		cfg, warnings := Load(env(values))
		if cfg.Access.Mode != AccessOn || len(warnings) != 0 || cfg.Access.LocalCA.Key.Signer() == nil {
			t.Errorf("%s: problems %q, warnings %q", name, cfg.Access.Problems, warnings)
		}
	}
}

func TestTheLocalCASettingsThatAreRefused(t *testing.T) {
	good := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o600)
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), testPassphrase), 0o600)
	cases := []struct {
		name    string
		values  map[string]string
		problem string
	}{
		{"no key at all", withLocal(""), "LOCAL_CA_KEY is not set"},
		{"a relative path", withLocal("ca_key"), "is not an absolute path"},
		{"a missing file", withLocal("/nonexistent/ca_key"), "cannot be read"},
		{"a directory", withLocal(t.TempDir()), "not a regular file"},
		{"world-readable", withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o644)), "others may read or write, or its group may write (mode 0644)"},
		{"readable by others only", withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o604)), "mode 0604"},
		{"group-writable", withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o660)), "mode 0660"},
		{"group-executable", withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o650)), "mode 0650"},
		{"world-writable", withLocal(writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o602)), "mode 0602"},
		{"not a key", withLocal(writeFile(t, "ca_key", []byte("hello"), 0o600)), "is not an OpenSSH private key"},
		{"a public key", withLocal(writeFile(t, "ca_key", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"), 0o600)), "is not an OpenSSH private key"},
		{"RSA 2048", withLocal(writeFile(t, "ca_key", openSSHKey(t, small, ""), 0o600)), "is an RSA key of 2048 bits"},
		{"DSA", withLocal(writeFile(t, "ca_key", dsaKey(t), 0o600)), "never DSA"},
		{"encrypted without a passphrase", withLocal(encrypted), "is encrypted: set LOCAL_CA_KEY_PASSPHRASE_FILE"},
		{"encrypted, wrong passphrase", withLocal(encrypted, keyLocalPassphrase, writeFile(t, "p", []byte("wrong"), 0o600)), "cannot be decrypted"},
		{"a readable passphrase file", withLocal(encrypted, keyLocalPassphrase, writeFile(t, "p", []byte(testPassphrase), 0o644)), "LOCAL_CA_KEY_PASSPHRASE_FILE names"},
		{"an empty passphrase file", withLocal(encrypted, keyLocalPassphrase, writeFile(t, "p", []byte("\n"), 0o600)), "names an empty file"},
		{"a TTL that is no duration", withLocal(good, keyLocalTTL, "eight hours"), "LOCAL_CA_TTL=\"eight hours\" is not a duration"},
		{"a TTL too short", withLocal(good, keyLocalTTL, "1m"), "is not a duration from 5m0s to 24h0m0s"},
		{"a TTL too long", withLocal(good, keyLocalTTL, "25h"), "is not a duration"},
		{"a principal with a space", withLocal(good, keyLocalPrincipals, "root,deploy user"), "is not a comma-separated list of user names"},
		{"a principal that is an option", withLocal(good, keyLocalPrincipals, "-oProxyCommand"), "is not a comma-separated list"},
		{"an empty principal", withLocal(good, keyLocalPrincipals, "root,,deploy"), "is not a comma-separated list"},
		{"a wildcard principal", withLocal(good, keyLocalPrincipals, "*"), "is not a comma-separated list"},
		{"no principals at all", withLocal(good, keyLocalPrincipals, ""), "a certificate without any would be valid for every account"},
		{"user principal not a boolean", withLocal(good, keyLocalUserPrincipal, "yes"), "LOCAL_CA_USER_PRINCIPAL=\"yes\" is not true or false"},
		{"a domain without the user principal", withLocal(good, keyLocalUserDomain, "example.com"), "the domain would not be used"},
		{"a domain that is not one", withLocal(good, keyLocalUserPrincipal, "true", keyLocalUserDomain, "example com"), "is not a domain name"},
		{"a user principal without a domain", withLocal(good, keyLocalUserPrincipal, "true", keyUserClaim, claimEmail), "LOCAL_CA_USER_PRINCIPAL=true needs LOCAL_CA_USER_DOMAIN"},
		{"a user principal from preferred_username", withLocal(good, keyLocalUserPrincipal, "true", keyLocalUserDomain, "example.com"), "OIDC_USER_CLAIM=preferred_username, which people may be able to choose"},
		{"a user principal from upn, not trusted", withLocal(good, keyLocalUserPrincipal, "true", keyLocalUserDomain, "example.com", keyUserClaim, "upn"), "set LOCAL_CA_TRUST_USER_CLAIM=true"},
		{"trust not a boolean", withLocal(good, keyLocalTrustClaim, "yes"), "LOCAL_CA_TRUST_USER_CLAIM=\"yes\" is not true or false"},
		{"a denied name that is no user name", withLocal(good, keyLocalUserDeny, "backup,ora cle"), "LOCAL_CA_USER_DENY=\"backup,ora cle\" is not a comma-separated list"},
		{"a required claim without a value", withLocal(good, keyLocalRequiredClaim, "groups"), "is not claim=value"},
		{"a required claim with an empty value", withLocal(good, keyLocalRequiredClaim, "groups="), "is not claim=value"},
		{"a required claim without a name", withLocal(good, keyLocalRequiredClaim, "=ssh-admins"), "is not claim=value"},
		{"a required claim whose name is none", withLocal(good, keyLocalRequiredClaim, "my groups=ssh-admins"), "is not claim=value"},
		{"a required claim with a control character", withLocal(good, keyLocalRequiredClaim, "groups=ssh\tadmins"), "is not claim=value"},
		{"an unknown extension", withLocal(good, keyLocalExtensions, "permit-pty,permit-everything"), "names something other than permit-pty"},
		{"a source address that is not one", withLocal(good, keyLocalSourceAddress, "10.0.0.0/8,somewhere"), "is not a comma-separated list of IP addresses"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { checkIssuer(t, c.values, "", c.problem) })
	}
}

func TestTheLocalCAIsChosenOnlyByName(t *testing.T) {
	keyFile := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o600)
	// LOCAL_CA_* left over next to a working Vault, OpenBao or step-ca do nothing but say so.
	working := map[string]map[string]string{
		"vault": complete(), "openbao": with(complete(), keyCertIssuer, IssuerOpenBao), "step-ca": withStep(signInOnly()),
		"chosen vault, step-ca too": with(withStep(complete()), keyCertIssuer, IssuerVault),
	}
	for name, values := range working {
		cfg, warnings := Load(env(withAll(values, keyLocalKeyFile, keyFile, keyLocalPrincipals, "deploy", keyLocalUserPrincipal, "true")))
		if cfg.Access.Mode != AccessOn || cfg.Access.LocalCA != nil || cfg.Access.CertIssuer == IssuerLocal ||
			!strings.Contains(strings.Join(warnings, "\n"), "LOCAL_CA_* settings are set but CERT_ISSUER is not local: they are ignored") {
			t.Errorf("%s: mode %v, issuer %q, warnings %q, problems %q", name, cfg.Access.Mode, cfg.Access.CertIssuer, warnings, cfg.Access.Problems)
		}
	}
	// With no issuer at all they are a local CA without CERT_ISSUER: broken, never sign-in without certificates and
	// never the trial.
	checkIssuer(t, withAll(signInOnly(), keyLocalKeyFile, keyFile), "", "LOCAL_CA_* settings are set but CERT_ISSUER is not local: set CERT_ISSUER=local")
	for _, values := range []map[string]string{
		{keyLocalKeyFile: keyFile, keyLocalPrincipals: "root"}, {keyLocalKey: "file:" + keyFile}, {keyLocalPrincipals: "root"},
	} {
		cfg, _ := Load(env(values))
		problems := strings.Join(cfg.Access.Problems, "\n")
		if cfg.Access.Mode != AccessBroken || !strings.Contains(problems, "CERT_ISSUER is not local") || !strings.Contains(problems, "OIDC_ISSUER is not set") {
			t.Errorf("%v alone: mode %v, problems %q", values, cfg.Access.Mode, cfg.Access.Problems)
		}
	}
	// With Vault configured too, CERT_ISSUER=local signs locally and Vault stays for the keychain.
	cfg, warnings := Load(env(withAll(complete(), keyCertIssuer, IssuerLocal, keyLocalKeyFile, keyFile, keyLocalPrincipals, "deploy")))
	if cfg.Access.Mode != AccessOn || cfg.Access.CertIssuer != IssuerLocal || cfg.Access.Vault == nil || len(warnings) != 0 {
		t.Errorf("mode %v, issuer %q, warnings %q", cfg.Access.Mode, cfg.Access.CertIssuer, warnings)
	}
	// It needs sign-in like every issuer: the relay must know who the certificate is for.
	checkIssuer(t, map[string]string{keyCertIssuer: IssuerLocal, keyLocalKeyFile: keyFile}, "", "OIDC_ISSUER is not set")
}

func TestOpenBaoIsVaultByName(t *testing.T) {
	checkIssuer(t, with(complete(), keyCertIssuer, IssuerOpenBao), IssuerOpenBao, "")
	checkIssuer(t, with(complete(), keyCertIssuer, "OpenBao"), IssuerOpenBao, "")
	checkIssuer(t, with(withStep(complete()), keyCertIssuer, IssuerOpenBao), IssuerOpenBao, "")
	checkIssuer(t, with(withStep(signInOnly()), keyCertIssuer, IssuerOpenBao), "", "CERT_ISSUER=openbao but OpenBao is not configured (VAULT_ADDR)")
	// Never inferred: VAULT_ADDR alone is Vault.
	checkIssuer(t, complete(), IssuerVault, "")
	cfg, _ := Load(env(with(complete(), keyCertIssuer, IssuerOpenBao)))
	if cfg.Access.Vault == nil || cfg.Access.Vault.Addr != "https://vault.example" {
		t.Errorf("OpenBao reads the VAULT_* settings: %+v", cfg.Access.Vault)
	}
}

func TestTheLocalCAKeyCanBeInACloudKeyService(t *testing.T) {
	keyFile := writeFile(t, "ca_key", openSSHKey(t, ed25519Key(t), ""), 0o600)
	accepted := map[string][2]string{
		"file:" + keyFile: {KeySourceFile, ""},
		"awskms:arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab":         {KeySourceAWS, "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"},
		"awskms:arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/mrk-1234abcd":                      {KeySourceAWS, "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/mrk-1234abcd"},
		"gcpkms:projects/my-project/locations/global/keyRings/ssh/cryptoKeys/ca/cryptoKeyVersions/3": {KeySourceGCP, "projects/my-project/locations/global/keyRings/ssh/cryptoKeys/ca/cryptoKeyVersions/3"},
		"azurekv:https://my-vault.vault.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef":      {KeySourceAzure, "https://my-vault.vault.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef"},
		"azurekv:https://my-hsm.managedhsm.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef":   {KeySourceAzure, "https://my-hsm.managedhsm.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef"},
	}
	for spec, want := range accepted {
		cfg, warnings := Load(env(withLocal("", keyLocalKey, spec)))
		local := cfg.Access.LocalCA
		if cfg.Access.Mode != AccessOn || len(warnings) != 0 || local.KeySource != want[0] || local.KeyRef != want[1] {
			t.Errorf("%s: %+v, problems %q", spec, local, cfg.Access.Problems)
		}
		// Only a file's key is read: a cloud key is named, never fetched, while the configuration is read.
		if (local.KeySource == KeySourceFile) != (local.Key.Signer() != nil) {
			t.Errorf("%s: key read %v", spec, local.Key.Signer() != nil)
		}
	}

	refused := []struct{ name, spec, problem string }{
		{"no source", "/etc/ca_key", "names no key source"},
		{"an unknown source", "vault:ssh-ca", "names no key source"},
		{"an alias, not a key ARN", "awskms:arn:aws:kms:eu-west-1:123456789012:alias/ssh-ca", "is not awskms:<key ARN>"},
		{"a key ID, not an ARN", "awskms:1234abcd-12ab-34cd-56ef-1234567890ab", "is not awskms:<key ARN>"},
		{"another service's ARN", "awskms:arn:aws:s3:eu-west-1:123456789012:key/abc", "is not awskms:<key ARN>"},
		{"a key without its version", "gcpkms:projects/my-project/locations/global/keyRings/ssh/cryptoKeys/ca", "is not gcpkms:"},
		{"a key version 0", "gcpkms:projects/my-project/locations/global/keyRings/ssh/cryptoKeys/ca/cryptoKeyVersions/0", "is not gcpkms:"},
		{"Key Vault without a version", "azurekv:https://my-vault.vault.azure.net/keys/ssh-ca", "is not azurekv:"},
		{"Key Vault over http", "azurekv:http://my-vault.vault.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef", "is not azurekv:"},
		{"another host", "azurekv:https://my-vault.example.com/keys/ssh-ca/0123456789abcdef0123456789abcdef", "is not azurekv:"},
		{"a host inside the suffix", "azurekv:https://evil.my-vault.vault.azure.net/keys/ssh-ca/0123456789abcdef0123456789abcdef", "is not azurekv:"},
		{"a secret, not a key", "azurekv:https://my-vault.vault.azure.net/secrets/ssh-ca/0123456789abcdef0123456789abcdef", "is not azurekv:"},
	}
	for _, r := range refused {
		checkIssuer(t, withLocal("", keyLocalKey, r.spec), "", r.problem)
	}
	checkIssuer(t, withLocal(keyFile, keyLocalKey, "file:"+keyFile), "", "LOCAL_CA_KEY and LOCAL_CA_KEY_FILE are both set")
	checkIssuer(t, withLocal("", keyLocalKey, "file:ca_key"), "", "is not an absolute path")
	passphrase := writeFile(t, "p", []byte(testPassphrase), 0o600)
	checkIssuer(t, withLocal("", keyLocalKey, "awskms:arn:aws:kms:eu-west-1:123456789012:key/abc", keyLocalPassphrase, passphrase), "", "needs no passphrase")
}
