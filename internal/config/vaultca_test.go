package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const rootA = "Root A"

// testPEM is a self-signed certificate named name, a CA when ca is set, valid from notBefore for a day.
func testPEM(t *testing.T, name string, ca bool, notBefore time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: notBefore, NotAfter: notBefore.Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testCA(t *testing.T, name string) string {
	return testPEM(t, name, true, time.Now().Add(-time.Hour))
}

func writeTemp(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// loadVaultCA loads the complete settings with VAULT_CA_CERT=value and returns what was read of it (the zero VaultCA
// when unset); sign-in must keep working whatever the value.
func loadVaultCA(t *testing.T, value string) (VaultCA, []string) {
	t.Helper()
	cfg, warnings := Load(env(with(complete(), keyVaultCACert, value)))
	if cfg.Access.Mode != AccessOn || cfg.Access.Vault == nil {
		t.Fatalf("mode = %v, problems = %q; VAULT_CA_CERT must never break sign-in", cfg.Access.Mode, cfg.Access.Problems)
	}
	if cfg.Access.Vault.CA == nil {
		return VaultCA{}, warnings
	}
	return *cfg.Access.Vault.CA, warnings
}

func commonNames(certificates []*x509.Certificate) string {
	names := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		names = append(names, certificate.Subject.CommonName)
	}
	return strings.Join(names, ",")
}

func TestVaultCACertIsRead(t *testing.T) {
	first, second := testCA(t, rootA), testCA(t, "Root B")
	cases := []struct{ name, value, want string }{
		{name: "inline", value: first, want: rootA},
		{name: "inline with literal \\n", value: strings.ReplaceAll(strings.TrimSpace(first), "\n", `\n`), want: rootA},
		{name: "several inline", value: first + second, want: "Root A,Root B"},
		{name: "path", value: writeTemp(t, first), want: rootA},
		{name: "path to several", value: writeTemp(t, first+"\n"+second), want: "Root A,Root B"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vault, warnings := loadVaultCA(t, c.value)
			if got := commonNames(vault.Certificates); got != c.want || vault.Problem != "" || len(warnings) != 0 {
				t.Errorf("CAs = %q, problem = %q, warnings = %q", got, vault.Problem, warnings)
			}
		})
	}
}

func TestVaultCACertUnusableIsWarnedAbout(t *testing.T) {
	ca := testCA(t, rootA)
	cases := []struct{ name, value, want string }{
		{name: "relative path", value: "certs/ca.pem", want: "neither PEM certificates nor an absolute path"},
		{name: "garbage", value: "not a certificate at all", want: "neither PEM certificates nor an absolute path"},
		{name: "garbage PEM", value: pemCertificateBegin + "\n!!!\n-----END CERTIFICATE-----", want: "holds no PEM certificate"},
		{name: "unparseable certificate", value: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})), want: "cannot be parsed"},
		{name: "not a CA", value: testPEM(t, "vault.example", false, time.Now().Add(-time.Hour)), want: `"vault.example") that is not a CA certificate`},
		{name: "a key beside it", value: ca + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")})), want: `type "PRIVATE KEY"`},
		{name: "missing file", value: filepath.Join(t.TempDir(), "absent.pem"), want: "cannot be read"},
		{name: "a directory", value: t.TempDir(), want: "not a regular file"},
		{name: "file of garbage", value: writeTemp(t, "garbage"), want: "holds no PEM certificate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vault, warnings := loadVaultCA(t, c.value)
			if len(vault.Certificates) != 0 || !strings.Contains(vault.Problem, c.want) {
				t.Errorf("CAs = %d, problem = %q, want %q", len(vault.Certificates), vault.Problem, c.want)
			}
			if len(warnings) != 1 || !strings.HasPrefix(warnings[0], keyVaultCACert+" ") || !strings.Contains(warnings[0], "signs in the browser") {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestVaultCACertOutsideItsValidityIsLoadedWithAWarning(t *testing.T) {
	vault, warnings := loadVaultCA(t, testPEM(t, "Old Root", true, time.Now().Add(-48*time.Hour)))
	if len(vault.Certificates) != 1 || vault.Problem != "" {
		t.Errorf("CAs = %d, problem = %q", len(vault.Certificates), vault.Problem)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], `"Old Root" is outside its validity`) {
		t.Errorf("warnings = %q", warnings)
	}
}

func TestVaultCACertEmptyIsUnsetAndAloneChangesNothing(t *testing.T) {
	if vault, warnings := loadVaultCA(t, "  "); len(vault.Certificates) != 0 || vault.Problem != "" || len(warnings) != 0 {
		t.Errorf("empty: %+v %q", vault, warnings)
	}
	// Alone it switches nothing on, but it says Vault was meant: no browser keychain, and one warning naming it.
	cfg, warnings := Load(env(map[string]string{keyVaultCACert: "certs/ca.pem"}))
	if cfg.Access.Mode != AccessOff || cfg.Keychain.Driver != KeychainOff || len(warnings) != 1 || !strings.HasPrefix(warnings[0], keyVaultCACert+" is set but Vault is not") {
		t.Errorf("alone: mode = %v, keychain = %q, warnings = %q", cfg.Access.Mode, cfg.Keychain.Driver, warnings)
	}
}
