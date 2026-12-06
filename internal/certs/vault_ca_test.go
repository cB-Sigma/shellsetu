package certs

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	testRole     = "ssh-administrator"
	testSignPath = "ssh/sign/user"
)

// tlsVault serves the Vault stand-in over TLS, from a CA no system trusts (httptest's).
func tlsVault(t *testing.T) (*devauth.Vault, *httptest.Server) {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	vault := &devauth.Vault{Issuer: issuer, Audience: issuer.ClientID, Mount: "jwt", Role: testRole, SignPath: testSignPath, CA: testSigner(t), Principal: "root"}
	server := httptest.NewTLSServer(vault.Handler())
	t.Cleanup(server.Close)
	return vault, server
}

// vaultTrusting is the Vault issuer at addr, trusting extra besides the system's roots, as cmd/server builds it.
func vaultTrusting(addr string, ca *config.VaultCA) *Vault {
	options := VaultOptions{Addr: addr, JWTMount: "jwt", JWTRole: testRole, SignPath: testSignPath}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	options.Transport = transport
	if ca != nil {
		options.ExtraRoots, options.Misconfigured = ca.Certificates, ca.Problem
	}
	return NewVault(options)
}

// vaultCASetting reads VAULT_CA_CERT=value the way the relay does, with the other Vault settings complete.
func vaultCASetting(t *testing.T, value string) *config.VaultCA {
	t.Helper()
	values := map[string]string{
		"OIDC_ISSUER": "https://login.example/tenant/v2.0", "OIDC_CLIENT_ID": "page-client", "VAULT_ADDR": "https://vault.example",
		"VAULT_JWT_ROLE": testRole, "VAULT_SSH_SIGN_PATH": testSignPath, "VAULT_CA_CERT": value,
	}
	cfg, _ := config.Load(func(key string) string { return values[key] })
	if cfg.Access.Vault == nil || cfg.Access.Vault.CA == nil {
		t.Fatalf("VAULT_CA_CERT was not read: %+v", cfg.Access)
	}
	return cfg.Access.Vault.CA
}

func pemCertificate(certificate *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
}

func serverCAPEM(server *httptest.Server) string {
	return string(pemCertificate(server.Certificate()))
}

func TestTheVaultCheckTrustsVaultCACert(t *testing.T) {
	_, server := tlsVault(t)
	file := filepath.Join(t.TempDir(), "vault-ca.pem")
	if err := os.WriteFile(file, pemCertificate(server.Certificate()), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		ca      *config.VaultCA
		want    string
		signing string
	}{
		{name: "without the setting", want: `cause="` + MessageUntrusted + `"`, signing: SigningBrowser},
		{name: "inline", ca: vaultCASetting(t, serverCAPEM(server)), want: reachableLine, signing: SigningRelay},
		{name: "inline with literal \\n", ca: vaultCASetting(t, strings.ReplaceAll(serverCAPEM(server), "\n", `\n`)), want: reachableLine, signing: SigningRelay},
		{name: "file", ca: vaultCASetting(t, file), want: reachableLine, signing: SigningRelay},
		{name: "unusable setting", ca: vaultCASetting(t, "relative/ca.pem"), want: `cause="VAULT_CA_CERT is neither PEM certificates`, signing: SigningBrowser},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logged, service := checkLogs(t, vaultTrusting(server.URL, c.ca))
			if !strings.Contains(logged, c.want) || service.Signing() != c.signing {
				t.Errorf("logged %q, signing %s; want %q, %s", logged, service.Signing(), c.want, c.signing)
			}
		})
	}
}

func TestSigningGoesThroughVaultCACert(t *testing.T) {
	vault, server := tlsVault(t)
	key := testSigner(t).PublicKey()
	request := Request{IDToken: vault.Issuer.UserToken(), PublicKey: key, User: vault.Issuer.User}

	certificate, err := vaultTrusting(server.URL, vaultCASetting(t, serverCAPEM(server))).Sign(context.Background(), request)
	if err != nil || certificate.CertType != ssh.UserCert {
		t.Fatalf("with VAULT_CA_CERT: %v, %v", certificate, err)
	}
	if _, err := vaultTrusting(server.URL, nil).Sign(context.Background(), request); !errors.Is(err, ErrUnavailable) || Describe(err) != MessageUntrusted {
		t.Errorf("without it: %v", err)
	}
	misconfigured := vaultTrusting(server.URL, vaultCASetting(t, "garbage"))
	if _, err := misconfigured.Sign(context.Background(), request); !errors.Is(err, ErrUnavailable) {
		t.Errorf("unusable setting: %v", err)
	}
	if vault.Signed() != 1 {
		t.Errorf("Vault signed %d times, want 1", vault.Signed())
	}
}

func TestRootsWithKeepsTheSystemRoots(t *testing.T) {
	_, server := tlsVault(t)
	pool := RootsWith([]*x509.Certificate{server.Certificate()})
	if _, err := server.Certificate().Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Errorf("the extra CA is not trusted: %v", err)
	}
	if system, err := x509.SystemCertPool(); err == nil && !RootsWith(nil).Equal(system) {
		t.Error("without extra CAs the pool is not the system's roots")
	}
	if got := DescribeCA(server.Certificate()); !strings.HasPrefix(got, `CN="`) || !strings.Contains(got, " sha256=") || strings.Contains(got, "BEGIN") {
		t.Errorf("DescribeCA = %q", got)
	}
}
