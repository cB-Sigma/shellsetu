package certs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// openBaoAt is the Vault driver named for OpenBao, at addr, as cmd/server builds it for CERT_ISSUER=openbao.
func openBaoAt(addr string) *Vault {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return NewVault(VaultOptions{Name: NameOpenBao, Addr: addr, JWTMount: "jwt", JWTRole: "ssh-administrator", SignPath: "ssh/sign/user", Transport: transport})
}

// TestOpenBaoIsTheVaultDriverUnderItsOwnName: the stand-in answers every request as Vault does, which is what
// OpenBao does too (same paths, bodies, X-Vault-Token and error shape); the driver signs, revokes and names itself
// openbao.
func TestOpenBaoIsTheVaultDriverUnderItsOwnName(t *testing.T) {
	vault, addr := fakeVault(t)
	bao := openBaoAt(addr)
	if bao.Name() != NameOpenBao || NewVault(VaultOptions{}).Name() != NameVault || NewVault(VaultOptions{Name: "other"}).Name() != NameVault {
		t.Errorf("names: %s", bao.Name())
	}
	key := testSigner(t).PublicKey()
	if _, err := bao.Sign(context.Background(), Request{IDToken: vault.Issuer.UserToken(), PublicKey: key}); err != nil {
		t.Fatal(err)
	}
	if counts := vault.Counts(); counts.Logins != 1 || counts.Signed != 1 || counts.Revoked != 1 || counts.Tokens != 0 {
		t.Errorf("counts %+v", counts)
	}
	logged, service := checkLogs(t, bao)
	if !strings.Contains(logged, reachableLine+" issuer=openbao addr="+addr) || service.Signing() != SigningRelay || !service.issuer.BrowserCanSign() {
		t.Errorf("logged %q", logged)
	}
}

// TestTheCheckReadsOpenBaosHealthCodes: OpenBao's sys/health answers 200 active, 429 standby, 501 uninitialized and
// 503 sealed, as Vault does.
func TestTheCheckReadsOpenBaosHealthCodes(t *testing.T) {
	for status, reachable := range map[int]bool{http.StatusOK: true, http.StatusTooManyRequests: true, http.StatusNotImplemented: false, http.StatusServiceUnavailable: false} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != "/v1/sys/health" {
				http.NotFound(w, req)
				return
			}
			w.WriteHeader(status)
		}))
		err := openBaoAt(server.URL).Check(context.Background())
		server.Close()
		if (err == nil) != reachable {
			t.Errorf("status %d: %v", status, err)
		}
	}
}
