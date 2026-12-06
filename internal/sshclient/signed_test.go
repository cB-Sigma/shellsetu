package sshclient

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

// postJSON posts body to a fake Vault the way the page does and decodes the answer.
func postJSON(t *testing.T, url, vaultToken string, body, out any) int {
	t.Helper()
	payload, _ := json.Marshal(body)
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if vaultToken != "" {
		request.Header.Set("X-Vault-Token", vaultToken)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_ = json.NewDecoder(response.Body).Decode(out)
	return response.StatusCode
}

// TestAKeyMadeHereAndSignedAfterSignInSignsIn is the signed-in path without a browser: GenerateKey makes the key, a
// (fake) Vault signs its public half for a (fake) issuer's token, and the SSH server, which trusts that CA, lets the
// pair in. The private key goes nowhere but into the connection.
func TestAKeyMadeHereAndSignedAfterSignInSignsIn(t *testing.T) {
	state := t.TempDir()
	server := startServer(t, devsshd.Options{StateDir: state})
	caText, err := os.ReadFile(filepath.Join(state, "ca_key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.ParsePrivateKey(caText)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.URL = "https://issuer.test"
	vault := &devauth.Vault{Issuer: issuer, Audience: issuer.ClientID, Mount: "jwt", Role: "ssh-administrator", SignPath: "ssh/sign/administrator-access", CA: ca, Principal: "root"}
	vaultServer := httptest.NewServer(vault.Handler())
	defer vaultServer.Close()

	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var login struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	loginURL := vaultServer.URL + "/v1/auth/jwt/login"
	if status := postJSON(t, loginURL, "", map[string]string{"role": "ssh-administrator", "jwt": issuer.UserToken()}, &login); status != http.StatusOK || login.Auth.ClientToken == "" {
		t.Fatalf("login = %d", status)
	}
	for name, jwt := range map[string]string{
		"a token for another audience": issuer.Sign(issuer.Claims(issuer.User, "another-app", 0)),
		"no token":                     "",
	} {
		var refused struct{}
		if status := postJSON(t, loginURL, "", map[string]string{"role": "ssh-administrator", "jwt": jwt}, &refused); status == http.StatusOK {
			t.Errorf("the fake Vault let in %s", name)
		}
	}
	var signed struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
	}
	signURL := vaultServer.URL + "/v1/ssh/sign/administrator-access"
	request := map[string]string{"public_key": public, "cert_type": "user"}
	if status := postJSON(t, signURL, "not-a-vault-token", request, &signed); status != http.StatusForbidden {
		t.Errorf("signing without a login = %d, want 403", status)
	}
	if status := postJSON(t, signURL, login.Auth.ClientToken, request, &signed); status != http.StatusOK {
		t.Fatalf("sign = %d", status)
	}
	if strings.Contains(public, "PRIVATE") || vault.Signed() != 1 || vault.Logins() != 1 {
		t.Fatalf("signed %d, logins %d", vault.Signed(), vault.Logins())
	}

	identity := Identity{PrivateKey: private, Certificate: signed.Data.SignedKey}
	_, info, failure := ParseIdentity(identity)
	if failure != nil || info.Certificate == nil || info.Certificate.KeyID != "vault-jwt-"+issuer.User || len(info.Certificate.Principals) != 1 || info.Certificate.Principals[0] != "root" {
		t.Fatalf("certificate = %+v, %v", info, failure)
	}
	_, rec := connect(t, server, func(o *Options) { o.Identity = identity })
	waitReady(t, rec)
}
