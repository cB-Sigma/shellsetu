package certs

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"golang.org/x/crypto/ssh"
)

// VaultOptions are Vault's settings (config.Vault): the same ones the page used when it signed by itself.
type VaultOptions struct {
	// Name is how the log and the page name the issuer: NameVault (also when empty) or NameOpenBao. OpenBao answers
	// every request this driver makes exactly as Vault does, so the name is the only difference.
	Name string
	// Addr is Vault's address, without a trailing slash.
	Addr string
	// JWTMount and JWTRole are the JWT auth method's mount path and the role to log in with.
	JWTMount, JWTRole string
	// SignPath is the SSH secrets engine's sign path.
	SignPath string
	// Principals, when set, are asked for as valid_principals (comma-separated).
	Principals string
	// KeyIDFromUser asks for the request's User as the certificate's key ID (key_id; the role must allow_user_key_ids):
	// only on the agents' role, where the relay alone can log in and User is "wag:<name>".
	KeyIDFromUser bool
	// Logger receives a warning when a token could not be revoked; nil is slog.Default().
	Logger *slog.Logger
	// Transport, when set, carries the requests (tests); nil is http.DefaultTransport.
	Transport http.RoundTripper
	// ExtraRoots, when set, are trusted besides the system's roots for every request to Vault (VAULT_CA_CERT).
	ExtraRoots []*x509.Certificate
	// Misconfigured, when set, says why the relay must not ask Vault at all (VAULT_CA_CERT cannot be used): every
	// signing and every check then fails with it, so the page signs in the browser.
	Misconfigured string
}

// Vault signs with Vault's SSH secrets engine (or OpenBao's, which has the same API for every call made here): a JWT login with the person's token, the sign request, and the
// login's token revoked straight after, whatever happened. The relay keeps no Vault token.
type Vault struct {
	options VaultOptions
	client  *http.Client
}

// NewVault builds the Vault issuer.
func NewVault(options VaultOptions) *Vault {
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.Name != NameOpenBao {
		options.Name = NameVault
	}
	return &Vault{options: options, client: newClient(trusting(options.Transport, options.ExtraRoots))}
}

// trusting returns base with extra trusted besides the system's roots (nil base: http.DefaultTransport). Without
// extra, or with a base that is not an *http.Transport, it is base unchanged.
func trusting(base http.RoundTripper, extra []*x509.Certificate) http.RoundTripper {
	if len(extra) == 0 {
		return base
	}
	if base == nil {
		base = http.DefaultTransport
	}
	transport, ok := base.(*http.Transport)
	if !ok {
		return base
	}
	transport = transport.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport.TLSClientConfig.RootCAs = RootsWith(extra)
	return transport
}

// RootsWith is the system's roots (an empty pool where they cannot be read) plus extra.
func RootsWith(extra []*x509.Certificate) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, certificate := range extra {
		pool.AddCert(certificate)
	}
	return pool
}

// DescribeCA names a CA certificate for the log: its subject's common name and its SHA-256, never the certificate.
func DescribeCA(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return fmt.Sprintf("CN=%q sha256=%s", certificate.Subject.CommonName, hex.EncodeToString(sum[:]))
}

// misconfigured is the error every request fails with while Misconfigured is set; nil otherwise.
func (v *Vault) misconfigured() error {
	if v.options.Misconfigured == "" {
		return nil
	}
	return unavailable(&MisconfiguredError{Reason: v.options.Misconfigured})
}

// messageNotRevoked is what the log says when the login's token could not be revoked.
const messageNotRevoked = "a Vault token could not be revoked; it expires by itself"

// vaultTokenHeader carries a Vault token.
const vaultTokenHeader = "X-Vault-Token"

// Name is NameVault, or NameOpenBao when the options say so.
func (v *Vault) Name() string { return v.options.Name }

// Address is VAULT_ADDR.
func (v *Vault) Address() string { return v.options.Addr }

// BrowserCanSign is true: Vault allows the page's origin, so the page can sign while the relay cannot.
func (v *Vault) BrowserCanSign() bool { return true }

// vaultReason reads Vault's error body: {"errors": ["..."]}.
func vaultReason(body []byte) string {
	var answer struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &answer) != nil || len(answer.Errors) == 0 {
		return ""
	}
	return answer.Errors[0]
}

// Sign logs in with the person's token, has the key signed, and revokes the login's token.
func (v *Vault) Sign(ctx context.Context, request Request) (*ssh.Certificate, error) {
	if err := v.misconfigured(); err != nil {
		return nil, err
	}
	token, err := v.login(ctx, request.IDToken)
	if err != nil {
		return nil, err
	}
	defer v.revoke(token)
	return v.sign(ctx, token, request)
}

func (v *Vault) login(ctx context.Context, jwt string) (string, error) {
	req, err := jsonRequest(ctx, v.options.Addr+"/v1/auth/"+v.options.JWTMount+"/login", map[string]string{"role": v.options.JWTRole, "jwt": jwt})
	if err != nil {
		return "", unavailable(err)
	}
	body, err := exchange(v.client, req, vaultReason)
	if err != nil {
		return "", err
	}
	var answer struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if json.Unmarshal(body, &answer) != nil || answer.Auth.ClientToken == "" {
		return "", ErrBadAnswer
	}
	return answer.Auth.ClientToken, nil
}

func (v *Vault) sign(ctx context.Context, token string, request Request) (*ssh.Certificate, error) {
	key := request.PublicKey
	payload := map[string]string{"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), "cert_type": "user"}
	if v.options.Principals != "" {
		payload["valid_principals"] = v.options.Principals
	}
	if v.options.KeyIDFromUser {
		payload["key_id"] = KeyIDOf(request)
	}
	req, err := jsonRequest(ctx, v.options.Addr+"/v1/"+v.options.SignPath, payload)
	if err != nil {
		return nil, unavailable(err)
	}
	req.Header.Set(vaultTokenHeader, token)
	body, err := exchange(v.client, req, vaultReason)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return nil, ErrBadAnswer
	}
	signed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(answer.Data.SignedKey))
	if err != nil {
		return nil, ErrBadAnswer
	}
	return checkCertificate(key, signed)
}

// revoke ends the login's token (auth/token/revoke-self). It runs after the request that needed it, whatever its
// outcome, on its own deadline: a request that was cancelled must not leave a live token behind.
func (v *Vault) revoke(token string) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.options.Addr+"/v1/auth/token/revoke-self", http.NoBody)
	if err != nil {
		return
	}
	req.Header.Set(vaultTokenHeader, token)
	response, err := v.client.Do(req)
	if err != nil {
		v.options.Logger.Warn(messageNotRevoked, "issuer", v.Name(), "cause", Describe(err))
		return
	}
	_ = response.Body.Close()
	if response.StatusCode >= 300 {
		v.options.Logger.Warn(messageNotRevoked, "issuer", v.Name(), "status", response.StatusCode)
	}
}

// Check asks Vault's sys/health: any answer from an initialized, unsealed Vault counts as reachable (200 active,
// 429 standby, 472 and 473 performance or DR standby). OpenBao answers 200 and 429 the same way and has neither of
// the other two; uninitialized (501) and sealed (503) are failures with both.
func (v *Vault) Check(ctx context.Context) error {
	if err := v.misconfigured(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, RequestWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.options.Addr+"/v1/sys/health", http.NoBody)
	if err != nil {
		return err
	}
	response, err := v.client.Do(req)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusTooManyRequests, 472, 473:
		return nil
	}
	return &StatusError{Status: response.StatusCode}
}
