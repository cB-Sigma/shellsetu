package devauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Vault stands in for Vault's JWT auth method and SSH secrets engine, as a browser uses them: a JWT login that
// answers a client token, and a sign endpoint that answers a user certificate for a public key. It answers
// cross-origin requests the way Vault does once CORS is configured: for the allowed origin only.
//
// With KeychainMount set it also stands in for a KV version 2 secrets engine holding one folder per person
// (vault_kv.go), under the policy scripts/vaultkeychain writes: each person reaches their own folder and nothing else.
type Vault struct {
	// Issuer verifies the JWT a login presents; Audience is the role's bound audience.
	Issuer   *Issuer
	Audience string
	// Verify, when set, verifies a login's JWT in Issuer's place (a role that trusts another issuer: the relay's own
	// key, for its agents), and UserClaim names the claim that is the user (default preferred_username).
	Verify    func(token string) (map[string]any, bool)
	UserClaim string
	// MoreAudiences are further values of the role's bound_audiences: the command-line client's audience, where its
	// tokens are to be taken too.
	MoreAudiences []string
	// Mount, Role and SignPath are what the page must ask for ("jwt", "ssh-administrator",
	// "ssh/sign/administrator-access").
	Mount, Role, SignPath string
	// CA signs the certificates; Principal is the certificate's principal when the request names none.
	CA        ssh.Signer
	Principal string
	// TTL is how long a certificate is valid (default one hour).
	TTL time.Duration
	// AllowOrigin is the page's origin; other origins get no CORS headers.
	AllowOrigin string
	// KeychainMount and KeychainPrefix are where people's keychains are kept ("secret", "shellsetu"). Empty: this
	// Vault has no such mount and nobody has a policy for one, like a Vault that was never set up for the feature.
	KeychainMount, KeychainPrefix string

	mu      sync.Mutex
	tokens  map[string]*vaultToken
	signed  int
	logins  int
	revoked int
	// browserLogins counts the logins that came from a page (with an Origin header); the rest came from the relay.
	browserLogins int
	// down makes every request answer 503, as a sealed Vault does (SetDown).
	down    bool
	serials uint64
	// issued are the certificates signed so far, oldest first.
	issued []SignedCertificate
	// logins' claims, every login's JWT's claims as verified, oldest first (LoginClaims).
	loginClaims []map[string]any
	// keychainOff takes the keychain policy away from everybody (SetKeychain).
	keychainOff bool
	secrets     map[string]*kvSecret
}

// vaultToken is one client token: whose it is, and whether a certificate was signed with it.
type vaultToken struct {
	user, entity string
	signed       bool
}

// entityID is the identity entity a person's logins belong to: the same for every login of the same person, as in
// Vault, and shaped like the UUID Vault uses.
// vaultTokenHeader carries a Vault token in a request.
const vaultTokenHeader = "X-Vault-Token"

func entityID(user string) string {
	sum := sha256.Sum256([]byte("entity:" + user))
	text := hex.EncodeToString(sum[:16])
	return text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:]
}

// token returns the live token a request presents.
func (v *Vault) token(req *http.Request) (*vaultToken, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	token, ok := v.tokens[req.Header.Get(vaultTokenHeader)]
	return token, ok
}

// Counts is what the fake saw, for tests.
type Counts struct {
	Signed  int `json:"signed"`
	Logins  int `json:"logins"`
	Revoked int `json:"revoked"`
	// BrowserLogins and RelayLogins split Logins by who logged in: a page sends an Origin header, the relay does not.
	BrowserLogins int `json:"browserLogins"`
	RelayLogins   int `json:"relayLogins"`
	// Tokens are the client tokens alive now; TokensNotUsedToSign those of them no certificate was signed with,
	// which is every token a keychain operation left behind.
	Tokens              int `json:"tokens"`
	TokensNotUsedToSign int `json:"tokensNotUsedToSign"`
}

// Counts says how many logins, signatures and revocations there were, and how many tokens are alive.
func (v *Vault) Counts() Counts {
	v.mu.Lock()
	defer v.mu.Unlock()
	counts := Counts{
		Signed: v.signed, Logins: v.logins, Revoked: v.revoked, Tokens: len(v.tokens),
		BrowserLogins: v.browserLogins, RelayLogins: v.logins - v.browserLogins,
	}
	for _, token := range v.tokens {
		if !token.signed {
			counts.TokensNotUsedToSign++
		}
	}
	return counts
}

// SignedCertificate names one certificate the fake signed the way sshd's log names it at login: the serial number
// in decimal and the fingerprint of the certificate's public key.
type SignedCertificate struct {
	Serial      string `json:"serial"`
	Fingerprint string `json:"fingerprint"`
}

// Certificates lists the certificates signed so far, oldest first.
func (v *Vault) Certificates() []SignedCertificate {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]SignedCertificate{}, v.issued...)
}

// SetTTL changes how long the certificates signed from now on are valid.
func (v *Vault) SetTTL(ttl time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.TTL = ttl
}

// Signed says how many certificates were signed.
func (v *Vault) Signed() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.signed
}

// Logins says how many JWT logins succeeded.
func (v *Vault) Logins() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.logins
}

// SetDown makes the fake answer every request but its /_admin/ controls with 503, as a sealed Vault does, or
// answer again.
func (v *Vault) SetDown(down bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.down = down
}

func (v *Vault) isDown() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.down
}

// health answers sys/health as an initialized, unsealed, active Vault does.
func (v *Vault) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"initialized": true, "sealed": false, "standby": false})
}

// Handler serves the fake Vault.
func (v *Vault) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/health", v.health)
	mux.HandleFunc("POST /v1/auth/"+v.Mount+"/login", v.login)
	mux.HandleFunc("POST /v1/"+v.SignPath, v.sign)
	mux.HandleFunc("POST /v1/auth/token/revoke-self", v.revokeSelf)
	mux.HandleFunc("POST /v1/sys/capabilities-self", v.capabilitiesSelf)
	if v.KeychainMount != "" {
		mux.HandleFunc("/v1/"+v.KeychainMount+"/data/{path...}", v.kvData)
		mux.HandleFunc("/v1/"+v.KeychainMount+"/metadata/{path...}", v.kvMetadata)
	}
	mux.HandleFunc("GET /_admin/counts", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, v.Counts())
	})
	mux.HandleFunc("GET /_admin/certificates", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, v.Certificates())
	})
	mux.HandleFunc("POST /_admin/keychain", func(w http.ResponseWriter, req *http.Request) {
		v.SetKeychain(req.URL.Query().Get("enabled") != "0")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /_admin/keychain/paths", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, v.KeychainPaths())
	})
	mux.HandleFunc("GET /_admin/keychain/connections", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, v.SavedConnections())
	})
	mux.HandleFunc("POST /_admin/down", func(w http.ResponseWriter, req *http.Request) {
		v.SetDown(req.URL.Query().Get("restore") == "")
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if v.isDown() && !strings.HasPrefix(req.URL.Path, "/_admin/") {
			vaultError(w, http.StatusServiceUnavailable, "Vault is sealed")
			return
		}
		if origin := req.Header.Get("Origin"); origin != "" && origin == v.AllowOrigin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Vault-Token, X-Vault-Request")
			w.Header().Set("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS")
		}
		if req.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mux.ServeHTTP(w, req)
	})
}

func vaultError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string][]string{"errors": {message}})
}

func (v *Vault) login(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}
	if json.NewDecoder(req.Body).Decode(&body) != nil || body.Role != v.Role {
		vaultError(w, http.StatusBadRequest, "role not found")
		return
	}
	claims, ok := v.verify(body.JWT)
	user, _ := claims[v.userClaim()].(string)
	if !ok || !v.boundAudience(claims["aud"]) || user == "" {
		vaultError(w, http.StatusBadRequest, "error validating token")
		return
	}
	token := "hvs." + randomText(24)
	v.mu.Lock()
	if v.tokens == nil {
		v.tokens = map[string]*vaultToken{}
	}
	v.tokens[token] = &vaultToken{user: user, entity: entityID(user)}
	v.logins++
	v.loginClaims = append(v.loginClaims, claims)
	if req.Header.Get("Origin") != "" {
		v.browserLogins++
	}
	v.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{"client_token": token, "lease_duration": 900, "entity_id": entityID(user)}})
}

// verify checks a login's JWT with Verify, or Issuer.
func (v *Vault) verify(token string) (map[string]any, bool) {
	if v.Verify != nil {
		return v.Verify(token)
	}
	return v.Issuer.Verify(token)
}

// userClaim is the claim that names the user.
func (v *Vault) userClaim() string {
	if v.UserClaim != "" {
		return v.UserClaim
	}
	return "preferred_username"
}

// LoginClaims are the claims of every JWT a login presented and the role took, oldest first.
func (v *Vault) LoginClaims() []map[string]any {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.loginClaims)
}

// boundAudience reports whether a token's "aud" is one of the role's bound_audiences.
func (v *Vault) boundAudience(aud any) bool {
	text, _ := aud.(string)
	return text != "" && (text == v.Audience || slices.Contains(v.MoreAudiences, text))
}

// revokeSelf ends the token a request presents, as auth/token/revoke-self does.
func (v *Vault) revokeSelf(w http.ResponseWriter, req *http.Request) {
	v.mu.Lock()
	presented := req.Header.Get(vaultTokenHeader)
	_, ok := v.tokens[presented]
	if ok {
		delete(v.tokens, presented)
		v.revoked++
	}
	v.mu.Unlock()
	if !ok {
		vaultError(w, http.StatusForbidden, "permission denied")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (v *Vault) sign(w http.ResponseWriter, req *http.Request) {
	v.mu.Lock()
	token, ok := v.tokens[req.Header.Get(vaultTokenHeader)]
	user := ""
	if ok {
		token.signed = true
		user = token.user
	}
	v.mu.Unlock()
	if !ok {
		vaultError(w, http.StatusForbidden, "permission denied")
		return
	}
	var body struct {
		PublicKey       string `json:"public_key"`
		ValidPrincipals string `json:"valid_principals"`
		CertType        string `json:"cert_type"`
	}
	if json.NewDecoder(req.Body).Decode(&body) != nil {
		vaultError(w, http.StatusBadRequest, "unreadable request")
		return
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
	if err != nil || (body.CertType != "" && body.CertType != "user") {
		vaultError(w, http.StatusBadRequest, "failed to parse public_key as SSH key")
		return
	}
	principals := []string{v.Principal}
	if body.ValidPrincipals != "" {
		principals = strings.Split(body.ValidPrincipals, ",")
	}
	certificate, serial, err := v.certificate(key, user, principals)
	if err != nil {
		vaultError(w, http.StatusInternalServerError, "signing failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]string{"signed_key": certificate, "serial_number": fmt.Sprintf("%x", serial)}})
}

func (v *Vault) certificate(key ssh.PublicKey, user string, principals []string) (string, uint64, error) {
	v.mu.Lock()
	ttl := v.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	v.serials++
	v.signed++
	serial := v.serials
	v.issued = append(v.issued, SignedCertificate{Serial: strconv.FormatUint(serial, 10), Fingerprint: ssh.FingerprintSHA256(key)})
	v.mu.Unlock()
	now := time.Now()
	certificate := &ssh.Certificate{
		Key: key, Serial: serial, CertType: ssh.UserCert, KeyId: "vault-jwt-" + user, ValidPrincipals: principals,
		ValidAfter: uint64(now.Add(-30 * time.Second).Unix()), ValidBefore: uint64(now.Add(ttl).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := certificate.SignCert(rand.Reader, v.CA); err != nil {
		return "", 0, err
	}
	return string(ssh.MarshalAuthorizedKey(certificate)), serial, nil
}
