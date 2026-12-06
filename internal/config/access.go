package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// AccessMode says whether the service asks people to sign in.
type AccessMode int

const (
	// AccessOff: none of the sign-in settings is set. The service is the trial: SSH_TARGETS and an imported key.
	AccessOff AccessMode = iota
	// AccessOn: sign-in is configured and complete.
	AccessOn
	// AccessBroken: some sign-in settings are set but not all that belong together, or one is invalid. The relay
	// carries no session until the configuration is fixed (it fails closed); the process keeps running.
	AccessBroken
)

// Secret is a credential read from the environment. It never prints: formatting or logging it shows a placeholder,
// and only Reveal returns the value.
type Secret struct{ value string }

// NewSecret wraps a credential.
func NewSecret(value string) Secret { return Secret{value: value} }

// Reveal returns the credential, for the one request that sends it.
func (s Secret) Reveal() string { return s.value }

// IsSet reports whether there is a credential.
func (s Secret) IsSet() bool { return s.value != "" }

// String keeps the credential out of logs and error messages.
func (s Secret) String() string { return "[redacted]" }

// GoString keeps the credential out of %#v.
func (s Secret) GoString() string { return s.String() }

// MarshalText keeps the credential out of JSON and slog's text output.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Access is everything about who may use the relay: the sign-in (an OpenID Connect issuer), the certificates the
// page gets from Vault, and the access service that says which servers a person may reach
// and records the sessions. Each part is optional; Vault and the access service need the sign-in.
type Access struct {
	Mode AccessMode
	// Problems says, one sentence each, why Mode is AccessBroken.
	Problems []string

	SignIn SignIn
	// CLI is the command-line client's sign-in (cli.go); nil when it is off.
	CLI *CLISignIn
	// Vault is nil when Vault is not configured. With CertIssuer "vault" it signs the certificates; either way it is
	// where a keychain would be.
	Vault *Vault
	// StepCA is nil when step-ca is not configured.
	StepCA *StepCA
	// LocalCA is nil unless CertIssuer is IssuerLocal.
	LocalCA *LocalCA
	// CertIssuer is who signs certificates: IssuerVault, IssuerOpenBao, IssuerStepCA, IssuerLocal, or "" when people
	// import a key as in the trial (CERT_ISSUER, else inferred from which of Vault and step-ca is configured).
	CertIssuer string
	// AccessService is nil when the servers come from SSH_TARGETS and sessions are not recorded anywhere.
	AccessService *AccessService
	// Mesh is nil when no mesh is asked (docs/GUIDE.md, "Mesh access check (NetBird)").
	Mesh *Mesh
	// TrustedProxies are the addresses of the proxies in front of the service (TRUSTED_PROXIES). A request from one
	// of them has its client address taken from the last X-Forwarded-For entry; from anywhere else that header is
	// ignored.
	TrustedProxies []netip.Prefix
	// RelayInstance names this process in what it reports to the access service (RELAY_INSTANCE, default the host
	// name).
	RelayInstance string
}

// SignIn is the OpenID Connect sign-in the page performs and the relay verifies.
type SignIn struct {
	// Issuer is the issuer's URL exactly as it appears in tokens' "iss" (OIDC_ISSUER); its discovery document is at
	// <issuer>/.well-known/openid-configuration.
	Issuer string
	// ClientID is the page's client ID, a public client (OIDC_CLIENT_ID).
	ClientID string
	// Audience is the "aud" the relay requires in a token (OIDC_AUDIENCE, default the client ID).
	Audience string
	// Scopes are requested at sign-in (OIDC_SCOPES, default "openid profile offline_access").
	Scopes string
	// TokenUse is which token the page presents to the relay and to Vault: "id_token" (default) or "access_token"
	// (OIDC_TOKEN_USE).
	TokenUse string
	// UserClaim is the claim that names the person (OIDC_USER_CLAIM, default "preferred_username").
	UserClaim string
	// MaxAuthAge, when above zero, is the oldest sign-in the relay takes: every token it is shown must carry an
	// "auth_time" no older than this (OIDC_MAX_AUTH_AGE, a duration such as 12h; unset: not checked).
	MaxAuthAge time.Duration
}

// Vault is where a public key made in the page is signed, with the person's own token: by the relay, or by the
// browser while the relay cannot reach Vault (docs/GUIDE.md, "Certificates"). It is also where a keychain lives.
type Vault struct {
	// Addr is Vault's address, e.g. https://vault.example (VAULT_ADDR).
	Addr string
	// JWTMount is the JWT auth method's mount path (VAULT_JWT_MOUNT, default "jwt").
	JWTMount string
	// JWTRole is the role to log in with (VAULT_JWT_ROLE).
	JWTRole string
	// SSHSignPath is the SSH secrets engine's sign path, e.g. "ssh/sign/administrator-access" (VAULT_SSH_SIGN_PATH).
	SSHSignPath string
	// Principals, when set, are asked for as the certificate's valid_principals (VAULT_SSH_PRINCIPALS); empty leaves
	// them to the Vault role's defaults.
	Principals string
	// KeychainMount and KeychainPrefix say where a person's keychain lives in Vault: a KV version 2 secrets engine's
	// mount path (VAULT_KEYCHAIN_MOUNT, default "secret") and the folder in it that holds one folder per person
	// (VAULT_KEYCHAIN_PREFIX, default "shellsetu"). They switch nothing on: the page asks Vault whether the signed-in
	// person may use their folder and shows a keychain only then. Both are empty when either setting is invalid,
	// and the page then has no keychain.
	KeychainMount  string
	KeychainPrefix string
	// CA is what VAULT_CA_CERT says about the relay's trust in Vault's TLS certificate; nil when it is unset.
	CA *VaultCA
}

// AccessService is the access service the relay asks and reports to, as itself: with a static token (Token), or else
// with an OAuth2 client-credentials token (the other four). The settings are named ACCESS_API_*.
type AccessService struct {
	// APIURL is the service's base URL, e.g. https://access.example.com (ACCESS_API_URL).
	APIURL string
	// Token is a static bearer token the relay presents on every request (ACCESS_API_TOKEN). Set: no token endpoint
	// is ever asked, and the four fields below are empty.
	Token Secret
	// TokenURL is the OAuth2 token endpoint for the relay's own token (ACCESS_API_TOKEN_URL). Empty: the sign-in
	// issuer's token endpoint.
	TokenURL string
	// Scope is requested for that token, e.g. "<the service's client ID>/.default" (ACCESS_API_SCOPE).
	Scope string
	// ClientID is the relay's own client ID (ACCESS_API_CLIENT_ID).
	ClientID string
	// ClientSecret is the relay's own client secret (ACCESS_API_CLIENT_SECRET).
	ClientSecret Secret
}

const (
	tokenUseID     = "id_token"
	tokenUseAccess = "access_token"
)

// The settings' names.
const (
	keyIssuer          = "OIDC_ISSUER"
	keyClientID        = "OIDC_CLIENT_ID"
	keyAudience        = "OIDC_AUDIENCE"
	keyScopes          = "OIDC_SCOPES"
	keyTokenUse        = "OIDC_TOKEN_USE"
	keyUserClaim       = "OIDC_USER_CLAIM"
	keyVaultAddr       = "VAULT_ADDR"
	keyVaultMount      = "VAULT_JWT_MOUNT"
	keyVaultRole       = "VAULT_JWT_ROLE"
	keyVaultSignPath   = "VAULT_SSH_SIGN_PATH"
	keyVaultPrincipals = "VAULT_SSH_PRINCIPALS"
	keyKeychainMount   = "VAULT_KEYCHAIN_MOUNT"
	keyKeychainPrefix  = "VAULT_KEYCHAIN_PREFIX"
	keyServiceToken    = "ACCESS_API_TOKEN"
	keyServiceAPI      = "ACCESS_API_URL"
	keyServiceTokenURL = "ACCESS_API_TOKEN_URL"
	keyServiceScope    = "ACCESS_API_SCOPE"
	keyServiceClientID = "ACCESS_API_CLIENT_ID"
	keyServiceSecret   = "ACCESS_API_CLIENT_SECRET"

	notSet = "%s is not set"
)

// clientCredentialKeys are the access service's settings that a static token excludes.
var clientCredentialKeys = []string{keyServiceClientID, keyServiceSecret, keyServiceScope, keyServiceTokenURL}

// signInKeys, vaultKeys and accessServiceKeys are the settings that, once any is set, switch sign-in on (and make a missing or invalid one a broken
// configuration instead of a silent trial mode). TRUSTED_PROXIES and RELAY_INSTANCE are not among them: alone they
// change nothing. Neither are VAULT_KEYCHAIN_MOUNT and VAULT_KEYCHAIN_PREFIX: they only say where a keychain would
// be, for a Vault that is configured anyway.
var (
	signInKeys = []string{keyIssuer, keyClientID, keyAudience, keyScopes, keyTokenUse, keyUserClaim}
	vaultKeys  = []string{keyVaultAddr, keyVaultMount, keyVaultRole, keyVaultSignPath, keyVaultPrincipals}
	// accessServiceKeys holds the access service's settings, the static token among them.
	accessServiceKeys = []string{keyServiceToken, keyServiceAPI, keyServiceTokenURL, keyServiceScope, keyServiceClientID, keyServiceSecret}
)

// access reads the sign-in settings. Nothing set: AccessOff. Everything that belongs together set and valid:
// AccessOn. Anything else: AccessBroken with the reasons, which are also returned as warnings.
func (l *loader) access() Access {
	access := Access{
		TrustedProxies: l.trustedProxies("TRUSTED_PROXIES"),
		RelayInstance:  l.relayInstance("RELAY_INSTANCE"),
	}
	// LOCAL_CA_* count too: a local CA set up without CERT_ISSUER or sign-in is a broken configuration, never the trial.
	if !l.anySet(signInKeys) && !l.anySet(vaultKeys) && !l.anySet(accessServiceKeys) && !l.anySet(stepKeys) && !l.anySet(localKeys) && !l.anySet(meshKeys) {
		return access
	}
	problems := &problemList{}
	access.SignIn = l.signIn(problems)
	access.Vault = l.vault(problems)
	access.StepCA = l.stepCA(problems)
	access.CertIssuer = l.certIssuer(access.Vault, access.StepCA, access.SignIn.TokenUse, problems)
	access.LocalCA = l.localCA(access.CertIssuer, access.SignIn.UserClaim, problems)
	access.AccessService = l.accessService(problems)
	access.Mesh = l.mesh(access.SignIn.Issuer, access.TrustedProxies, problems)
	if len(problems.found) > 0 {
		access.Mode = AccessBroken
		access.Problems = problems.found
		for _, problem := range problems.found {
			l.warnings = append(l.warnings, "sign-in is misconfigured, the relay refuses every session: "+problem)
		}
		return access
	}
	access.Mode = AccessOn
	return access
}

// problemList collects what is wrong with the sign-in settings.
type problemList struct{ found []string }

func (p *problemList) add(format string, args ...any) {
	p.found = append(p.found, fmt.Sprintf(format, args...))
}

func (l *loader) text(key string) string { return strings.TrimSpace(l.getenv(key)) }

func (l *loader) anySet(keys []string) bool {
	for _, key := range keys {
		if l.text(key) != "" {
			return true
		}
	}
	return false
}

// required reads a setting that must be present, noting it when it is not.
func (l *loader) required(key string, problems *problemList) string {
	value := l.text(key)
	if value == "" {
		problems.add(notSet, key)
	}
	return value
}

// requiredURL reads a setting that must be an https URL without query or fragment (http is accepted for localhost
// and 127.0.0.1 only, for development), without a trailing slash.
func (l *loader) requiredURL(key string, problems *problemList) string {
	return l.checkedURL(key, l.required(key, problems), problems)
}

// checkedURL returns the value of setting key if it is such a URL, noting it when it is not. Nothing stays nothing.
func (l *loader) checkedURL(key, value string, problems *problemList) string {
	if value == "" {
		return ""
	}
	if !validServiceURL(value) {
		problems.add("%s=%q is not an https URL (no query or fragment)", key, value)
		return ""
	}
	return strings.TrimRight(value, "/")
}

func validServiceURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	host := parsed.Hostname()
	return parsed.Scheme == "http" && (host == "localhost" || host == "127.0.0.1")
}

var (
	claimName = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
	// vaultPath is one or more path segments: no leading or trailing slash, no "..", nothing a URL would re-read.
	vaultPath     = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	principalList = regexp.MustCompile(`^[A-Za-z0-9_.@-]+(,[A-Za-z0-9_.@-]+)*$`)
	scopeList     = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$`)
	instanceName  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

func (l *loader) signIn(problems *problemList) SignIn {
	signIn := SignIn{
		Issuer:    l.requiredURL(keyIssuer, problems),
		ClientID:  l.required(keyClientID, problems),
		Audience:  l.text(keyAudience),
		Scopes:    l.text(keyScopes),
		TokenUse:  l.text(keyTokenUse),
		UserClaim: l.text(keyUserClaim),
	}
	if signIn.Audience == "" {
		signIn.Audience = signIn.ClientID
	}
	if signIn.Scopes == "" {
		signIn.Scopes = "openid profile offline_access"
	}
	if !scopeList.MatchString(signIn.Scopes) || !hasWord(signIn.Scopes, "openid") {
		problems.add(keyScopes+"=%q must be scopes separated by single spaces and include openid", signIn.Scopes)
	}
	if signIn.TokenUse == "" {
		signIn.TokenUse = tokenUseID
	}
	if signIn.TokenUse != tokenUseID && signIn.TokenUse != tokenUseAccess {
		problems.add(keyTokenUse+"=%q is not %s or %s", signIn.TokenUse, tokenUseID, tokenUseAccess)
	}
	if signIn.UserClaim == "" {
		signIn.UserClaim = "preferred_username"
	}
	if !claimName.MatchString(signIn.UserClaim) {
		problems.add(keyUserClaim+"=%q is not a claim name", signIn.UserClaim)
	}
	signIn.MaxAuthAge = l.maxAuthAge(problems)
	return signIn
}

// keyMaxAuthAge is the oldest sign-in the relay takes.
const keyMaxAuthAge = "OIDC_MAX_AUTH_AGE"

// maxAuthAge reads OIDC_MAX_AUTH_AGE: unset is no check; anything but a duration from one minute to 30 days is a
// broken sign-in configuration (it fails closed rather than drop a check it was asked to make).
func (l *loader) maxAuthAge(problems *problemList) time.Duration {
	value := l.text(keyMaxAuthAge)
	if value == "" {
		return 0
	}
	age, err := time.ParseDuration(value)
	if err != nil || age < time.Minute || age > 30*24*time.Hour {
		problems.add(keyMaxAuthAge+"=%q is not a duration from 1m to 720h", value)
		return 0
	}
	return age
}

func hasWord(list, word string) bool {
	for _, item := range strings.Fields(list) {
		if item == word {
			return true
		}
	}
	return false
}

// path reads a Vault path setting, noting it when it does not look like one.
func (l *loader) path(key, fallback string, problems *problemList) string {
	value := strings.Trim(l.text(key), "/")
	if value == "" {
		value = fallback
	}
	if value == "" {
		problems.add(notSet, key)
		return ""
	}
	if !vaultPath.MatchString(value) || strings.Contains(value, "..") {
		problems.add("%s=%q is not a path such as ssh/sign/role", key, value)
		return ""
	}
	return value
}

func (l *loader) vault(problems *problemList) *Vault {
	if !l.anySet(vaultKeys) {
		return nil
	}
	vault := &Vault{
		Addr:        l.requiredURL(keyVaultAddr, problems),
		JWTMount:    l.path(keyVaultMount, "jwt", problems),
		JWTRole:     l.required(keyVaultRole, problems),
		SSHSignPath: l.path(keyVaultSignPath, "", problems),
		Principals:  l.text(keyVaultPrincipals),
	}
	if vault.JWTRole != "" && !claimName.MatchString(vault.JWTRole) {
		problems.add(keyVaultRole+"=%q is not a role name", vault.JWTRole)
	}
	if vault.Principals != "" && !principalList.MatchString(vault.Principals) {
		problems.add(keyVaultPrincipals+"=%q is not a comma-separated list of names", vault.Principals)
	}
	vault.KeychainMount, vault.KeychainPrefix = l.keychain()
	l.vaultCA(vault)
	return vault
}

// keychainPathLimit bounds VAULT_KEYCHAIN_MOUNT and VAULT_KEYCHAIN_PREFIX.
const keychainPathLimit = 128

// keychain reads where people's keychains live in Vault. Unset means the defaults. A value that is not a plain path
// leaves the page without a keychain and is warned about; it never becomes another path than the one that was
// written, and it does not stop the sign-in from working.
func (l *loader) keychain() (mount, prefix string) {
	mount, mountOK := l.keychainPath(keyKeychainMount, "secret")
	prefix, prefixOK := l.keychainPath(keyKeychainPrefix, "shellsetu")
	if !mountOK || !prefixOK {
		return "", ""
	}
	return mount, prefix
}

func (l *loader) keychainPath(key, fallback string) (string, bool) {
	value := l.text(key)
	if value == "" {
		return fallback, true
	}
	if len(value) > keychainPathLimit || !vaultPath.MatchString(value) || strings.Contains(value, "..") {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not a path of letters, digits, '.', '_' and '-' separated by single slashes; the page offers no keychain", key, value))
		return "", false
	}
	return value, true
}

// accessService reads the access service's settings. The relay signs in to it with a static token or with client
// credentials; settings of both kinds together are a broken configuration, never a choice the relay makes.
func (l *loader) accessService(problems *problemList) *AccessService {
	if !l.anySet(accessServiceKeys) {
		return nil
	}
	accessService := &AccessService{APIURL: l.checkedURL(keyServiceAPI, l.required(keyServiceAPI, problems), problems)}
	if l.text(keyServiceToken) != "" {
		accessService.Token = l.staticToken(problems)
		return accessService
	}
	accessService.Scope = l.required(keyServiceScope, problems)
	accessService.ClientID = l.required(keyServiceClientID, problems)
	accessService.ClientSecret = NewSecret(l.getenv(keyServiceSecret))
	if !accessService.ClientSecret.IsSet() {
		problems.add(notSet, keyServiceSecret)
	}
	if tokenURL := l.text(keyServiceTokenURL); tokenURL != "" {
		accessService.TokenURL = l.checkedURL(keyServiceTokenURL, tokenURL, problems)
	}
	return accessService
}

// tokenLimit bounds ACCESS_API_TOKEN.
const tokenLimit = 4096

// tokenShape is what a bearer token may hold: visible ASCII, nothing a header would break on.
var tokenShape = regexp.MustCompile(`^[\x21-\x7E]+$`)

// staticToken reads ACCESS_API_TOKEN (surrounding white space is not part of it), noting every client-credentials
// setting that is set beside it. The value is never part of a problem.
func (l *loader) staticToken(problems *problemList) Secret {
	for _, key := range clientCredentialKeys {
		if l.text(key) != "" {
			problems.add("%s and %s are both set: the relay signs in to the access service with a static token or with client credentials, not both", keyServiceToken, key)
		}
	}
	token := l.text(keyServiceToken)
	if len(token) > tokenLimit || !tokenShape.MatchString(token) {
		problems.add("%s holds a space or a character an Authorization header cannot carry (or is longer than 4096)", keyServiceToken)
		return Secret{}
	}
	return NewSecret(token)
}

// trustedProxies reads "10.0.0.0/8,192.168.1.7": networks or single addresses. An entry that is neither is left out
// with a warning, which trusts fewer proxies, never more.
func (l *loader) trustedProxies(key string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range strings.Split(l.getenv(key), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		prefix, ok := parsePrefix(entry)
		if !ok {
			l.warnings = append(l.warnings, fmt.Sprintf("%s entry %q is not an address or a network (10.0.0.0/8); left out", key, entry))
			continue
		}
		if prefix.Addr().Is4In6() {
			l.warnings = append(l.warnings, fmt.Sprintf("%s entry %q is an IPv4-mapped IPv6 network: client addresses are compared as IPv4, so it matches nobody; write it as IPv4", key, entry))
		}
		if tooWide(prefix) {
			l.warnings = append(l.warnings, fmt.Sprintf("%s entry %q covers a very large network: every address in it may name any client address; list the proxies' own networks", key, entry))
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

// tooWide reports whether a trusted network is wider than /8 (IPv4) or /16 (IPv6): almost certainly a mistake, as
// whoever connects from it is believed about the client's address.
func tooWide(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return prefix.Bits() < 8
	}
	return prefix.Bits() < 16
}

func parsePrefix(entry string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix.Masked(), true
	}
	if ip := net.ParseIP(entry); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addr = addr.Unmap()
			return netip.PrefixFrom(addr, addr.BitLen()), true
		}
	}
	return netip.Prefix{}, false
}

// relayInstance reads the name this process reports its sessions under: RELAY_INSTANCE, else the host name (the pod
// name in Kubernetes), else "relay".
func (l *loader) relayInstance(key string) string {
	value := l.text(key)
	if value != "" && !instanceName.MatchString(value) {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q may hold only letters, digits, '.', '_', ':' and '-' (at most 128); using the host name", key, value))
		value = ""
	}
	if value == "" {
		value, _ = os.Hostname()
	}
	if !instanceName.MatchString(value) {
		return "relay"
	}
	return value
}
