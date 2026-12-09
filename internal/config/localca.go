package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs/policy"
)

// The local CA's settings: read only with CERT_ISSUER=local.
const (
	keyLocalKeyFile       = "LOCAL_CA_KEY_FILE"
	keyLocalPassphrase    = "LOCAL_CA_KEY_PASSPHRASE_FILE"
	keyLocalTTL           = "LOCAL_CA_TTL"
	keyLocalPrincipals    = "LOCAL_CA_PRINCIPALS"
	keyLocalUserPrincipal = "LOCAL_CA_USER_PRINCIPAL"
	keyLocalUserDomain    = "LOCAL_CA_USER_DOMAIN"
	keyLocalExtensions    = "LOCAL_CA_EXTENSIONS"
	keyLocalSourceAddress = "LOCAL_CA_SOURCE_ADDRESS"
	keyLocalTrustClaim    = "LOCAL_CA_TRUST_USER_CLAIM"
	keyLocalUserDeny      = "LOCAL_CA_USER_DENY"
	keyLocalRequiredClaim = "LOCAL_CA_REQUIRED_CLAIM"
)

// localKeys are the local CA's settings.
var localKeys = []string{keyLocalKey, keyLocalKeyFile, keyLocalPassphrase, keyLocalTTL, keyLocalPrincipals, keyLocalUserPrincipal,
	keyLocalUserDomain, keyLocalExtensions, keyLocalSourceAddress, keyLocalTrustClaim, keyLocalUserDeny, keyLocalRequiredClaim}

// claimEmail is the user claim whose value the issuer says it verified (email_verified).
const claimEmail = "email"

const (
	// DefaultLocalTTL is how long a certificate from the local CA is valid when LOCAL_CA_TTL is unset.
	DefaultLocalTTL = 8 * time.Hour
	// MaxLocalTTL and MinLocalTTL bound LOCAL_CA_TTL.
	MaxLocalTTL = 24 * time.Hour
	MinLocalTTL = 5 * time.Minute
	// minRSABits is the smallest RSA CA key accepted.
	minRSABits = 3072
	// privateFileForbidden are the permission bits a key or passphrase file must not have: any for others, and
	// write or execute for its group.
	privateFileForbidden = 0o037
	// privateFileLimit bounds what is read of the key and passphrase files.
	privateFileLimit = 64 << 10
)

// LocalCA is the relay's own SSH CA (CERT_ISSUER=local): it holds the CA's private key and signs itself.
type LocalCA struct {
	// KeySource is where the key is: KeySourceFile, KeySourceAWS, KeySourceGCP or KeySourceAzure (LOCAL_CA_KEY's
	// prefix; LOCAL_CA_KEY_FILE is KeySourceFile).
	KeySource string
	// KeyRef names the key in a cloud key service (an ARN, a key version's name or URL); empty for a file. The relay
	// never holds such a key: it asks the service for its public key and for each signature.
	KeyRef string
	// KeyFile is where the key was read from (LOCAL_CA_KEY_FILE or LOCAL_CA_KEY=file:...), an absolute path; empty
	// for a cloud key.
	KeyFile string
	// Key is the CA's private key from KeyFile, read once at startup; zero for a cloud key, and when it cannot be
	// used (then Access is broken).
	Key CAKey
	// TTL is how long a certificate is valid (LOCAL_CA_TTL, default DefaultLocalTTL, at most MaxLocalTTL).
	TTL time.Duration
	// Principals are granted to everyone who signs in (LOCAL_CA_PRINCIPALS).
	Principals []string
	// UserPrincipal also grants the person's sign-in name, the OIDC_USER_CLAIM, as a principal
	// (LOCAL_CA_USER_PRINCIPAL=true).
	UserPrincipal bool
	// UserDomain is the domain the sign-in name must be in; the principal is the part before the "@"
	// (LOCAL_CA_USER_DOMAIN, required with UserPrincipal).
	UserDomain string
	// VerifiedEmail is true when the sign-in name is the email claim (OIDC_USER_CLAIM=email): a user principal is then
	// granted only for an address the issuer says is verified.
	VerifiedEmail bool
	// TrustUserClaim states that the issuer does not let people choose or change the user claim
	// (LOCAL_CA_TRUST_USER_CLAIM=true): needed for a user principal from any claim but email.
	TrustUserClaim bool
	// DenyUsers are names a user principal never is, besides policy.DeniedUsers (LOCAL_CA_USER_DENY).
	DenyUsers []string
	// RequiredClaim is a claim a token must carry before anything is signed (LOCAL_CA_REQUIRED_CLAIM=name=value); its
	// Name is empty when none is required.
	RequiredClaim RequiredClaim
	// Extensions are granted in every certificate (LOCAL_CA_EXTENSIONS, default permit-pty).
	Extensions []string
	// SourceAddress is the source-address critical option, canonical and comma-separated (LOCAL_CA_SOURCE_ADDRESS);
	// empty: none.
	SourceAddress string
}

// RequiredClaim is a claim and the value it must have, or hold when it is an array such as groups or roles.
type RequiredClaim struct {
	Name, Value string
}

// CAKey is a CA's private key. It never prints: formatting or logging it shows a placeholder, and only Signer returns
// it.
type CAKey struct{ signer ssh.Signer }

// NewCAKey wraps a signer.
func NewCAKey(signer ssh.Signer) CAKey { return CAKey{signer: signer} }

// Signer is the key, for the issuer that signs with it; nil when there is none.
func (k CAKey) Signer() ssh.Signer { return k.signer }

// String keeps the key out of logs and error messages.
func (k CAKey) String() string { return "[redacted CA key]" }

// GoString keeps the key out of %#v.
func (k CAKey) GoString() string { return k.String() }

// MarshalText keeps the key out of JSON and slog's text output.
func (k CAKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// domainName is a DNS name: what LOCAL_CA_USER_DOMAIN must be.
var domainName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

// ignoredLocalCA handles the local CA's settings when CERT_ISSUER does not choose it. With Vault, OpenBao or step-ca
// signing they do nothing, and a warning says so. With no issuer at all (CERT_ISSUER unset, and neither Vault nor
// step-ca configured) they are a problem: someone meant to set up the local CA and left CERT_ISSUER out, and that
// must not end in sign-in without certificates, nor in the trial.
func (l *loader) ignoredLocalCA(issuer string, problems *problemList) {
	if issuer == IssuerLocal || !l.anySet(localKeys) {
		return
	}
	if issuer == "" && l.text(keyCertIssuer) == "" {
		problems.add("LOCAL_CA_* settings are set but %s is not %s: set %s=%s to use them, or remove them", keyCertIssuer, IssuerLocal, keyCertIssuer, IssuerLocal)
		return
	}
	l.warnings = append(l.warnings, fmt.Sprintf("LOCAL_CA_* settings are set but %s is not %s: they are ignored", keyCertIssuer, IssuerLocal))
}

// localCA reads the local CA's settings when CERT_ISSUER is local; nil otherwise. userClaim is OIDC_USER_CLAIM, which
// decides how far a user principal can be trusted.
func (l *loader) localCA(issuer, userClaim string, problems *problemList) *LocalCA {
	l.ignoredLocalCA(issuer, problems)
	if issuer != IssuerLocal {
		return nil
	}
	local := &LocalCA{
		TTL:            l.localTTL(problems),
		Principals:     l.localNames(keyLocalPrincipals, problems),
		UserPrincipal:  l.localBool(keyLocalUserPrincipal, problems),
		UserDomain:     strings.ToLower(l.text(keyLocalUserDomain)),
		VerifiedEmail:  userClaim == claimEmail,
		TrustUserClaim: l.localBool(keyLocalTrustClaim, problems),
		DenyUsers:      l.localNames(keyLocalUserDeny, problems),
		RequiredClaim:  l.localRequiredClaim(problems),
		Extensions:     l.localExtensions(problems),
		SourceAddress:  l.localSourceAddress(problems),
	}
	l.localKeyFrom(local, problems)
	localUserPolicy(local, userClaim, problems)
	if len(local.Principals) == 0 && !local.UserPrincipal {
		problems.add("set %s or %s=true: the local CA must know which principals to grant (a certificate without any would be valid for every account)",
			keyLocalPrincipals, keyLocalUserPrincipal)
	}
	l.warnUnlimitedPrincipals(local)
	return local
}

// localUserPolicy checks the settings of the user principal: it needs a domain, and a sign-in name people cannot
// choose: a verified email address, or a claim the operator states the issuer does not let people choose or change.
func localUserPolicy(local *LocalCA, userClaim string, problems *problemList) {
	switch {
	case local.UserDomain != "" && !domainName.MatchString(local.UserDomain):
		problems.add(keyLocalUserDomain+"=%q is not a domain name", local.UserDomain)
	case local.UserDomain != "" && !local.UserPrincipal:
		problems.add("%s is set but %s is not true: the domain would not be used", keyLocalUserDomain, keyLocalUserPrincipal)
	case local.UserPrincipal && local.UserDomain == "":
		problems.add("%s=true needs %s: the principal is the part of a sign-in name in that domain before the @", keyLocalUserPrincipal, keyLocalUserDomain)
	case local.UserPrincipal && !local.VerifiedEmail && !local.TrustUserClaim:
		problems.add("%s=true takes the principal from %s=%s, which people may be able to choose: use %s=%s (verified addresses only), or set %s=true if the issuer does not let people choose or change it",
			keyLocalUserPrincipal, keyUserClaim, userClaim, keyUserClaim, claimEmail, keyLocalTrustClaim)
	}
}

// warnUnlimitedPrincipals warns when no claim limits who gets a certificate and either a fixed principal is an
// administrative account (root, admin, ...), which everyone who can sign in then gets, or the user principal is on: a
// verified address only proves mailbox access, and many people may receive one address.
func (l *loader) warnUnlimitedPrincipals(local *LocalCA) {
	if local.RequiredClaim.Name != "" {
		return
	}
	if local.UserPrincipal {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=true without %s: everyone who can sign in with a name in %s gets the account of that name, also for an address many people receive (a shared mailbox, a list, a catch-all); set %s to limit who gets a certificate",
			keyLocalUserPrincipal, keyLocalRequiredClaim, keyLocalUserDomain, keyLocalRequiredClaim))
	}
	var privileged []string
	for _, name := range local.Principals {
		if policy.Denied(name, nil) {
			privileged = append(privileged, name)
		}
	}
	if len(privileged) > 0 {
		l.warnings = append(l.warnings, fmt.Sprintf("%s grants %s to everyone who can sign in: set %s (e.g. groups=ssh-admins) to limit who gets a certificate",
			keyLocalPrincipals, strings.Join(privileged, ","), keyLocalRequiredClaim))
	}
}

// localRequiredClaim reads LOCAL_CA_REQUIRED_CLAIM: name=value, split at the first "=", a claim name and a value
// without control characters.
func (l *loader) localRequiredClaim(problems *problemList) RequiredClaim {
	setting := l.text(keyLocalRequiredClaim)
	if setting == "" {
		return RequiredClaim{}
	}
	name, value, found := strings.Cut(setting, "=")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if !found || !claimName.MatchString(name) || value == "" || len(value) > claimValueLimit || !plainText(value) {
		problems.add(keyLocalRequiredClaim+"=%q is not claim=value (e.g. groups=ssh-admins)", setting)
		return RequiredClaim{}
	}
	return RequiredClaim{Name: name, Value: value}
}

// claimValueLimit bounds LOCAL_CA_REQUIRED_CLAIM's value.
const claimValueLimit = 256

// plainText reports whether value is valid UTF-8 without control characters.
func plainText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// localKeyFrom reads where the key is and, for a file, the key itself. A cloud key is only named here: nothing is
// asked of the service while the configuration is read.
func (l *loader) localKeyFrom(local *LocalCA, problems *problemList) {
	source, reference := l.localKeySource(problems)
	local.KeySource = source
	switch source {
	case "":
	case KeySourceFile:
		setting := keyLocalKeyFile
		if l.text(keyLocalKeyFile) == "" {
			setting = keyLocalKey
		}
		local.KeyFile = reference
		local.Key = l.localKey(setting, reference, problems)
	default:
		local.KeyRef = reference
		if l.text(keyLocalPassphrase) != "" {
			problems.add("%s is set but the key is in %s, which needs no passphrase", keyLocalPassphrase, source)
		}
	}
}

func (l *loader) localTTL(problems *problemList) time.Duration {
	value := l.text(keyLocalTTL)
	if value == "" {
		return DefaultLocalTTL
	}
	ttl, err := time.ParseDuration(value)
	if err != nil || ttl < MinLocalTTL || ttl > MaxLocalTTL {
		problems.add(keyLocalTTL+"=%q is not a duration from %s to %s (e.g. 8h)", value, MinLocalTTL, MaxLocalTTL)
		return DefaultLocalTTL
	}
	return ttl
}

// localNames reads a comma-separated list of user names (LOCAL_CA_PRINCIPALS, LOCAL_CA_USER_DENY).
func (l *loader) localNames(key string, problems *problemList) []string {
	value := l.text(key)
	if value == "" {
		return nil
	}
	var principals []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if !policy.ValidPrincipal(name) {
			problems.add(key+"=%q is not a comma-separated list of user names (letters, digits, _ . @ -)", value)
			return nil
		}
		if !slices.Contains(principals, name) {
			principals = append(principals, name)
		}
	}
	return principals
}

// localBool reads a setting that is true or false; unset is false.
func (l *loader) localBool(key string, problems *problemList) bool {
	switch value := strings.ToLower(l.text(key)); value {
	case "", "false":
		return false
	case "true":
		return true
	default:
		problems.add(key+"=%q is not true or false", value)
		return false
	}
}

func (l *loader) localExtensions(problems *problemList) []string {
	return l.extensionsFrom(keyLocalExtensions, problems)
}

// extensionsFrom reads a list of certificate extensions, each one the relay knows; permit-pty alone when unset.
func (l *loader) extensionsFrom(key string, problems *problemList) []string {
	value := l.text(key)
	if value == "" {
		return []string{policy.ExtensionPTY}
	}
	var extensions []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if !slices.Contains(policy.Extensions, name) {
			problems.add(key+"=%q names something other than %s", value, strings.Join(policy.Extensions, ", "))
			return []string{policy.ExtensionPTY}
		}
		if !slices.Contains(extensions, name) {
			extensions = append(extensions, name)
		}
	}
	return extensions
}

// localSourceAddress reads the addresses and networks certificates may be used from, written canonically.
func (l *loader) localSourceAddress(problems *problemList) string {
	value := l.text(keyLocalSourceAddress)
	if value == "" {
		return ""
	}
	var canonical []string
	for _, entry := range strings.Split(value, ",") {
		prefix, ok := parsePrefix(strings.TrimSpace(entry))
		if !ok {
			problems.add(keyLocalSourceAddress+"=%q is not a comma-separated list of IP addresses or networks", value)
			return ""
		}
		canonical = append(canonical, prefixText(prefix))
	}
	return strings.Join(canonical, ",")
}

// prefixText writes a single address without its length, a network with it.
func prefixText(prefix netip.Prefix) string {
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.String()
}

// localKey reads the CA key once, from path as setting (LOCAL_CA_KEY_FILE or LOCAL_CA_KEY) names it. Every problem
// names the setting and the file, never its contents.
func (l *loader) localKey(setting, path string, problems *problemList) CAKey {
	if path == "" {
		problems.add(notSet, setting)
		return CAKey{}
	}
	contents, problem := readPrivateFile(path)
	if problem != "" {
		problems.add("%s %s", setting, problem)
		return CAKey{}
	}
	defer clear(contents)
	passphrase, problem := l.localPassphrase()
	if problem != "" {
		problems.add("%s %s", keyLocalPassphrase, problem)
		return CAKey{}
	}
	defer clear(passphrase)
	signer, encrypted, problem := parseCAKey(contents, passphrase)
	if problem != "" {
		problems.add("%s=%s %s", setting, path, problem)
		return CAKey{}
	}
	if passphrase != nil && !encrypted {
		l.warnings = append(l.warnings, fmt.Sprintf("%s is set but the key in %s is not encrypted: the passphrase is not used", keyLocalPassphrase, path))
	}
	return NewCAKey(signer)
}

// localPassphrase reads LOCAL_CA_KEY_PASSPHRASE_FILE: nil when it is unset.
func (l *loader) localPassphrase() ([]byte, string) {
	path := l.text(keyLocalPassphrase)
	if path == "" {
		return nil, ""
	}
	contents, problem := readPrivateFile(path)
	if problem != "" {
		return nil, problem
	}
	passphrase := []byte(strings.TrimRight(string(contents), "\r\n"))
	clear(contents)
	if len(passphrase) == 0 {
		return nil, "names an empty file"
	}
	return passphrase, ""
}

// readPrivateFile reads a file that holds a secret: an absolute path to a regular file that others can neither read
// nor write, and its group can at most read (0400, 0600, 0440 or 0640: a Kubernetes secret mounted with an fsGroup
// is group-readable), of at most privateFileLimit bytes. The problem,
// when there is one, is a sentence without the setting's name.
func readPrivateFile(path string) ([]byte, string) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Sprintf("is not an absolute path: %q", path)
	}
	// Opened without blocking: a FIFO in its place would otherwise hold startup until something writes to it. It is
	// then refused by the check of the open file below (no Lstat first, which would let the path change in between).
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Sprintf("names %s, which cannot be read: %v", path, errors.Unwrap(err))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > privateFileLimit {
		return nil, fmt.Sprintf("names %s, which is not a regular file of at most %d bytes", path, privateFileLimit)
	}
	if mode := info.Mode().Perm(); mode&privateFileForbidden != 0 {
		return nil, fmt.Sprintf("names %s, which others may read or write, or its group may write (mode %04o); make it 0400, 0440, 0600 or 0640", path, mode)
	}
	contents, err := io.ReadAll(io.LimitReader(file, privateFileLimit))
	if err != nil {
		return nil, fmt.Sprintf("names %s, which cannot be read", path)
	}
	return contents, ""
}

// parseCAKey reads an OpenSSH (or PEM) private key, decrypting it with passphrase when it is encrypted, and accepts
// it as a CA key only if it is Ed25519, ECDSA, or RSA of at least minRSABits bits. encrypted says whether the key
// needed the passphrase.
func parseCAKey(contents, passphrase []byte) (signer ssh.Signer, encrypted bool, problem string) {
	raw, err := ssh.ParseRawPrivateKey(contents)
	var missing *ssh.PassphraseMissingError
	encrypted = errors.As(err, &missing)
	switch {
	case encrypted && passphrase == nil:
		return nil, true, "is encrypted: set " + keyLocalPassphrase + " to a file that holds its passphrase"
	case encrypted:
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(contents, passphrase)
		if err != nil {
			return nil, true, "cannot be decrypted with the passphrase in " + keyLocalPassphrase
		}
	case err != nil && isDSA(contents):
		return nil, false, "is a DSA key; " + caKeyKinds + " (never DSA)"
	case err != nil:
		return nil, false, "is not an OpenSSH private key of a usable type (Ed25519, ECDSA, RSA; never DSA)"
	}
	if problem := caKeyProblem(raw); problem != "" {
		return nil, encrypted, problem
	}
	signer, err = ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, encrypted, "cannot sign"
	}
	return signer, encrypted, ""
}

// isDSA reports whether contents is a DSA private key: in a PEM block of its own type, or in the OpenSSH format (whose
// unencrypted header holds the public key, of type ssh-dss).
func isDSA(contents []byte) bool {
	block, _ := pem.Decode(contents)
	if block == nil {
		return false
	}
	return block.Type == "DSA PRIVATE KEY" || bytes.Contains(block.Bytes, []byte("ssh-dss"))
}

// caKeyKinds says which keys are accepted as a CA key.
var caKeyKinds = fmt.Sprintf("a CA key must be Ed25519 (preferred), ECDSA, or RSA of at least %d bits", minRSABits)

// caKeyProblem says why a private key is not accepted as a CA key; empty when it is.
func caKeyProblem(raw any) string {
	switch key := raw.(type) {
	case ed25519.PrivateKey, *ed25519.PrivateKey, *ecdsa.PrivateKey:
		return ""
	case *rsa.PrivateKey:
		if bits := key.N.BitLen(); bits < minRSABits {
			return fmt.Sprintf("is an RSA key of %d bits; %s", bits, caKeyKinds)
		}
		return ""
	}
	return fmt.Sprintf("is a key of type %s; %s (never DSA)", keyTypeName(raw), caKeyKinds)
}

// keyTypeName names a parsed key's type without printing the key.
func keyTypeName(raw any) string {
	name := fmt.Sprintf("%T", raw)
	return strings.TrimPrefix(name, "*")
}
