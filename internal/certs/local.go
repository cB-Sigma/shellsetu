package certs

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs/policy"
)

// Backdate is how far before the moment of signing a certificate from the local CA becomes valid: room for a server
// whose clock is a little behind the relay's.
const Backdate = time.Minute

// optionSourceAddress is the critical option that limits where a certificate may be used from.
const optionSourceAddress = "source-address"

// maxAskedPrincipals bounds the principals a page may ask for in one signing.
const maxAskedPrincipals = 32

// keyIDLimit bounds the person's name in a certificate's key ID.
const keyIDLimit = 128

// LocalTokenGrace is how long after the person's token expires a certificate from the local CA may still be valid:
// the page renews its certificate before then, with a token it has renewed, so signing someone out (a refresh the
// issuer refuses) ends their certificates within about this long, whatever LOCAL_CA_TTL says.
const LocalTokenGrace = 5 * time.Minute

// LocalOptions are the local CA's settings (config.LocalCA).
type LocalOptions struct {
	// Signer is the CA's private key, loaded once at startup; it is never logged and never leaves the process.
	Signer ssh.Signer
	// Source, instead of Signer, is a CA key held by a cloud key service (internal/certs/kms): the relay asks it for
	// the public key and for each signature, and never holds the private key.
	Source KeySource
	// KeyFile is where the key was read from, for the log.
	KeyFile string
	// TTL is how long a certificate is valid, from the moment it is signed.
	TTL time.Duration
	// Principals are granted to everyone who signs in.
	Principals []string
	// UserPrincipal also grants the person's own sign-in name (the verified user claim) as a principal.
	UserPrincipal bool
	// UserDomain is the domain the sign-in name must be in ("ada@example.com"): the principal is the part before the
	// "@" ("ada"). A name in any other domain, or not in plain ASCII, gets no certificate; without a domain no user
	// principal is granted at all.
	UserDomain string
	// VerifiedEmail says the sign-in name is the email claim: a user principal is then granted only when the token
	// says the address is verified (Request.EmailVerified).
	VerifiedEmail bool
	// DenyUsers are names a user principal never is, besides policy.DeniedUsers (LOCAL_CA_USER_DENY).
	DenyUsers []string
	// RequiredClaim, when its Name is set, is a claim the person's token must have before anything is signed
	// (LOCAL_CA_REQUIRED_CLAIM).
	RequiredClaim RequiredClaim
	// Extensions are granted in every certificate; empty is policy.ExtensionPTY alone.
	Extensions []string
	// SourceAddress, when set, is the source-address critical option: comma-separated addresses or networks the
	// certificate may be used from (the relay's own, as servers see it).
	SourceAddress string
	// Now and Random replace the clock and crypto/rand (tests); nil is the real ones.
	Now    func() time.Time
	Random io.Reader
}

// RequiredClaim is a claim and the value it must have, or hold when it is an array (ClaimSet.Has).
type RequiredClaim struct {
	Name, Value string
}

// KeySource is a CA key the relay does not hold: a cloud key service signs with it.
type KeySource interface {
	// Address names the key, for the log.
	Address() string
	// Load reads the CA's public key (once; later calls answer it). Its errors wrap ErrUnavailable.
	Load(ctx context.Context) (ssh.PublicKey, error)
	// Known is the public key once Load has read it; nil before.
	Known() ssh.PublicKey
	// Signer signs through the service, bounded by ctx. Its errors wrap ErrUnavailable.
	Signer(ctx context.Context) (ssh.Signer, error)
}

// Local signs with a CA key the relay holds itself: no Vault, OpenBao or step-ca. The person's token was verified by
// the relay before Sign is called; the certificate's principals come from the configured policy only, and a page that
// asks for any other principal is refused.
type Local struct {
	options LocalOptions
}

// NewLocal builds the local CA issuer.
func NewLocal(options LocalOptions) *Local {
	if len(options.Extensions) == 0 {
		options.Extensions = []string{policy.ExtensionPTY}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Random == nil {
		options.Random = rand.Reader
	}
	options.UserDomain = strings.ToLower(options.UserDomain)
	return &Local{options: options}
}

// Name is NameLocal.
func (l *Local) Name() string { return NameLocal }

// Address is the key file the CA key was read from, or the key in its key service, for the log.
func (l *Local) Address() string {
	if l.options.Source != nil {
		return l.options.Source.Address()
	}
	return l.options.KeyFile
}

// BrowserCanSign is false: only the relay holds the key.
func (l *Local) BrowserCanSign() bool { return false }

// PublicKey is the CA's public key: what servers trust (sshd's TrustedUserCAKeys). Nil without a key, and for a key
// in a key service until the service has answered it.
func (l *Local) PublicKey() ssh.PublicKey {
	if l.options.Source != nil {
		return l.options.Source.Known()
	}
	if l.options.Signer == nil {
		return nil
	}
	return l.options.Signer.PublicKey()
}

// errNoCAKey: the issuer was built without a key, which the configuration does not allow.
var errNoCAKey = &MisconfiguredError{Reason: "the local CA has no key (LOCAL_CA_KEY_FILE)"}

// Check is the startup check: the key is in memory (nothing is asked over a network), or the key service answers
// the key's public half and it can be a CA key.
func (l *Local) Check(ctx context.Context) error {
	if l.options.Source != nil {
		_, err := l.options.Source.Load(ctx)
		return err
	}
	if l.options.Signer == nil {
		return unavailable(errNoCAKey)
	}
	return nil
}

// signer is what signs this request: the key in memory, or the key service bound to ctx.
func (l *Local) signer(ctx context.Context) (ssh.Signer, error) {
	if l.options.Source != nil {
		return l.options.Source.Signer(ctx)
	}
	if l.options.Signer == nil {
		return nil, unavailable(errNoCAKey)
	}
	return l.options.Signer, nil
}

// Sign signs a user certificate for the request's key: the policy's principals (or the subset the page asked for),
// valid from Backdate ago for TTL but no longer than LocalTokenGrace after the token expires, with the configured
// extensions and a random serial.
func (l *Local) Sign(ctx context.Context, request Request) (*ssh.Certificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable(err)
	}
	if err := l.admit(request); err != nil {
		return nil, err
	}
	allowed, err := l.allowedPrincipals(request)
	if err != nil {
		return nil, err
	}
	principals, err := choosePrincipals(allowed, request.Principals)
	if err != nil {
		return nil, err
	}
	signer, err := l.signer(ctx)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial(l.options.Random)
	if err != nil {
		return nil, unavailable(err)
	}
	now := l.options.Now()
	certificate := &ssh.Certificate{
		Key:             request.PublicKey,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           keyIDFor(request, serial),
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-Backdate).Unix()),
		ValidBefore:     uint64(l.validBefore(now, request.TokenExpires).Unix()),
		Permissions:     ssh.Permissions{CriticalOptions: l.criticalOptions(), Extensions: l.extensions()},
	}
	if err := certificate.SignCert(l.options.Random, signer); err != nil {
		return nil, signingFailed(err)
	}
	return certificate, nil
}

// signingFailed keeps a key service's own errors as they are (they already say whether the service could be asked)
// and wraps any other as ErrUnavailable.
func signingFailed(err error) error {
	if errors.Is(err, ErrUnavailable) {
		return err
	}
	return unavailable(err)
}

// admit refuses a request before any principal is looked at: one whose token's expiry is unknown (the certificate
// could not be bounded by it), and one whose token lacks the required claim.
func (l *Local) admit(request Request) error {
	if request.TokenExpires.IsZero() {
		return &Refused{Reason: "your sign-in's expiry is not known"}
	}
	required := l.options.RequiredClaim
	if required.Name != "" && (request.Claims == nil || !request.Claims.Has(required.Name, required.Value)) {
		return &Refused{Reason: "your sign-in does not carry the claim this relay's CA requires"}
	}
	return nil
}

// validBefore is when a certificate signed now expires: after TTL, or LocalTokenGrace after the token does, whichever
// is sooner.
func (l *Local) validBefore(now, tokenExpires time.Time) time.Time {
	end := now.Add(l.options.TTL)
	if capped := tokenExpires.Add(LocalTokenGrace); capped.Before(end) {
		return capped
	}
	return end
}

// allowedPrincipals is what the policy grants this person: the fixed principals and, when configured, their own
// sign-in name. A policy that grants nothing refuses: a certificate without principals is valid for every account.
func (l *Local) allowedPrincipals(request Request) ([]string, error) {
	allowed := slices.Clone(l.options.Principals)
	if l.options.UserPrincipal {
		own, err := l.userPrincipal(request)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(allowed, own) {
			allowed = append(allowed, own)
		}
	}
	if len(allowed) == 0 {
		return nil, &Refused{Reason: "this relay's CA grants no principal to you"}
	}
	return allowed, nil
}

// userPrincipal turns the verified sign-in name into a principal, or refuses: an address the issuer has not verified
// (when the name is the email claim), a name outside the domain or not in plain ASCII, a local part that is no user
// name, and a denied name in any letter case.
func (l *Local) userPrincipal(request Request) (string, error) {
	if l.options.VerifiedEmail && !request.EmailVerified {
		return "", &Refused{Reason: "your e-mail address is not verified by the sign-in service"}
	}
	name, ok := nameInDomain(request.User, l.options.UserDomain)
	if !ok {
		return "", &Refused{Reason: "your sign-in name is not in the domain this relay's CA signs for"}
	}
	if strings.Contains(name, "@") || !policy.ValidPrincipal(name) {
		return "", &Refused{Reason: "your sign-in name cannot be used as an SSH user name"}
	}
	if policy.Denied(name, l.options.DenyUsers) {
		return "", &Refused{Reason: "your sign-in name is an account this relay's CA never grants"}
	}
	return name, nil
}

// nameInDomain is the part of user before its last "@", in lowercase, when the part after it is domain (lowercase),
// compared in ASCII only: a name with anything but printable ASCII is not in any domain, so that no Unicode case
// folding (the Kelvin sign for "k", the long s for "s") makes another domain look like this one. Without a domain,
// nothing is. Lowercase because accounts are ("Ada@example.com" signs in as "ada"), and issuers treat names that
// differ only in case as one person.
func nameInDomain(user, domain string) (string, bool) {
	at := strings.LastIndex(user, "@")
	if domain == "" || at < 0 || !printableASCII(user) || strings.ToLower(user[at+1:]) != domain {
		return "", false
	}
	return strings.ToLower(user[:at]), true
}

// printableASCII reports whether text is all printable ASCII, without spaces.
func printableASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] <= ' ' || text[i] >= 0x7f {
			return false
		}
	}
	return true
}

// choosePrincipals is what the page asked for when the policy allows all of it, everything allowed when it asked for
// nothing, and a refusal when it asked for anything else.
func choosePrincipals(allowed, asked []string) ([]string, error) {
	if len(asked) == 0 {
		return allowed, nil
	}
	if len(asked) > maxAskedPrincipals {
		return nil, &Refused{Reason: fmt.Sprintf("at most %d principals can be asked for", maxAskedPrincipals)}
	}
	chosen := make([]string, 0, len(asked))
	for _, name := range asked {
		if !slices.Contains(allowed, name) {
			return nil, &Refused{Reason: "a principal that was asked for is not one this relay's CA grants to you"}
		}
		if !slices.Contains(chosen, name) {
			chosen = append(chosen, name)
		}
	}
	return chosen, nil
}

func (l *Local) extensions() map[string]string {
	granted := make(map[string]string, len(l.options.Extensions))
	for _, name := range l.options.Extensions {
		granted[name] = ""
	}
	return granted
}

func (l *Local) criticalOptions() map[string]string {
	if l.options.SourceAddress == "" {
		return nil
	}
	return map[string]string{optionSourceAddress: l.options.SourceAddress}
}

// randomSerial is a uniformly random serial, never zero.
func randomSerial(random io.Reader) (uint64, error) {
	var buffer [8]byte
	for range 8 {
		if _, err := io.ReadFull(random, buffer[:]); err != nil {
			return 0, err
		}
		if serial := binary.BigEndian.Uint64(buffer[:]); serial != 0 {
			return serial, nil
		}
	}
	return 0, errors.New("the random source gave only zero serials")
}

// keyIDFor is the key ID of request's certificate: KeyID, with the client a person acts through when there is one.
func keyIDFor(request Request, serial uint64) string {
	if request.Client == "" {
		return KeyID(request.User, serial)
	}
	return KeyID(request.User, serial) + " client=" + cleanedName(request.Client)
}

// KeyID is a certificate's key ID: who it was signed for and its serial, which sshd logs at every login. Anything in
// the name that is not printable ASCII, or is a space, becomes "_", and it is bounded.
func KeyID(user string, serial uint64) string {
	return fmt.Sprintf("shellsetu user=%s serial=%d", cleanedName(user), serial)
}

// cleanedName is name with anything that is not printable ASCII, or is a space, as "_", bounded.
func cleanedName(name string) string {
	cleaned := []rune(strings.Map(func(r rune) rune {
		if r > ' ' && r < 0x7f {
			return r
		}
		return '_'
	}, name))
	if len(cleaned) > keyIDLimit {
		cleaned = cleaned[:keyIDLimit]
	}
	return string(cleaned)
}
