// Package certs is the relay's side of SSH certificates: it has a public key that was made in the person's browser
// signed for that person, by Vault (or OpenBao), by step-ca, or by the relay's own CA key (local.go), with the person's own sign-in token. The private key never leaves
// the browser; this package sees the public key, the token (which it passes to the issuer and never logs or keeps)
// and the certificate that comes back.
//
// It also checks, in the background, whether the issuer can be reached (Service.Run), so that the page knows whether
// the relay can sign for it now; with Vault the page signs by itself while the relay cannot.
package certs

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// The issuers' names, as the log and the page's settings say them.
const (
	NameVault   = "vault"
	NameOpenBao = "openbao"
	NameStepCA  = "step-ca"
	NameLocal   = "local"
)

// RequestWait bounds one request to an issuer.
const RequestWait = 5 * time.Second

// Request is one signing: whose token, which public key, and who the relay verified the token names.
type Request struct {
	// IDToken is the person's token, exactly as they presented it to the relay.
	IDToken string
	// PublicKey is the key made in the browser.
	PublicKey ssh.PublicKey
	// User is the token's user claim, as the relay verified it (step-ca's keyID).
	User string
	// Principals are the principals the page asked for. Only the local CA reads them: it signs exactly these when
	// its policy allows every one of them, and refuses otherwise; empty is everything the policy allows. Vault,
	// OpenBao and step-ca decide principals by their own settings, as before.
	Principals []string
	// TokenExpires is when the person's token expires (its "exp", as verified). The local CA's certificates end no
	// later than LocalTokenGrace after it, and it refuses a request without it.
	TokenExpires time.Time
	// EmailVerified is the token's "email_verified", true only when it is the JSON boolean true. The local CA needs
	// it for a user principal taken from the email claim.
	EmailVerified bool
	// Claims answers for the token's other claims (LOCAL_CA_REQUIRED_CLAIM); nil answers no.
	Claims ClaimSet
	// Agent, when set, is an agent of the relay's (a Workload Authorization Grant's or a wag-gateway's,
	// internal/agentauth) asking on the agents' path: IDToken is then its access token, which only the gateway's
	// signing (WAG_GATEWAY_SSH_SIGN) passes on; the agents' issuer signs for Agent.Principal only.
	Agent *Agent
	// Client, when set, is the client a person acts through (an ID-JAG's, internal/agentauth): the certificate is the
	// person's, on the path for people via clients, and its key ID names the client too (KeyIDOf).
	Client string
}

// KeyIDOf is the key ID an issuer that takes one from the relay is asked for: the user, and the client they act
// through when there is one, so that sshd's log names both.
func KeyIDOf(request Request) string {
	if request.Client == "" {
		return request.User
	}
	return request.User + " client=" + request.Client
}

// Agent is an agent of the relay's, as its mapping says: its name, the one principal its certificates carry, and
// what its grant said (for the issuer's login token and the log).
type Agent struct {
	Name         string
	Principal    string
	Registration string
	Workspace    string
	AgentID      string
}

// ClaimSet is what a verified token says beyond its user (oidc.Claims).
type ClaimSet interface {
	// Has reports whether the claim name is value, or is an array of strings that holds it.
	Has(name, value string) bool
}

// Issuer signs a user certificate for a public key, as the person the token names.
type Issuer interface {
	// Name is NameVault, NameOpenBao, NameStepCA or NameLocal.
	Name() string
	// Address is where the issuer is, for the log (no credentials in it).
	Address() string
	// Sign returns the certificate. Its errors wrap ErrUnavailable or are a *Refused.
	Sign(ctx context.Context, request Request) (*ssh.Certificate, error)
	// Check asks whether the issuer can be reached now, without signing anything.
	Check(ctx context.Context) error
	// BrowserCanSign is true when the page can sign by itself while the relay cannot (Vault, which allows the page's
	// origin); false for step-ca, which a browser cannot call.
	BrowserCanSign() bool
}

// ErrUnavailable means the issuer could not be asked or did not answer usably (network, TLS, 5xx).
var ErrUnavailable = errors.New("the certificate issuer can't be reached")

// ErrBadAnswer means the issuer answered with something that is not a user certificate for the key it was asked to
// sign.
var ErrBadAnswer = errors.New("the certificate issuer answered with something that is not a user certificate for this key")

// Refused is the issuer's "no" (a 4xx answer), with its short reason.
type Refused struct{ Reason string }

func (r *Refused) Error() string { return "the certificate issuer refused: " + r.Reason }

// StatusError is an answer with an unexpected HTTP status.
type StatusError struct{ Status int }

func (s *StatusError) Error() string { return fmt.Sprintf("HTTP status %d", s.Status) }

// MisconfiguredError is a setting that keeps the relay from asking the issuer at all, with the reason.
type MisconfiguredError struct{ Reason string }

func (m *MisconfiguredError) Error() string { return m.Reason }

// unavailable wraps err as ErrUnavailable, keeping it for Describe.
func unavailable(err error) error { return fmt.Errorf("%w: %w", ErrUnavailable, err) }

// reasonLimit bounds the issuer's reason that is passed on to the page.
const reasonLimit = 200

// shortReason is the first line of an issuer's message, bounded.
func shortReason(message string, status int) string {
	line, _, _ := strings.Cut(strings.TrimSpace(message), "\n")
	if line == "" {
		return fmt.Sprintf("status %d", status)
	}
	if len(line) > reasonLimit {
		line = line[:reasonLimit]
	}
	return line
}

// answerLimit bounds what is read of an issuer's answer.
const answerLimit = 1 << 20

// exchange sends one request and returns the answer's body when the status is 2xx. A 4xx answer is a *Refused with
// what reason reads from the body; anything else (no answer, 5xx) wraps ErrUnavailable.
func exchange(client *http.Client, req *http.Request, reason func([]byte) string) ([]byte, error) {
	response, err := client.Do(req)
	if err != nil {
		return nil, unavailable(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, answerLimit))
	if err != nil {
		return nil, unavailable(err)
	}
	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		return body, nil
	case response.StatusCode >= 400 && response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests:
		return nil, &Refused{Reason: shortReason(reason(body), response.StatusCode)}
	}
	return nil, unavailable(&StatusError{Status: response.StatusCode})
}

// jsonRequest builds a POST with a JSON body.
func jsonRequest(ctx context.Context, address string, body any) (*http.Request, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// checkCertificate makes sure the issuer answered with a user certificate for the key it was asked to sign.
func checkCertificate(key ssh.PublicKey, signed ssh.PublicKey) (*ssh.Certificate, error) {
	certificate, ok := signed.(*ssh.Certificate)
	if !ok || certificate.CertType != ssh.UserCert || !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) {
		return nil, ErrBadAnswer
	}
	return certificate, nil
}

// newClient is an HTTP client for an issuer: bounded, and it does not follow redirects (a token must not be sent on).
func newClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:       RequestWait,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// MessageUntrusted is what the log says when the relay does not trust the issuer's TLS certificate.
const MessageUntrusted = "this relay does not trust the issuer's TLS certificate; set VAULT_CA_CERT to the CA that signed it"

// Describe says in words why an issuer could not be reached, for the log. It names the cause, never a token.
func Describe(err error) string {
	var (
		unknownAuthority x509.UnknownAuthorityError
		hostname         x509.HostnameError
		invalid          x509.CertificateInvalidError
		dns              *net.DNSError
		status           *StatusError
		refused          *Refused
		misconfigured    *MisconfiguredError
		timeout          interface{ Timeout() bool }
	)
	switch {
	case errors.As(err, &misconfigured):
		return misconfigured.Reason
	case errors.As(err, &unknownAuthority):
		return MessageUntrusted
	case errors.As(err, &hostname):
		return "the issuer's TLS certificate is not for this address: " + hostname.Error()
	case errors.As(err, &invalid):
		return "the issuer's TLS certificate is not valid (expired, not yet valid, or not for a server)"
	case errors.Is(err, errRootMismatch):
		return errRootMismatch.Error()
	case errors.As(err, &dns):
		return "the issuer's host name does not resolve (DNS): " + dns.Name
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused: nothing listens at the issuer's address"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return fmt.Sprintf("timeout: no answer within %s", RequestWait)
	case errors.As(err, &status):
		return "the issuer answered " + status.Error()
	case errors.As(err, &refused):
		return refused.Error()
	}
	return "could not connect: " + err.Error()
}
