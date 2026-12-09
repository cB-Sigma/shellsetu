package certs

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"sync"

	"golang.org/x/crypto/ssh"
)

// StepCAOptions are step-ca's settings (config.StepCA).
type StepCAOptions struct {
	// URL is step-ca's address, https, without a trailing slash.
	URL string
	// Provisioner names the OIDC provisioner, for the log only.
	Provisioner string
	// RootFingerprint is the SHA-256 of step-ca's root certificate in lowercase hex.
	RootFingerprint string
	// Principals, when set, are asked for.
	Principals []string
	// Bootstrap, when set, carries the one request that fetches the root (tests); nil is a transport that does not
	// verify the server, because the answer is verified by its fingerprint instead.
	Bootstrap http.RoundTripper
}

// StepCA signs with step-ca's OIDC provisioner: the person's ID token is the one-time token. step-ca refuses a token
// it has seen before, so every signing needs a token the page has not used for one yet.
//
// The relay trusts step-ca's root certificate only, and only the one whose SHA-256 is configured: it fetches it once
// from /root/<fingerprint> (as `step ca bootstrap` does), checks the fingerprint, and from then on every request is
// verified against that root and nothing else.
type StepCA struct {
	options StepCAOptions

	mu     sync.Mutex
	client *http.Client
}

// NewStepCA builds the step-ca issuer. Nothing is fetched until it is first used.
func NewStepCA(options StepCAOptions) *StepCA {
	return &StepCA{options: options}
}

// errRootMismatch: what /root/<fingerprint> answered is not the root the fingerprint names.
var errRootMismatch = errors.New("step-ca's root certificate does not match STEP_CA_ROOT_FINGERPRINT; the relay does not use it")

// Name is NameStepCA.
func (s *StepCA) Name() string { return NameStepCA }

// Address is STEP_CA_URL.
func (s *StepCA) Address() string { return s.options.URL }

// Provisioner is the provisioner's name, for the log.
func (s *StepCA) Provisioner() string { return s.options.Provisioner }

// BrowserCanSign is false: step-ca sends no CORS headers, so a browser cannot call it.
func (s *StepCA) BrowserCanSign() bool { return false }

// bootstrapTransport fetches the root without verifying the server: the answer itself is verified, by comparing its
// SHA-256 with the configured fingerprint, before anything trusts it. That is what `step ca bootstrap` does.
func bootstrapTransport() http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} // Not verified here: the root fetched is checked against the configured fingerprint before it is trusted.
	return transport
}

// pinned returns the client that trusts step-ca's root only, fetching the root the first time.
func (s *StepCA) pinned(ctx context.Context) (*http.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		return s.client, nil
	}
	root, err := s.fetchRoot(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	s.client = newClient(transport)
	return s.client, nil
}

// fetchRoot reads /root/<fingerprint> and returns the root if its SHA-256 is the configured fingerprint.
func (s *StepCA) fetchRoot(ctx context.Context) (*x509.Certificate, error) {
	transport := s.options.Bootstrap
	if transport == nil {
		transport = bootstrapTransport()
	}
	ctx, cancel := context.WithTimeout(ctx, RequestWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.options.URL+"/root/"+s.options.RootFingerprint, http.NoBody)
	if err != nil {
		return nil, unavailable(err)
	}
	body, err := exchange(newClient(transport), req, stepReason)
	var refused *Refused
	if errors.As(err, &refused) {
		// step-ca answers 404 for a fingerprint that is not one of its roots.
		return nil, unavailable(errRootMismatch)
	}
	if err != nil {
		return nil, err
	}
	var answer struct {
		CA string `json:"ca"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return nil, unavailable(errRootMismatch)
	}
	block, _ := pem.Decode([]byte(answer.CA))
	if block == nil {
		return nil, unavailable(errRootMismatch)
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != s.options.RootFingerprint {
		return nil, unavailable(errRootMismatch)
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, unavailable(errRootMismatch)
	}
	return root, nil
}

// stepReason reads step-ca's error body: {"status": 401, "message": "..."}.
func stepReason(body []byte) string {
	var answer struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	return answer.Message
}

// signRequest is POST /1.0/ssh/sign.
type signRequest struct {
	PublicKey  string   `json:"publicKey"`
	OTT        string   `json:"ott"`
	CertType   string   `json:"certType"`
	Principals []string `json:"principals,omitempty"`
	KeyID      string   `json:"keyID"`
}

// Sign asks step-ca for a user certificate, presenting the person's ID token as the one-time token.
func (s *StepCA) Sign(ctx context.Context, request Request) (*ssh.Certificate, error) {
	client, err := s.pinned(ctx)
	if err != nil {
		return nil, err
	}
	req, err := jsonRequest(ctx, s.options.URL+"/1.0/ssh/sign", signRequest{
		PublicKey: base64.StdEncoding.EncodeToString(request.PublicKey.Marshal()), OTT: request.IDToken,
		CertType: "user", Principals: s.options.Principals, KeyID: KeyIDOf(request),
	})
	if err != nil {
		return nil, unavailable(err)
	}
	body, err := exchange(client, req, stepReason)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Certificate string `json:"crt"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return nil, ErrBadAnswer
	}
	wire, err := base64.StdEncoding.DecodeString(answer.Certificate)
	if err != nil {
		return nil, ErrBadAnswer
	}
	signed, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return nil, ErrBadAnswer
	}
	return checkCertificate(request.PublicKey, signed)
}

// Check fetches and pins the root if that has not happened yet, then asks /health.
func (s *StepCA) Check(ctx context.Context) error {
	client, err := s.pinned(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, RequestWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.options.URL+"/health", http.NoBody)
	if err != nil {
		return err
	}
	_, err = exchange(client, req, stepReason)
	return err
}
