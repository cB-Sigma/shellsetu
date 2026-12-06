package certs

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// CheckEvery is how often the relay checks the issuer again after the first check at startup.
const CheckEvery = 5 * time.Minute

// The values of the page's certificates.signing setting.
const (
	// SigningRelay: the page asks the relay for its certificate.
	SigningRelay = "relay"
	// SigningBrowser: the page signs by itself, browser to Vault, as before the relay could.
	SigningBrowser = "browser"
)

// state is what the relay knows of the issuer.
type state int

const (
	stateUnknown state = iota
	stateReachable
	stateFailing
)

// Service is the issuer as the relay uses it: it signs, and it knows, from its checks and its signings, whether the
// issuer can be reached.
type Service struct {
	issuer Issuer
	logger *slog.Logger

	mu    sync.Mutex
	state state
	cause string
}

// NewService wraps issuer. Nil logger: slog.Default().
func NewService(issuer Issuer, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{issuer: issuer, logger: logger}
}

// Name is the issuer's name.
func (s *Service) Name() string { return s.issuer.Name() }

// CAPublicKey is the public key of the CA that signs, when the relay holds it (the local CA); nil otherwise.
func (s *Service) CAPublicKey() ssh.PublicKey {
	holder, ok := s.issuer.(interface{ PublicKey() ssh.PublicKey })
	if !ok {
		return nil
	}
	return holder.PublicKey()
}

// Signing says how the page gets its certificate now: from the relay once the relay has reached the issuer, and
// from the browser while it has not (unknown or failing), where the browser can sign at all (Vault). With step-ca
// the page always asks the relay: there is no other way.
func (s *Service) Signing() string {
	if !s.issuer.BrowserCanSign() {
		return SigningRelay
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == stateReachable {
		return SigningRelay
	}
	return SigningBrowser
}

// Sign has the issuer sign, and notes what that showed about whether it can be reached.
func (s *Service) Sign(ctx context.Context, request Request) (*ssh.Certificate, error) {
	certificate, err := s.issuer.Sign(ctx, request)
	var refused *Refused
	switch {
	case ctx.Err() != nil:
		// The request was given up on (the browser went away): that says nothing about the issuer.
	case err == nil, errors.As(err, &refused):
		s.note(nil)
	case errors.Is(err, ErrUnavailable):
		s.note(err)
	}
	return certificate, err
}

// CheckNow checks the issuer once and logs the outcome when it differs from what was known.
func (s *Service) CheckNow(ctx context.Context) {
	s.note(s.issuer.Check(ctx))
}

// note records whether the issuer answered and logs a change: the first outcome always, later ones only when the
// state or its cause changes.
func (s *Service) note(err error) {
	next, cause := stateReachable, ""
	if err != nil {
		next, cause = stateFailing, Describe(err)
	}
	s.mu.Lock()
	changed := next != s.state || cause != s.cause
	s.state, s.cause = next, cause
	s.mu.Unlock()
	if !changed {
		return
	}
	if err == nil {
		s.logger.Info("certificate issuer reachable", "issuer", s.issuer.Name(), "addr", s.issuer.Address())
		return
	}
	fields := []any{"issuer", s.issuer.Name(), "addr", s.issuer.Address(), "cause", cause}
	if s.issuer.BrowserCanSign() {
		fields = append(fields, "pages_sign", SigningBrowser)
	}
	s.logger.Warn("certificate issuer unreachable", fields...)
}

// Run checks the issuer at once and then every `every` until ctx ends. It never blocks startup: call it on its own
// goroutine. Each check is bounded by RequestWait per request.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = CheckEvery
	}
	s.CheckNow(ctx)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.CheckNow(ctx)
		}
	}
}
