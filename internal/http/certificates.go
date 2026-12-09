package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// keyIssuer is the log key that names the certificate issuer.
const keyIssuer = "issuer"

// certificatesPath is the route on which the page has the public key it made signed.
const certificatesPath = "/api/v1/certificates"

// The refusals of POST /api/v1/certificates.
const (
	codeCertificatesOff       = "certificates_off"
	codeRequestInvalid        = "request_invalid"
	codeRequestTooLarge       = "request_too_large"
	codePublicKeyInvalid      = "public_key_invalid"
	codePublicKeyUnsupported  = "public_key_unsupported"
	codeCertificateRateLimit  = "certificate_rate_limited"
	codeCertificateRefused    = "certificate_refused"
	codeIssuerUnavailable     = "issuer_unavailable"
	codeIssuerBadAnswer       = "issuer_bad_answer"
	messagePublicKeyInvalid   = "publicKey must be one public key in the authorized_keys form: ssh-ed25519 AAAA... or ecdsa-sha2-nistp256 AAAA..."
	messageIssuerUnavailable  = "the certificate issuer can't be reached from this service right now"
	messageCertificateRefused = "the certificate issuer refused to sign"
)

const (
	// certificateBodyLimit bounds the request: an ECDSA P-256 public key with a comment fits many times over.
	certificateBodyLimit = 1 << 10
	// signingWait bounds one signing: a login, a sign request and a revocation, each at most certs.RequestWait.
	signingWait = 3 * certs.RequestWait
	// signingsPerWindow signings per person per signingWindow. A tab renews at most every 30 seconds and asks once
	// more at a sign-in or a reload, so this is room for a person with several tabs coming back at once, and a bound
	// on a page or a script asking in a loop. (Tickets are bounded the same way: 8 waiting per person and device.)
	signingsPerWindow = 10
	signingWindow     = time.Minute
	// maxSigners bounds the people the limiter remembers; maxIssued the certificates the relay remembers issuing.
	maxSigners = 4096
	maxIssued  = 8192
)

// CertificateBody is the answer of POST /api/v1/certificates.
type CertificateBody struct {
	Success bool `json:"success"`
	// Certificate is the user certificate in the authorized_keys form ("ssh-ed25519-cert-v01@openssh.com AAAA...").
	Certificate string `json:"certificate"`
	// Serial is its serial number in canonical decimal.
	Serial string `json:"serial"`
	// ValidBefore is when it expires, RFC 3339.
	ValidBefore string `json:"validBefore"`
}

// caPublicKeyPath is the route that answers the public key of the CA the relay signs with, where the relay holds it.
const caPublicKeyPath = certificatesPath + "/ca"

// caPublicKey answers GET /api/v1/certificates/ca with the CA's public key in the authorized_keys form, as a line of
// text for sshd's TrustedUserCAKeys: only with the local CA (CERT_ISSUER=local); 404 otherwise. The public key is not
// a secret, so this needs no sign-in.
func (r *Relay) caPublicKey(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	access := r.access
	if access == nil || access.Broken || access.Certificates == nil || access.Certificates.CAPublicKey() == nil {
		respond.Refusal(w, http.StatusNotFound, codeCertificatesOff, "this service holds no CA key")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(access.Certificates.CAPublicKey())))
	_, _ = w.Write([]byte(line + " shellsetu-ca\n"))
}

// issueCertificate answers POST /api/v1/certificates: {"publicKey": "ssh-ed25519 AAAA..."} with the person's token in
// the Authorization header, verified exactly as for a ticket. The relay has the issuer sign the public key with that
// token and answers the certificate. Only Ed25519 and ECDSA P-256 keys are signed; the private key never comes here.
//
// Refusals: 403 (another site's page; the issuer said no, with its reason), 401 (no valid sign-in), 404 (no sign-in,
// or no issuer on this service), 400 (the body or the key), 429 (too many signings by this person), 503 (settings
// broken, issuer unreachable), 502 (the issuer answered with something that is not a certificate for the key).
//
// The body may also carry "clientKind" ("browser", the default, "cli" or "agent"; clientkind.go): the client's
// claim, validated and written in the "certificate issued" line. It changes nothing in the certificate: the key ID
// is the issuer's own, so that sshd's log keeps naming the real person (an agent's certificate of its own would need
// an issuer path that requesters cannot steer).
func (r *Relay) issueCertificate(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	if !r.originAllowed(req) {
		respond.Error(w, http.StatusForbidden, messageOwnPageOnly)
		return
	}
	if r.access == nil {
		respond.Error(w, http.StatusNotFound, "this service has no sign-in")
		return
	}
	who, claims, ok := r.signedIn(w, req)
	if !ok {
		return
	}
	if r.access.Certificates == nil && !r.access.GatewaySigns {
		// No issuer at all: said before anything else is read or counted, for agents and people alike.
		respond.Refusal(w, http.StatusNotFound, codeCertificatesOff, "this service does not sign certificates")
		return
	}
	asked, ok := publicKeyFrom(w, req)
	if !ok {
		return
	}
	kind, ok := kindOf(w, asked.kind, claims)
	if !ok {
		return
	}
	service, ok := r.certificateService(w, who, kind)
	if !ok {
		return
	}
	if service == nil {
		// Only with the gateway signing for agents and people via clients (GatewaySigns) and no issuer for people.
		respond.Refusal(w, http.StatusNotFound, codeCertificatesOff, "this service does not sign certificates")
		return
	}
	// With the mesh check on, only for a person signed in on a device of theirs that the mesh knows.
	if !r.meshKnowsDevice(w, req, who) {
		return
	}
	now := time.Now()
	if !r.access.signings.allow(who.Email, now) {
		w.Header().Set("Retry-After", strconv.Itoa(int(signingWindow.Seconds())))
		respond.Refusal(w, http.StatusTooManyRequests, codeCertificateRateLimit, "too many certificates were asked for; try again in a minute")
		return
	}
	request, ok := r.certificateRequest(w, req, who, claims, asked)
	if !ok {
		return
	}
	if !r.certificatePolicyAllows(w, req, who, kind, service.Name(), request, now) {
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), signingWait)
	defer cancel()
	certificate, err := service.Sign(ctx, request)
	if err != nil {
		r.refuseForIssuer(w, service.Name(), err)
		return
	}
	issued := issuedCertificate{
		serial: strconv.FormatUint(certificate.Serial, 10), fingerprint: ssh.FingerprintSHA256(certificate.Key),
		user: who.Email, client: who.ViaClient, validBefore: certificateTime(certificate.ValidBefore),
	}
	r.access.issued.remember(issued, now)
	validBefore := issued.validBefore.UTC().Format(time.RFC3339)
	fields := []any{"user", who.Email, "serial", issued.serial, "valid_before", validBefore, keyClientKind, asked.kind.logged(),
		keyCredentialKind, kind.credentialKind(), "issuer", service.Name()}
	fields = append(append(fields, relayAgentFields(request.Agent)...), viaClientFields(who)...)
	r.logger.Info("certificate issued", fields...)
	r.emitIssued(issued, service.Name())
	respond.JSON(w, http.StatusOK, CertificateBody{
		Success: true, Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(certificate))),
		Serial: issued.serial, ValidBefore: validBefore,
	})
}

// certificatePolicyAllows asks the external policy about request's certificate from issuer (policyAllows); the signing
// was counted at counted. When it refuses it has answered, and nothing was signed: when the point could not answer for
// a reason of its own (a timeout, a failure), that does not use up the person's signings; a no or busy (their own
// asking) does, so that refusals cannot be asked for faster than certificates.
func (r *Relay) certificatePolicyAllows(w http.ResponseWriter, req *http.Request, who accessapi.Person, kind sessionKind, issuer string,
	request certs.Request, counted time.Time) bool {
	decision, ok := r.policyAllows(w, req, r.certificateAsk(req.Context(), who, kind, issuer, request))
	if !ok && decision.NotTheCallers() {
		r.access.signings.release(who.Email, counted)
	}
	return ok
}

// certificateAsk is what a request to sign carries: the public key, the principals it asks for (only the local CA
// reads them, and only signs those its policy grants) and the optional clientKind (clientkind.go).
type certificateAsk struct {
	key        ssh.PublicKey
	principals []string
	kind       clientKind
}

// publicKeyFrom reads the request: the public key, the principals it asks for and the optional clientKind. When it
// cannot, it has answered 400.
func publicKeyFrom(w http.ResponseWriter, req *http.Request) (certificateAsk, bool) {
	var body struct {
		PublicKey  string          `json:"publicKey"`
		Principals []string        `json:"principals"`
		ClientKind json.RawMessage `json:"clientKind"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, req.Body, certificateBodyLimit)).Decode(&body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		respond.Refusal(w, http.StatusBadRequest, codeRequestTooLarge, "the request is larger than a public key needs")
		return certificateAsk{}, false
	case err != nil || body.PublicKey == "":
		respond.Refusal(w, http.StatusBadRequest, codeRequestInvalid, `the body must be {"publicKey": "<public key>"}`)
		return certificateAsk{}, false
	}
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
	if err != nil || len(options) > 0 || len(strings.TrimSpace(string(rest))) > 0 || strings.ContainsAny(comment, "\r\n") {
		respond.Refusal(w, http.StatusBadRequest, codePublicKeyInvalid, messagePublicKeyInvalid)
		return certificateAsk{}, false
	}
	if !signable(key) {
		respond.Refusal(w, http.StatusBadRequest, codePublicKeyUnsupported, "only Ed25519 and ECDSA P-256 public keys are signed (not a certificate, RSA, another curve or a security key)")
		return certificateAsk{}, false
	}
	kind, ok := clientKindFrom(w, body.ClientKind)
	return certificateAsk{key: key, principals: body.Principals, kind: kind}, ok
}

// signable: the two key types the page makes and the relay signs.
func signable(key ssh.PublicKey) bool {
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:
		return true
	}
	return false
}

// bearerOf is the token of the request's Authorization header (person has verified it).
func bearerOf(req *http.Request) string {
	_, token, _ := strings.Cut(req.Header.Get("Authorization"), " ")
	return strings.TrimSpace(token)
}

// certificateTime turns a certificate's validity bound into a time; "forever" and anything past year 9999 are the
// end of year 9999, which RFC 3339 can still write.
func certificateTime(seconds uint64) time.Time {
	last := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	if seconds > math.MaxInt64 || int64(seconds) > last.Unix() {
		return last
	}
	return time.Unix(int64(seconds), 0)
}

// refuseForIssuer answers for an issuer's error: 403 with its reason when it said no, 502 for an answer that is not
// a certificate for the key, 503 when it could not be asked.
func (r *Relay) refuseForIssuer(w http.ResponseWriter, issuer string, err error) {
	var refused *certs.Refused
	switch {
	case errors.As(err, &refused):
		r.logger.Info("certificate refused by the issuer", keyIssuer, issuer, "reason", refused.Reason)
		respond.JSON(w, http.StatusForbidden, RefusalBody{Code: codeCertificateRefused, Reason: refused.Reason, Message: messageCertificateRefused})
	case errors.Is(err, certs.ErrBadAnswer):
		r.logger.Warn("certificate issuer answered with something unusable", keyIssuer, issuer)
		respond.Refusal(w, http.StatusBadGateway, codeIssuerBadAnswer, certs.ErrBadAnswer.Error())
	default:
		r.logger.Warn("certificate issuer unreachable while signing", keyIssuer, issuer, "cause", certs.Describe(err))
		if errors.Is(err, agentauth.ErrKeyNotReady) {
			// The relay's own login key is not ready yet (in gateway mode, not yet checked against the gateway's
			// keys): soon will be.
			w.Header().Set(headerRetryAfter, retryShortly)
		}
		respond.Refusal(w, http.StatusServiceUnavailable, codeIssuerUnavailable, messageIssuerUnavailable)
	}
}

// signingLimit allows each person per (signingsPerWindow when 0) requests per signingWindow: certificates, and the
// agent limits (agents.go).
type signingLimit struct {
	per    int
	mu     sync.Mutex
	recent map[string][]time.Time
}

// allow reports whether user may have one more signing now, and counts it when so.
func (l *signingLimit) allow(user string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recent == nil {
		l.recent = map[string][]time.Time{}
	}
	if _, known := l.recent[user]; !known && len(l.recent) >= maxSigners {
		l.forgetStaleLocked(now)
		if len(l.recent) >= maxSigners {
			return false
		}
	}
	kept := inWindow(l.recent[user], now)
	per := l.per
	if per <= 0 {
		per = signingsPerWindow
	}
	if len(kept) >= per {
		l.recent[user] = kept
		return false
	}
	l.recent[user] = append(kept, now)
	return true
}

// release takes back the signing counted for user at at: one the external policy then refused, which signed nothing.
func (l *signingLimit) release(user string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	times := l.recent[user]
	if i := slices.Index(times, at); i >= 0 {
		l.recent[user] = slices.Delete(times, i, i+1)
	}
}

func (l *signingLimit) forgetStaleLocked(now time.Time) {
	for user, times := range l.recent {
		if len(inWindow(times, now)) == 0 {
			delete(l.recent, user)
		}
	}
}

// inWindow keeps the times within signingWindow of now.
func inWindow(times []time.Time, now time.Time) []time.Time {
	kept := times[:0]
	for _, at := range times {
		if now.Sub(at) < signingWindow {
			kept = append(kept, at)
		}
	}
	return kept
}

// issuedCertificate is a certificate this relay process had signed: for whom, and until when.
type issuedCertificate struct {
	serial, fingerprint, user string
	// client is the client the person acted through (ID-JAG); empty when they signed in themselves. A certificate
	// signed for a client never vouches for the person's own sessions, nor the other way round.
	client      string
	validBefore time.Time
}

// issuedBook remembers the certificates this relay issued, in memory, while they are valid: what lets a session's
// certificate claim be marked verified. Another relay instance's certificates are not in it, and a restart forgets.
type issuedBook struct {
	mu   sync.Mutex
	held map[string]issuedCertificate
}

// issuedKey is how a certificate is looked up: its serial and its key's fingerprint, both of which a claim names.
func issuedKey(serial, fingerprint string) string { return serial + " " + fingerprint }

// remember notes a certificate, dropping the expired ones, and when the book is still full, the one that expires
// first.
func (b *issuedBook) remember(issued issuedCertificate, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held == nil {
		b.held = map[string]issuedCertificate{}
	}
	if len(b.held) >= maxIssued {
		b.purgeLocked(now)
	}
	b.held[issuedKey(issued.serial, issued.fingerprint)] = issued
}

func (b *issuedBook) purgeLocked(now time.Time) {
	soonest := ""
	for key, held := range b.held {
		if !now.Before(held.validBefore) {
			delete(b.held, key)
			continue
		}
		if soonest == "" || held.validBefore.Before(b.held[soonest].validBefore) {
			soonest = key
		}
	}
	if len(b.held) >= maxIssued {
		delete(b.held, soonest)
	}
}

// vouches reports whether this relay issued the certificate the claim names to who (through the same client, or
// none), and it is still valid.
func (b *issuedBook) vouches(claim certificateClaim, who accessapi.Person, now time.Time) bool {
	user := who.Email
	if claim.serial == "" || claim.fingerprint == "" || user == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	held, ok := b.held[issuedKey(claim.serial, claim.fingerprint)]
	return ok && held.user == user && held.client == who.ViaClient && now.Before(held.validBefore)
}

// certificateRequest is what the issuer is asked: the person's own token (or a person via a client's access token,
// which their path checks again), or for an agent of the relay's, its mapping, checked again, and its access token,
// which only the gateway's signing passes on (the agents' issuer logs in with a login token of the relay's own, or
// signs itself). When it cannot, it has answered.
func (r *Relay) certificateRequest(w http.ResponseWriter, req *http.Request, who accessapi.Person, claims oidc.Claims, asked certificateAsk) (certs.Request, bool) {
	if who.ViaClient != "" {
		// The person via the client: their access token, which the path checks again, and the principals asked for.
		return certs.Request{IDToken: bearerOf(req), PublicKey: asked.key, User: who.Email, Principals: asked.principals,
			TokenExpires: claims.Expires, Client: who.ViaClient}, true
	}
	if who.Agent == "" {
		return certs.Request{
			IDToken: bearerOf(req), PublicKey: asked.key, User: who.Email, Principals: asked.principals,
			TokenExpires: claims.Expires, EmailVerified: claims.EmailVerified, Claims: claims,
		}, true
	}
	agent, ok := r.relayAgentSigning(req)
	if !ok {
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentNotAllowed, "this agent is no longer one of this service's agents")
		return certs.Request{}, false
	}
	// The token and the principals asked for go along for the gateway's signing (WAG_GATEWAY_SSH_SIGN); the agents'
	// own path never passes the token on and signs the mapped principal alone.
	return certs.Request{IDToken: bearerOf(req), PublicKey: asked.key, User: who.Email, Principals: asked.principals,
		TokenExpires: claims.Expires, Agent: agent}, true
}

// relayAgentFields are the "certificate issued" line's fields for an agent of the relay's: which, and what its grant
// said. None for a person.
func relayAgentFields(agent *certs.Agent) []any {
	if agent == nil {
		return nil
	}
	return []any{"agent", agent.Name, "registration", agent.Registration, "workspace", agent.Workspace, "agent_id", agent.AgentID,
		"principal", agent.Principal}
}
