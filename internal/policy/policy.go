// Package policy asks an external policy decision point (PDP) whether the relay may do what its own rules have
// already allowed: issue an access token, start a session, sign a certificate (docs/GUIDE.md, "External policy
// (AuthZEN / OPA)"). It speaks AuthZEN 1.0's Access Evaluation API or OPA's Data API. It can only narrow: an explicit
// yes allows; a no, an undefined result, and any failure to get an answer (an error, a timeout, another status, a
// redirect, an answer too large or malformed) refuse. Only yeses are remembered, briefly.
//
// What the point is told: who (an agent by its relay name, "wag:<name>"; a person by an HMAC-SHA256 of their relay
// user ID, or that ID itself when configured so), what (issue_token, connect, issue_certificate), on what (a target,
// an MCP resource, a certificate issuer), and a little context. Never a token, and never an e-mail address unless
// configured to.
package policy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/config"
)

// Subject types: who asks.
const (
	// SubjectAgent is an agent of the relay's; its ID is "wag:<name>".
	SubjectAgent = "agent"
	// SubjectUser is a person signed in themselves (the page, the command line, the agent app).
	SubjectUser = "user"
	// SubjectUserViaClient is a person acting through a client (an ID-JAG's).
	SubjectUserViaClient = "user_via_client"
)

// Actions: what is asked for.
const (
	ActionIssueToken       = "issue_token"
	ActionConnect          = "connect"
	ActionIssueCertificate = "issue_certificate"
)

// Resource types: what it is asked for on.
const (
	// ResourceTarget is a server (its ID in the list) or a personal address ("addr:<host>:<port>").
	ResourceTarget = "target"
	// ResourceMCP is the resource an access token is for (an MCP service's URL).
	ResourceMCP = "mcp_resource"
	// ResourceCertificateIssuer is the issuer a certificate is asked of (vault, openbao, step-ca, local, wag-gateway).
	ResourceCertificateIssuer = "certificate_issuer"
)

// Outcomes of a decision, and why (the log's outcome and reason).
const (
	OutcomeAllow = "allow"
	OutcomeDeny  = "deny"
	OutcomeError = "error"

	ReasonAllowed      = "allowed"
	ReasonCached       = "cached"
	ReasonDenied       = "denied"
	ReasonUndefined    = "undefined"
	ReasonNotBoolean   = "not_boolean"
	ReasonSubjectEmail = "subject_email"
	ReasonTimeout      = "timeout"
	ReasonUnreachable  = "unreachable"
	ReasonStatus       = "status"
	ReasonRedirect     = "redirect"
	ReasonOversize     = "oversize"
	ReasonMalformed    = "malformed"
	// ReasonBusy: MaxInFlight questions are being asked already.
	ReasonBusy = "busy"
	// ReasonMisconfigured: POLICY_DECISION_POINT is set but its settings cannot be used: everything is refused.
	ReasonMisconfigured = "misconfigured"
)

// MaxAnswer bounds the decision point's answer.
const MaxAnswer = 64 << 10

// HMACPrefix starts a person's subject ID made with POLICY_SUBJECT_KEY: "hmac:" and the HMAC-SHA256 of their relay
// user ID, in lowercase hex.
const HMACPrefix = "hmac:"

// headerRequestID names a decision request, as AuthZEN recommends; the point echoes it.
const headerRequestID = "X-Request-ID"

// logDecision is the one line each decision writes.
const logDecision = "policy decision"

// Ask is what the decision point is asked: who (Name is the relay user ID of a person, or an agent's "wag:<name>";
// never sent as such for a person unless subjects are plain), the action, the resource, and context.
type Ask struct {
	SubjectType string
	Name        string
	Action      string
	Resource    Resource
	Context     Context
}

// Resource is what an action is on.
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Context is what else the decision point is told; Time is set when it is asked.
type Context struct {
	// ClientID is the client a person acts through, or the client an agent's token names (its registration).
	ClientID string `json:"client_id,omitempty"`
	// Registration is the grant's registration (WAG, ID-JAG) or an agent's mapping's.
	Registration string `json:"registration,omitempty"`
	// Scopes are the scopes granted (issue_token only).
	Scopes []string `json:"scopes,omitempty"`
	// Principals are the principals a certificate is asked for (issue_certificate only; empty: what the issuer's
	// policy grants).
	Principals []string `json:"principals,omitempty"`
	// ClientKind is "agent" for a person's agent app (its token says so: oidc.Claims.Agent), at connect and
	// issue_certificate; left out otherwise, since what a client says of itself is unverified.
	ClientKind string `json:"client_kind,omitempty"`
	// Personal is true for a personal connection (connect to an address the person typed).
	Personal bool `json:"personal,omitempty"`
	// Port is the port a session will be dialled on (connect only): the server's own, or one chosen.
	Port int `json:"port,omitempty"`
	// Time is when the relay asks, RFC 3339 in UTC.
	Time string `json:"time,omitempty"`
}

// Decision is the decision point's answer: allowed, refused, or none (Unavailable: it could not be asked or did not
// answer usably). Reason says why.
type Decision struct {
	Allowed     bool
	Unavailable bool
	Reason      string
}

// Options are what New needs besides the settings.
type Options struct {
	// Client calls the decision point (nil: a client of its own); redirects are never followed.
	Client *http.Client
	// Logger receives one line per decision; nil is slog.Default().
	Logger *slog.Logger
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Point is the external policy decision point.
type Point struct {
	settings config.Policy
	client   *http.Client
	logger   *slog.Logger
	now      func() time.Time
	cache    *yesCache
	// slots bound the questions asked at once (MaxInFlight); inflight are those being asked, by their cache key, so
	// that identical questions asked at once are asked once.
	slots    chan struct{}
	mu       sync.Mutex
	inflight map[string]*flight
	// asking counts the questions being asked about each subject (its type and ID): at most MaxInFlightPerSubject.
	asking map[string]int
}

// flight is a question being asked: done is closed once decision is known.
type flight struct {
	done      chan struct{}
	decision  Decision
	requestID string
}

// MaxInFlight bounds the questions asked of the point at once: one more is refused at once (busy), never queued.
// MaxInFlightPerSubject bounds those about one subject (a person, an agent, a person via a client), so that one
// subject asking many different questions at once is busy itself and never makes the point busy for the others.
const (
	MaxInFlight           = 64
	MaxInFlightPerSubject = 4
)

// New is the decision point cfg names (config.Policy, checked already).
func New(cfg *config.Policy, opt Options) *Point {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	client := &http.Client{Transport: newTransport()}
	if opt.Client != nil {
		copied := *opt.Client
		client = &copied
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Point{settings: *cfg, client: client, logger: opt.Logger, now: opt.Now, cache: newYesCache(cfg.CacheTTL),
		slots: make(chan struct{}, MaxInFlight), inflight: map[string]*flight{}, asking: map[string]int{}}
}

// newTransport is the point's own connection pool: as many idle connections to it as questions may be asked at once.
func newTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost, transport.MaxConnsPerHost, transport.IdleConnTimeout = MaxInFlight, MaxInFlight, 90*time.Second
	return transport
}

// Protocol is the protocol the point speaks (config.PolicyAuthZEN or config.PolicyOPA).
func (p *Point) Protocol() string { return p.settings.Protocol }

// evaluation is an AuthZEN Access Evaluation request, and OPA's input.
type evaluation struct {
	Subject  entity   `json:"subject"`
	Action   action   `json:"action"`
	Resource Resource `json:"resource"`
	Context  Context  `json:"context"`
}

type entity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type action struct {
	Name string `json:"name"`
}

// Decide asks the decision point about ask, or answers from the remembered yeses, and logs the decision.
func (p *Point) Decide(ctx context.Context, ask Ask) Decision {
	started := p.now()
	if p.settings.Broken {
		decision := unavailable(ReasonMisconfigured)
		p.log(ctx, ask, "", "", decision, started)
		return decision
	}
	id, ok := p.SubjectID(ask.SubjectType, ask.Name)
	if !ok {
		decision := Decision{Reason: ReasonSubjectEmail}
		p.log(ctx, ask, "", "", decision, started)
		return decision
	}
	request := evaluation{Subject: entity{Type: ask.SubjectType, ID: id}, Action: action{Name: ask.Action}, Resource: ask.Resource, Context: ask.Context}
	// The question is the cache's key, without its time (a caller's is ignored: the time is set when it is asked), so
	// a yes holds for the same question asked again within the TTL.
	request.Context.Time = ""
	key, _ := json.Marshal(request)
	if p.cache.holds(string(key), started) {
		decision := Decision{Allowed: true, Reason: ReasonCached}
		p.log(ctx, ask, id, "", decision, started)
		return decision
	}
	decision, requestID := p.shared(ctx, string(key), request)
	p.log(ctx, ask, id, requestID, decision, started)
	return decision
}

// shared asks request once for every caller asking it (key) at the same time, and remembers a yes.
func (p *Point) shared(ctx context.Context, key string, request evaluation) (Decision, string) {
	p.mu.Lock()
	if asking, ok := p.inflight[key]; ok {
		p.mu.Unlock()
		select {
		case <-asking.done:
			return asking.decision, asking.requestID
		case <-ctx.Done():
			return unavailable(failed(ctx)), ""
		}
	}
	asking := &flight{done: make(chan struct{})}
	p.inflight[key] = asking
	p.mu.Unlock()
	// Not the first caller's cancellation: the others wait on this answer too (POLICY_TIMEOUT still bounds it).
	asking.decision, asking.requestID = p.limited(context.WithoutCancel(ctx), request)
	if asking.decision.Allowed {
		p.cache.remember(key, p.now())
	}
	p.mu.Lock()
	delete(p.inflight, key)
	p.mu.Unlock()
	close(asking.done)
	return asking.decision, asking.requestID
}

// limited asks request when fewer than MaxInFlightPerSubject questions are being asked about its subject and fewer
// than MaxInFlight in all, and answers busy at once otherwise.
func (p *Point) limited(ctx context.Context, request evaluation) (Decision, string) {
	subject := request.Subject.Type + " " + request.Subject.ID
	if !p.takeSubject(subject) {
		return unavailable(ReasonBusy), ""
	}
	defer p.dropSubject(subject)
	select {
	case p.slots <- struct{}{}:
	default:
		return unavailable(ReasonBusy), ""
	}
	defer func() { <-p.slots }()
	request.Context.Time = p.now().UTC().Format(time.RFC3339)
	requestID := newRequestID()
	return p.ask(ctx, request, requestID), requestID
}

// takeSubject counts one more question about subject, unless MaxInFlightPerSubject are being asked already.
func (p *Point) takeSubject(subject string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.asking[subject] >= MaxInFlightPerSubject {
		return false
	}
	p.asking[subject]++
	return true
}

// dropSubject counts one question about subject less.
func (p *Point) dropSubject(subject string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.asking[subject]--; p.asking[subject] <= 0 {
		delete(p.asking, subject)
	}
}

// SubjectID is the subject ID the decision point is told for a subject of type subjectType named name: an agent's
// name as it is, a person's HMAC (or, with plain subjects, their ID; ok is false for one that reads as an e-mail
// address unless that is allowed too).
func (p *Point) SubjectID(subjectType, name string) (string, bool) {
	switch {
	case subjectType == SubjectAgent:
		return name, true
	case !p.settings.PlainSubjects:
		return SubjectHMAC(p.settings.SubjectKey, name), true
	case strings.Contains(name, "@") && !p.settings.PlainEmails:
		return "", false
	}
	return name, true
}

// SubjectHMAC is a person's subject ID under key: "hmac:" and HMAC-SHA256(key, user) in lowercase hex.
func SubjectHMAC(key []byte, user string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(user))
	return HMACPrefix + hex.EncodeToString(mac.Sum(nil))
}

// ask sends the request and reads the answer.
func (p *Point) ask(ctx context.Context, request evaluation, requestID string) Decision {
	body := any(request)
	if p.settings.Protocol == config.PolicyOPA {
		body = map[string]any{"input": request}
	}
	payload, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, p.settings.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.settings.URL, bytes.NewReader(payload))
	if err != nil {
		return unavailable(ReasonUnreachable)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(headerRequestID, requestID)
	if p.settings.Token != "" {
		req.Header.Set("Authorization", "Bearer "+p.settings.Token)
	}
	response, err := p.client.Do(req)
	if err != nil {
		return unavailable(failed(ctx))
	}
	defer response.Body.Close()
	if reason := answerProblem(response, requestID); reason != "" {
		return unavailable(reason)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxAnswer+1))
	switch {
	case err != nil:
		return unavailable(failed(ctx))
	case len(raw) > MaxAnswer:
		return unavailable(ReasonOversize)
	}
	return p.decision(raw)
}

// failed is why a request whose context is ctx got no answer: its time ran out, or the point could not be reached.
func failed(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ReasonTimeout
	}
	return ReasonUnreachable
}

// answerProblem is why the answer's status or headers make it no answer; empty when they do not. A redirect is never
// followed; a request ID echoed back must be the one sent.
func answerProblem(response *http.Response, requestID string) string {
	switch {
	case response.StatusCode >= 300 && response.StatusCode < 400:
		return ReasonRedirect
	case response.StatusCode != http.StatusOK:
		return ReasonStatus
	case response.Header.Get(headerRequestID) != "" && response.Header.Get(headerRequestID) != requestID:
		return ReasonMalformed
	}
	return ""
}

// decision reads the answer's one member that matters: AuthZEN's "decision" (required), OPA's "result" (absent:
// undefined). Only the JSON literal true allows; false denies; anything else refuses.
func (p *Point) decision(raw []byte) Decision {
	member, missing := "decision", ReasonMalformed
	if p.settings.Protocol == config.PolicyOPA {
		member, missing = "result", ReasonUndefined
	}
	value, found, ok := memberOf(raw, member)
	switch {
	case !ok:
		return unavailable(ReasonMalformed)
	case !found && missing == ReasonUndefined:
		return Decision{Reason: ReasonUndefined}
	case !found:
		return unavailable(missing)
	case string(value) == "true":
		return Decision{Allowed: true, Reason: ReasonAllowed}
	case string(value) == "false":
		return Decision{Reason: ReasonDenied}
	}
	return Decision{Reason: ReasonNotBoolean}
}

// memberOf reads raw, one JSON object and nothing after it, and answers its member name's value and whether it has
// one. ok is false for anything else, and for an object that names the member twice (which a decoder would read as
// either of them).
func memberOf(raw []byte, name string) (json.RawMessage, bool, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, false, false
	}
	var value json.RawMessage
	found := false
	for decoder.More() {
		key, err := decoder.Token()
		var member json.RawMessage
		if err != nil || decoder.Decode(&member) != nil || (key == name && found) {
			return nil, false, false
		}
		if key == name {
			value, found = member, true
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, false, false
	}
	_, err := decoder.Token()
	return value, found, errors.Is(err, io.EOF)
}

// unavailable is no answer, for reason.
func unavailable(reason string) Decision { return Decision{Unavailable: true, Reason: reason} }

// NotTheCallers reports whether there was no answer for a reason of the point's or the relay's own (a timeout, a
// failure, settings that cannot be used), never because of what the caller did: not a refusal, and not busy (which
// one subject asking too much at once can cause).
func (d Decision) NotTheCallers() bool { return d.Unavailable && d.Reason != ReasonBusy }

// Outcome is the decision's outcome in the log: allow, deny or error.
func (d Decision) Outcome() string {
	switch {
	case d.Allowed:
		return OutcomeAllow
	case d.Unavailable:
		return OutcomeError
	}
	return OutcomeDeny
}

// log writes the decision's line: DEBUG for a yes, INFO otherwise. The subject is its ID as sent (a person's HMAC,
// unless subjects are plain), never the relay user ID behind an HMAC.
func (p *Point) log(ctx context.Context, ask Ask, subject, requestID string, decision Decision, started time.Time) {
	level := slog.LevelInfo
	if decision.Allowed {
		level = slog.LevelDebug
	}
	p.logger.Log(ctx, level, logDecision, "subject_type", ask.SubjectType, "subject", subject, "action", ask.Action,
		"resource_type", ask.Resource.Type, "resource", ask.Resource.ID, "outcome", decision.Outcome(), "reason", decision.Reason,
		"duration_ms", p.now().Sub(started).Milliseconds(), "request_id", requestID)
}

// newRequestID is a fresh request ID.
func newRequestID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}
