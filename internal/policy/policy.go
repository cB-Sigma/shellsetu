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
	// ClientKind is the kind of client a person uses (browser, cli, agent), at connect and issue_certificate.
	ClientKind string `json:"client_kind,omitempty"`
	// Personal is true for a personal connection (connect to an address the person typed).
	Personal bool `json:"personal,omitempty"`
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
}

// New is the decision point cfg names (config.Policy, checked already).
func New(cfg *config.Policy, opt Options) *Point {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	client := &http.Client{}
	if opt.Client != nil {
		copied := *opt.Client
		client = &copied
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Point{settings: *cfg, client: client, logger: opt.Logger, now: opt.Now, cache: newYesCache(cfg.CacheTTL)}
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
	id, ok := p.SubjectID(ask.SubjectType, ask.Name)
	if !ok {
		decision := Decision{Reason: ReasonSubjectEmail}
		p.log(ctx, ask, "", "", decision, started)
		return decision
	}
	request := evaluation{Subject: entity{Type: ask.SubjectType, ID: id}, Action: action{Name: ask.Action}, Resource: ask.Resource, Context: ask.Context}
	request.Context.Time = ""
	key, _ := json.Marshal(request)
	if p.cache.holds(string(key), started) {
		decision := Decision{Allowed: true, Reason: ReasonCached}
		p.log(ctx, ask, id, "", decision, started)
		return decision
	}
	request.Context.Time = started.UTC().Format(time.RFC3339)
	requestID := newRequestID()
	decision := p.ask(ctx, request, requestID)
	if decision.Allowed {
		p.cache.remember(string(key), p.now())
	}
	p.log(ctx, ask, id, requestID, decision, started)
	return decision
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
	var answer map[string]json.RawMessage
	if json.Unmarshal(raw, &answer) != nil || answer == nil {
		return unavailable(ReasonMalformed)
	}
	member, missing := "decision", ReasonMalformed
	if p.settings.Protocol == config.PolicyOPA {
		member, missing = "result", ReasonUndefined
	}
	value, ok := answer[member]
	switch {
	case !ok && missing == ReasonUndefined:
		return Decision{Reason: ReasonUndefined}
	case !ok:
		return unavailable(missing)
	case string(value) == "true":
		return Decision{Allowed: true, Reason: ReasonAllowed}
	case string(value) == "false":
		return Decision{Reason: ReasonDenied}
	}
	return Decision{Reason: ReasonNotBoolean}
}

// unavailable is no answer, for reason.
func unavailable(reason string) Decision { return Decision{Unavailable: true, Reason: reason} }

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
