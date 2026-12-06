// Package assist answers a person's request for help with their terminal (docs/GUIDE.md, "AI suggestions"): it explains text
// they selected, or suggests a shell command for what they describe, by asking an AI provider the operator chose.
//
// It is the first part of the relay that sees terminal text. That happens only when a person asks, the text is held in
// memory for the length of one call, and nothing of it is logged or kept: no prompt, context, answer or the person's
// words. Every request is one stateless call without tools. Terminal text goes to the model inside a fence it cannot
// forge (prompt.go), terminal-looking secrets are redacted once more here (redact.go), the answer must fit a JSON
// schema and is checked again (answer.go), and limits per person and per instance are applied before the provider is
// asked (limits.go). Suggestions are only ever typed by the page, never run, and only when the person accepts one.
package assist

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"time"
)

// Kind is what a person asks for.
type Kind string

// The kinds of request.
const (
	// Explain: what a piece of terminal text (a command, an error, a log excerpt) is or means. The answer is prose.
	Explain Kind = "explain"
	// Command: up to three single-line shell commands for what the person describes.
	Command Kind = "command"
)

// Request is what a person asks.
type Request struct {
	Kind Kind
	// Input is the selected text or command line for Explain, and the person's words for Command.
	Input string
	// Context is what the page knows of the shell, for Command; each field may be empty.
	Context Context
}

// Context is what the page knows about where a command would run.
type Context struct {
	Shell string `json:"shell,omitempty"`
	Cwd   string `json:"cwd,omitempty"`
	OS    string `json:"os,omitempty"`
}

// Size is the request's size in bytes, as AI_MAX_INPUT_BYTES counts it.
func (r Request) Size() int {
	return len(r.Input) + len(r.Context.Shell) + len(r.Context.Cwd) + len(r.Context.OS)
}

// Suggestion is one suggested command: a single line without control or invisible characters, and a short
// explanation in plain text.
type Suggestion struct {
	Command     string `json:"command"`
	Explanation string `json:"explanation"`
}

// Answer is what the person gets: an explanation (Explain) or up to three suggestions (Command), and how many
// secrets the relay redacted on top of what the page did.
type Answer struct {
	Explanation string
	Suggestions []Suggestion
	Redacted    int
}

// Caller is who asks: Key is what the limits are kept under (a person, or without sign-in a client address); Fields
// name them in the log (user, client) as the relay's other lines do; Target is the session's server.
type Caller struct {
	Key    string
	Fields []any
	Target string
}

// The codes a refusal or failure carries to the page.
const (
	CodeOff                 = "assist_off"
	CodeRateLimited         = "rate_limited"
	CodeBusy                = "busy"
	CodeTooLarge            = "too_large"
	CodeProviderUnavailable = "provider_unavailable"
	CodeNoAnswer            = "no_answer"
	CodeCancelled           = "cancelled"
)

// Refusal is a request refused before the provider was asked. Reason is what the log says (off, rate_limited,
// budget, too_large); RetryAfter, for a limit, is when the person may ask again.
type Refusal struct {
	Code       string
	Reason     string
	RetryAfter time.Duration
}

func (r *Refusal) Error() string { return "assist refused: " + r.Reason }

var (
	// ErrProviderUnavailable: the provider could not be reached, answered an error, or took too long.
	ErrProviderUnavailable = errors.New("the AI provider did not answer")
	// ErrNoAnswer: the provider answered, but with nothing usable (a refusal, a cut-off or malformed answer).
	ErrNoAnswer = errors.New("the AI provider gave no usable answer")
	// ErrCancelled: the person cancelled, went away, or asked again before the answer came.
	ErrCancelled = errors.New("the request was cancelled")
)

// Options configure a Service.
type Options struct {
	Provider Provider
	// DisplayName is what people are told the provider is (AI_DISPLAY_NAME).
	DisplayName string
	Kinds       []Kind
	Limits      Limits
	// MaxInputBytes bounds Request.Size (AI_MAX_INPUT_BYTES); a larger request is refused, never cut.
	MaxInputBytes int
	// Timeout bounds one call to the provider, its retry included (AI_TIMEOUT_S).
	Timeout time.Duration
	Logger  *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Service answers requests. It is safe for concurrent use.
type Service struct {
	provider      Provider
	displayName   string
	kinds         map[Kind]bool
	kindList      []Kind
	maxInputBytes int
	timeout       time.Duration
	logger        *slog.Logger
	now           func() time.Time
	limits        *limiter
	// redacting holds a slot for each redaction running: at most one per CPU at once, so that requests that are let
	// through cannot take the relay's processors either.
	redacting chan struct{}
	// redact is Redact; tests count its calls.
	redact func(string) (string, int)
}

// New builds a Service.
func New(o Options) *Service {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	kinds := map[Kind]bool{}
	for _, kind := range o.Kinds {
		kinds[kind] = true
	}
	return &Service{
		provider: o.Provider, displayName: o.DisplayName, kinds: kinds, kindList: o.Kinds, maxInputBytes: o.MaxInputBytes,
		timeout: o.Timeout, logger: o.Logger, now: o.Now, limits: newLimiter(o.Limits),
		redacting: make(chan struct{}, runtime.NumCPU()), redact: Redact,
	}
}

// Info is what the page is told: who the provider is, which kinds it may ask for and how much it may send; and
// Timeout, how long one request may take (the relay's handler gives its answer that long to be written).
type Info struct {
	DisplayName   string
	Kinds         []Kind
	MaxInputBytes int
	Timeout       time.Duration
}

// Log keys used on more than one line.
const (
	logKeyProvider = "provider"
	logKeyDuration = "duration_ms"
)

// Info returns what the page is told.
func (s *Service) Info() Info {
	return Info{DisplayName: s.displayName, Kinds: append([]Kind(nil), s.kindList...), MaxInputBytes: s.maxInputBytes, Timeout: s.timeout}
}

// The log lines (docs/LOGS.md, "AI suggestions"). None of them ever holds the request's text or the answer.
const (
	logAnswered       = "assist answered"
	logRefused        = "assist refused"
	logProviderFailed = "assist provider failed"
	logNoAnswer       = "assist no answer"
)

// Ask answers req for who. It returns a *Refusal before the provider is asked (kind not offered, too large, a
// limit), or ErrProviderUnavailable, ErrNoAnswer or ErrCancelled.
//
// The limits are applied before anything is redacted, and at most one redaction per CPU runs at once (more are
// refused with retry in a second). The call's tokens are reserved then (an estimate from the request's size: a token
// for every byte it and the prompt may come to, and the most the provider may answer) and settled from the usage the provider reports, a refusal's included. A call that reports
// none (cancelled, timed out, failed) keeps the estimate: the provider may bill it all the same.
func (s *Service) Ask(ctx context.Context, who Caller, req Request) (Answer, error) {
	if refusal := s.check(req); refusal != nil {
		s.Refused(who, req.Kind, refusal.Reason)
		return Answer{}, refusal
	}
	held, redactedReq, redacted, refusal := s.admitAndRedact(who, req)
	if refusal != nil {
		s.Refused(who, req.Kind, refusal.Reason)
		return Answer{}, refusal
	}
	call, err := buildCall(redactedReq)
	if err != nil {
		s.limits.settle(held, 1, s.now())
		return Answer{}, ErrProviderUnavailable
	}
	ctx, release := s.limits.start(ctx, who.Key, s.now())
	defer release()
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	started := s.now()
	reply, err := s.provider.Ask(ctx, call)
	elapsed := s.now().Sub(started).Milliseconds()
	s.limits.settle(held, reply.Usage.total(), s.now())
	if err != nil {
		return Answer{}, s.failed(ctx, who, req.Kind, err, reply.Usage, elapsed)
	}
	answer, ok := parseAnswer(req.Kind, reply.Text)
	if !ok {
		s.noAnswer(who, req.Kind, causeMalformed, reply.Usage, elapsed)
		return Answer{}, ErrNoAnswer
	}
	answer.Redacted = redacted
	fields := append(append([]any{}, who.Fields...), "target", who.Target, "kind", string(req.Kind), logKeyProvider, s.provider.Name(), "model", s.provider.Model(),
		"input_tokens", reply.Usage.Input, "output_tokens", reply.Usage.Output, "redacted", redacted, logKeyDuration, elapsed)
	s.logger.Info(logAnswered, fields...)
	return answer, nil
}

// reasonBusy is the log's reason for a refusal while every redaction slot is taken.
const reasonBusy = "busy"

// promptFrame is a generous bound of what the prompt adds to a request: its instructions, fences and labels, and
// what redaction may add («redacted» for a short secret). The reservation is set right when the call settles.
const promptFrame = 2048

// estimate is the tokens a request is held to before it is redacted: a token for every byte it and the prompt may
// come to, and the most the provider may answer.
func estimate(req Request, maxTokens int) int {
	return len(systemPrompt) + promptFrame + req.Size() + maxTokens
}

// admitAndRedact takes a slot to redact in, then applies the limits, before any redaction: a request the limits refuse
// costs no more than this. The slot is given back however it ends.
func (s *Service) admitAndRedact(who Caller, req Request) (*reservation, Request, int, *Refusal) {
	select {
	case s.redacting <- struct{}{}:
	default:
		return nil, Request{}, 0, &Refusal{Code: CodeBusy, Reason: reasonBusy, RetryAfter: time.Second}
	}
	defer func() { <-s.redacting }()
	held, refusal := s.limits.admit(who.Key, estimate(req, s.provider.MaxTokens()), s.now())
	if refusal != nil {
		return nil, Request{}, 0, refusal
	}
	redactedReq, redacted := s.redactRequest(req)
	return held, redactedReq, redacted, nil
}

// redactRequest redacts what is sent of a request, and counts the secrets replaced.
func (s *Service) redactRequest(req Request) (Request, int) {
	input, redacted := s.redact(req.Input)
	shell, n1 := s.redact(req.Context.Shell)
	cwd, n2 := s.redact(req.Context.Cwd)
	system, n3 := s.redact(req.Context.OS)
	return Request{Kind: req.Kind, Input: input, Context: Context{Shell: shell, Cwd: cwd, OS: system}}, redacted + n1 + n2 + n3
}

// check refuses what is refused before anything is prepared.
func (s *Service) check(req Request) *Refusal {
	if !s.kinds[req.Kind] {
		return &Refusal{Code: CodeOff, Reason: "off"}
	}
	if req.Size() > s.maxInputBytes {
		return &Refusal{Code: CodeTooLarge, Reason: CodeTooLarge}
	}
	return nil
}

// Refused logs a refusal: why, never what was asked.
func (s *Service) Refused(who Caller, kind Kind, reason string) {
	s.logger.Info(logRefused, append(append([]any{}, who.Fields...), "kind", string(kind), "reason", reason)...)
}

// failed sorts out a provider error and logs it.
func (s *Service) failed(ctx context.Context, who Caller, kind Kind, err error, usage Usage, elapsed int64) error {
	var noAnswer *NoAnswerError
	if errors.As(err, &noAnswer) {
		s.noAnswer(who, kind, noAnswer.StopReason, usage, elapsed)
		return ErrNoAnswer
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return ErrCancelled
	}
	status, cause := 0, causeNetwork
	var failure *ProviderError
	if errors.As(err, &failure) {
		status, cause = failure.Status, failure.Cause
	}
	s.logger.Warn(logProviderFailed, logKeyProvider, s.provider.Name(), "status", status, "cause", cause, logKeyDuration, elapsed)
	return ErrProviderUnavailable
}

func (s *Service) noAnswer(who Caller, kind Kind, stopReason string, usage Usage, elapsed int64) {
	fields := append(append([]any{}, who.Fields...), "kind", string(kind), logKeyProvider, s.provider.Name(), "stop_reason", stopReason,
		"input_tokens", usage.Input, "output_tokens", usage.Output, logKeyDuration, elapsed)
	s.logger.Info(logNoAnswer, fields...)
}
