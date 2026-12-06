package assist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Provider is an AI model the relay asks: one stateless call, without tools.
type Provider interface {
	// Name is the provider's kind as the log names it: "anthropic" or "openai".
	Name() string
	// Model is the model asked.
	Model() string
	// MaxTokens is the most a call may answer, in tokens (thinking included): part of what a call reserves.
	MaxTokens() int
	// Ask sends one call. The Reply carries the usage even when the error is a *NoAnswerError.
	Ask(ctx context.Context, call Call) (Reply, error)
}

// Call is one request to a provider: a fixed system prompt, the user turn, and the JSON schema the answer must fit.
type Call struct {
	Kind   Kind
	System string
	User   string
	Schema map[string]any
}

// estimate is what a call may use at most: its prompt at one token a byte, which no tokenizer exceeds for text
// (the schema, which goes with it, is small), and the most it may answer.
func (c Call) estimate(maxTokens int) int {
	return len(c.System) + len(c.User) + maxTokens
}

// Reply is a provider's answer: the text that should be JSON of the schema, and what it cost.
type Reply struct {
	Text       string
	Usage      Usage
	StopReason string
}

// Usage is the tokens one call used.
type Usage struct {
	Input  int
	Output int
}

func (u Usage) total() int { return u.Input + u.Output }

// The causes of a ProviderError that are no HTTP status: the request did not get through, or the answer was not
// one.
const (
	causeNetwork   = "network"
	causeMalformed = "malformed"
)

// ProviderError is a provider that failed: Status is its HTTP status (0 when it never answered); Cause is one of
// "status", "timeout", "network", "malformed". It never holds anything the provider said: an error body can repeat
// the prompt.
type ProviderError struct {
	Status int
	Cause  string
	// detail is the start of a 400's body, in lower case, only for about: never logged, never in Error.
	detail string
}

// about reports whether a 400's body mentions any of words (lower case): which part of the request was refused.
func (e *ProviderError) about(words ...string) bool {
	for _, word := range words {
		if strings.Contains(e.detail, word) {
			return true
		}
	}
	return false
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("AI provider failed: %s (status %d)", e.Cause, e.Status)
}

// NoAnswerError is a provider that answered without a usable answer: StopReason says why ("refusal", "max_tokens",
// "content_filter", "malformed").
type NoAnswerError struct {
	StopReason string
}

func (e *NoAnswerError) Error() string { return "AI provider gave no answer: " + e.StopReason }

// maxReply bounds what is read of a provider's answer.
const maxReply = 1 << 20

// maxErrorDetail bounds what is kept of a 400's body, to see what it is about (ProviderError.about).
const maxErrorDetail = 4096

// newClient is the providers' HTTP client: it follows no redirect, so the key and the terminal text go to the
// configured URL only. A redirect is answered as it is, a 3xx, which fails the call (Go strips Authorization on a
// redirect to another host, but not x-api-key, and a 307 or 308 sends the body again).
func newClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// retryPause is how long to wait before the one retry, unless the provider says how long (Retry-After): that is
// waited for as long as the call's deadline leaves time for the retry, and otherwise there is no retry.
const retryPause = 500 * time.Millisecond

// postJSON POSTs body to address and decodes a 2xx answer into out. A 408, 409, 429, 5xx or a network error is
// tried once more while ctx leaves time for it; both tries count against ctx's deadline (AI_TIMEOUT_S).
func postJSON(ctx context.Context, client *http.Client, address string, header http.Header, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return &ProviderError{Cause: causeMalformed}
	}
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		var pause time.Duration
		pause, last = postOnce(ctx, client, address, header, payload, out)
		if last == nil || pause < 0 || ctx.Err() != nil {
			break
		}
		if !roomToRetry(ctx, pause) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return &ProviderError{Cause: "timeout"}
		}
		return ctx.Err()
	}
	return last
}

// roomToRetry: whether ctx's deadline leaves time to wait pause and try again (a second at least). Without a
// deadline, only a short pause is waited for.
func roomToRetry(ctx context.Context, pause time.Duration) bool {
	deadline, ok := ctx.Deadline()
	if !ok {
		return pause <= 2*time.Second
	}
	return time.Until(deadline) >= pause+time.Second
}

// postOnce makes one try. The pause it returns is how long to wait before trying again; negative: don't.
func postOnce(ctx context.Context, client *http.Client, address string, header http.Header, payload []byte, out any) (time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(payload))
	if err != nil {
		return -1, &ProviderError{Cause: causeNetwork}
	}
	for key, values := range header {
		request.Header[key] = values
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		// The error text may hold the URL, never the key or the body; only the cause is kept.
		return retryPause, &ProviderError{Cause: causeNetwork}
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxReply))
	if err != nil {
		return retryPause, &ProviderError{Status: response.StatusCode, Cause: causeNetwork}
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		failure := &ProviderError{Status: response.StatusCode, Cause: "status"}
		if response.StatusCode == http.StatusBadRequest {
			failure.detail = strings.ToLower(string(data[:min(len(data), maxErrorDetail)]))
		}
		return retryAfter(response), failure
	}
	if err := json.Unmarshal(data, out); err != nil {
		return -1, &ProviderError{Status: response.StatusCode, Cause: causeMalformed}
	}
	return -1, nil
}

// retryAfter: whether a failed answer is worth one more try, and after how long.
func retryAfter(response *http.Response) time.Duration {
	switch response.StatusCode {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests, 529:
	default:
		if response.StatusCode < 500 {
			return -1
		}
	}
	if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds >= 0 {
		// Capped only so that a huge value cannot overflow; postJSON drops a retry the deadline has no room for.
		return time.Duration(min(seconds, 3600)) * time.Second
	}
	return retryPause
}
