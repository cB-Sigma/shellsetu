package assist

import (
	"context"
	"net/http"
	"strings"
)

// The Anthropic Messages API, as this provider calls it.
const (
	anthropicVersion  = "2026-10-21"
	anthropicFallback = "server-side-fallback-2026-07-01"
)

// anthropicMaxTokens bounds one answer by AI_EFFORT: thinking is always on and counts against it, and a higher
// effort thinks more. The answers are short (a paragraph, or three one-line commands), so these leave the room to
// think; 16000 is the most a call without streaming should ask for.
var anthropicMaxTokens = map[string]int{"low": 4000, "medium": 8000, "high": 16000, "xhigh": 16000, "max": 16000}

// anthropicMaxTokensDefault is for an effort the table does not name (the API's own default).
const anthropicMaxTokensDefault = 8000

// AnthropicOptions configure the anthropic provider.
type AnthropicOptions struct {
	// URL is the API's base URL (https://api.anthropic.com, or a gateway's).
	URL    string
	Key    string
	Model  string
	Effort string
	// InferenceGeo, when set, is where inference runs.
	InferenceGeo string
	// RefusalFallback asks the API to serve a request its classifier declined with its fallback model.
	RefusalFallback bool
	// Client is the HTTP client; nil is one that follows no redirect (the call's context bounds it).
	Client *http.Client
}

// Anthropic calls the Messages API with plain net/http: a fixed system prompt (cacheable), one user turn, a JSON
// schema for the answer (structured outputs), a low effort, and no temperature or prefill (both are refused by
// current models). A refusal or a cut-off answer is a NoAnswerError.
type Anthropic struct {
	o AnthropicOptions
}

// NewAnthropic builds the provider.
func NewAnthropic(o AnthropicOptions) *Anthropic {
	if o.Client == nil {
		o.Client = newClient()
	}
	o.URL = strings.TrimRight(o.URL, "/")
	return &Anthropic{o: o}
}

// MaxTokens implements Provider.
func (a *Anthropic) MaxTokens() int {
	if tokens, ok := anthropicMaxTokens[a.o.Effort]; ok {
		return tokens
	}
	return anthropicMaxTokensDefault
}

// Name implements Provider.
func (a *Anthropic) Name() string { return "anthropic" }

// Model implements Provider.
func (a *Anthropic) Model() string { return a.o.Model }

type anthropicRequest struct {
	Model        string             `json:"model"`
	MaxTokens    int                `json:"max_tokens"`
	System       []anthropicBlock   `json:"system"`
	Messages     []anthropicMessage `json:"messages"`
	OutputConfig anthropicOutput    `json:"output_config"`
	InferenceGeo string             `json:"inference_geo,omitempty"`
	Fallbacks    string             `json:"fallbacks,omitempty"`
}

type anthropicBlock struct {
	Type         string            `json:"type"`
	Text         string            `json:"text"`
	CacheControl map[string]string `json:"cache_control,omitempty"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicOutput struct {
	Effort string          `json:"effort,omitempty"`
	Format anthropicFormat `json:"format"`
}

type anthropicFormat struct {
	Type   string         `json:"type"`
	Schema map[string]any `json:"schema"`
}

type anthropicResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string         `json:"stop_reason"`
	Usage      anthropicUsage `json:"usage"`
}

type anthropicUsage struct {
	InputTokens              int              `json:"input_tokens"`
	OutputTokens             int              `json:"output_tokens"`
	CacheCreationInputTokens int              `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int              `json:"cache_read_input_tokens"`
	Iterations               []anthropicUsage `json:"iterations"`
}

// usage counts every attempt: with a fallback, the top level covers only the one that answered.
func (u anthropicUsage) usage() Usage {
	if len(u.Iterations) > 0 {
		var sum Usage
		for _, iteration := range u.Iterations {
			part := iteration.usage()
			sum.Input += part.Input
			sum.Output += part.Output
		}
		return sum
	}
	return Usage{Input: u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens, Output: u.OutputTokens}
}

// Ask implements Provider.
func (a *Anthropic) Ask(ctx context.Context, call Call) (Reply, error) {
	body := anthropicRequest{
		Model:     a.o.Model,
		MaxTokens: a.MaxTokens(),
		// The system prompt is the same for every call: the cache mark lets the API reuse it (a prompt shorter than
		// the minimum cacheable length is simply not cached).
		System:       []anthropicBlock{{Type: "text", Text: call.System, CacheControl: map[string]string{"type": "ephemeral"}}},
		Messages:     []anthropicMessage{{Role: "user", Content: call.User}},
		OutputConfig: anthropicOutput{Effort: a.o.Effort, Format: anthropicFormat{Type: "json_schema", Schema: call.Schema}},
		InferenceGeo: a.o.InferenceGeo,
	}
	header := http.Header{}
	header.Set("x-api-key", a.o.Key)
	header.Set("anthropic-version", anthropicVersion)
	if a.o.RefusalFallback {
		body.Fallbacks = "default"
		header.Set("anthropic-beta", anthropicFallback)
	}
	var answer anthropicResponse
	if err := postJSON(ctx, a.o.Client, a.o.URL+"/v1/messages", header, body, &answer); err != nil {
		return Reply{}, err
	}
	reply := Reply{Usage: answer.Usage.usage(), StopReason: answer.StopReason}
	// The stop reason first: on a refusal the content may be empty or a partial that does not fit the schema.
	if answer.StopReason != "end_turn" {
		return reply, &NoAnswerError{StopReason: stopReason(answer.StopReason)}
	}
	var text strings.Builder
	for _, block := range answer.Content {
		if block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	reply.Text = text.String()
	return reply, nil
}

// stopNone is the log's stop_reason for an answer that gave none.
const stopNone = "none"

// stopReason keeps the log's stop_reason to known words: anything else the API might send is "other".
func stopReason(reason string) string {
	switch reason {
	case "refusal", "max_tokens", "pause_turn", "tool_use", "stop_sequence", "model_context_window_exceeded", "length", "content_filter":
		return reason
	case "":
		return stopNone
	}
	return "other"
}
