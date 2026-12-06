package assist

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// openAIMaxTokens bounds one answer.
const openAIMaxTokens = 2000

// jsonOnly is added to the system prompt for an endpoint that does not take a JSON schema.
const jsonOnly = "\n\nReply with one JSON object and nothing else, no code fence, that matches this JSON schema: "

// OpenAIOptions configure the openai provider.
type OpenAIOptions struct {
	// URL is the base URL that /chat/completions is added to (https://api.openai.com/v1, http://ollama:11434/v1).
	URL string
	// Key is sent as a bearer token when set (Ollama needs none).
	Key    string
	Model  string
	Client *http.Client
}

// OpenAI calls any OpenAI-compatible chat completions endpoint (OpenAI, vLLM, LiteLLM, Ollama) with plain net/http.
// It asks for the answer as JSON of the schema (response_format); when an endpoint answers that request with a 400
// that names response_format or json_schema, that one request is asked again with an instruction to reply with JSON
// only (nothing is remembered: any other 400, a context-length error say, is a failure as it is). Either way the
// answer is parsed strictly.
//
// The answer's length is bounded by max_completion_tokens, which OpenAI wants (its reasoning models refuse
// max_tokens) and vLLM prefers; every other endpoint also gets max_tokens, the only one Ollama reads.
type OpenAI struct {
	o OpenAIOptions
	// legacyMaxTokens: the endpoint is not OpenAI's own, so max_tokens is sent too.
	legacyMaxTokens bool
}

// NewOpenAI builds the provider.
func NewOpenAI(o OpenAIOptions) *OpenAI {
	if o.Client == nil {
		o.Client = newClient()
	}
	o.URL = strings.TrimRight(o.URL, "/")
	return &OpenAI{o: o, legacyMaxTokens: !openAIOwnHost(o.URL)}
}

// openAIOwnHost: the URL is OpenAI's API or an Azure resource (Azure OpenAI, Azure AI Foundry, Azure AI Services),
// which refuse max_tokens for reasoning models.
func openAIOwnHost(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "api.openai.com" {
		return true
	}
	for _, suffix := range []string{".openai.azure.com", ".services.ai.azure.com", ".cognitiveservices.azure.com"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// MaxTokens implements Provider.
func (p *OpenAI) MaxTokens() int { return openAIMaxTokens }

// Name implements Provider.
func (p *OpenAI) Name() string { return "openai" }

// Model implements Provider.
func (p *OpenAI) Model() string { return p.o.Model }

type openAIRequest struct {
	Model          string          `json:"model"`
	Messages       []openAIMessage `json:"messages"`
	ResponseFormat *openAIFormat   `json:"response_format,omitempty"`
	// MaxCompletionTokens bounds the answer, reasoning included; MaxTokens is the older name, sent too where the
	// endpoint may know only that one (OpenAI type comment).
	MaxCompletionTokens int `json:"max_completion_tokens"`
	MaxTokens           int `json:"max_tokens,omitempty"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIFormat struct {
	Type       string       `json:"type"`
	JSONSchema openAISchema `json:"json_schema"`
}

type openAISchema struct {
	Name   string         `json:"name"`
	Strict bool           `json:"strict"`
	Schema map[string]any `json:"schema"`
}

type openAIResponse struct {
	Choices []struct {
		Message struct {
			Content *string `json:"content"`
			Refusal *string `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Ask implements Provider.
func (p *OpenAI) Ask(ctx context.Context, call Call) (Reply, error) {
	reply, err := p.ask(ctx, call, true)
	var failure *ProviderError
	if errors.As(err, &failure) && failure.Status == http.StatusBadRequest && failure.about("response_format", "json_schema") {
		return p.ask(ctx, call, false)
	}
	return reply, err
}

func (p *OpenAI) ask(ctx context.Context, call Call, schema bool) (Reply, error) {
	system := call.System
	body := openAIRequest{Model: p.o.Model, MaxCompletionTokens: openAIMaxTokens}
	if p.legacyMaxTokens {
		body.MaxTokens = openAIMaxTokens
	}
	if schema {
		body.ResponseFormat = &openAIFormat{Type: "json_schema", JSONSchema: openAISchema{Name: "answer", Strict: true, Schema: call.Schema}}
	} else {
		system += jsonOnly + schemaText(call.Schema)
	}
	body.Messages = []openAIMessage{{Role: "system", Content: system}, {Role: "user", Content: call.User}}
	header := http.Header{}
	if p.o.Key != "" {
		header.Set("Authorization", "Bearer "+p.o.Key)
	}
	var answer openAIResponse
	if err := postJSON(ctx, p.o.Client, p.o.URL+"/chat/completions", header, body, &answer); err != nil {
		return Reply{}, err
	}
	reply := Reply{Usage: Usage{Input: answer.Usage.PromptTokens, Output: answer.Usage.CompletionTokens}}
	if len(answer.Choices) == 0 {
		return reply, &NoAnswerError{StopReason: stopNone}
	}
	choice := answer.Choices[0]
	reply.StopReason = choice.FinishReason
	switch {
	case choice.Message.Refusal != nil && *choice.Message.Refusal != "":
		return reply, &NoAnswerError{StopReason: "refusal"}
	case choice.FinishReason != "stop":
		return reply, &NoAnswerError{StopReason: stopReason(choice.FinishReason)}
	case choice.Message.Content == nil:
		return reply, &NoAnswerError{StopReason: stopNone}
	}
	reply.Text = stripFence(*choice.Message.Content)
	return reply, nil
}

// stripFence takes the JSON out of a ```json fence, which a model asked for JSON only sometimes writes anyway.
func stripFence(text string) string {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "```") || !strings.HasSuffix(trimmed, "```") || len(trimmed) < 6 {
		return text
	}
	inner := strings.TrimSuffix(trimmed[3:], "```")
	if newline := strings.IndexByte(inner, '\n'); newline >= 0 && !strings.ContainsAny(inner[:newline], "{[") {
		inner = inner[newline+1:]
	}
	return inner
}
