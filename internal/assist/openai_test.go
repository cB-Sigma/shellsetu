package assist

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Keys of an OpenAI-compatible request the tests read.
const (
	responseFormat = "response_format"
	contentKey     = "content"
)

func chatJSON(content, finish string, refusal *string) string {
	message := map[string]any{"role": "assistant", contentKey: content}
	if refusal != nil {
		message["refusal"] = *refusal
		message[contentKey] = nil
	}
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": 80, "completion_tokens": 30},
	})
	return string(data)
}

func openAIFor(f *fakeAnthropic, key string) *OpenAI {
	return NewOpenAI(OpenAIOptions{URL: f.server.URL + "/v1/", Key: key, Model: "llama3.3"})
}

func TestOpenAIWithASchema(t *testing.T) {
	var path string
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		_, _ = io.WriteString(w, chatJSON(commandsJSON("ls -la"), "stop", nil))
	})
	fake.server.Config.Handler = recordPath(&path, fake.server.Config.Handler)
	h := newHarness(t, openAIFor(fake, ""), Limits{})
	answer, err := h.ask(Command, "list files")
	if err != nil || len(answer.Suggestions) != 1 {
		t.Fatalf("%+v %v", answer, err)
	}
	if path != "/v1/chat/completions" {
		t.Errorf("path %q", path)
	}
	body := fake.request(0)
	format := body[responseFormat].(map[string]any)
	if format["type"] != "json_schema" || body["model"] != "llama3.3" {
		t.Errorf("body %v", body)
	}
	messages := body["messages"].([]any)
	if len(messages) != 2 || messages[0].(map[string]any)["role"] != "system" {
		t.Errorf("messages %v", messages)
	}
	if fake.headers[0].Get("Authorization") != "" {
		t.Error("an Authorization header without a key")
	}
	if !strings.Contains(h.logs.String(), `"provider":"openai"`) || !strings.Contains(h.logs.String(), `"input_tokens":80`) {
		t.Errorf("log %s", h.logs.String())
	}
}

func recordPath(path *string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*path = r.URL.Path
		next.ServeHTTP(w, r)
	})
}

func TestOpenAIFallsBackToJSONOnly(t *testing.T) {
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, body map[string]any) {
		if _, ok := body[responseFormat]; ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"Invalid parameter: 'response_format' of type 'json_schema' is not supported with this model."}}`)
			return
		}
		_, _ = io.WriteString(w, chatJSON("```json\n"+`{"explanation":"It lists files."}`+"\n```", "stop", nil))
	})
	provider := openAIFor(fake, "sk-local-not-real")
	h := newHarness(t, provider, Limits{})
	for i := 0; i < 2; i++ {
		answer, err := h.ask(Explain, "ls")
		if err != nil || answer.Explanation != "It lists files." {
			t.Fatalf("%+v %v", answer, err)
		}
	}
	// Each request tries the schema first: nothing is remembered between requests. 4 calls for 2 answers.
	if fake.calls.Load() != 4 {
		t.Errorf("%d calls", fake.calls.Load())
	}
	if _, ok := fake.request(2)[responseFormat]; !ok {
		t.Error("the second request did not try the schema again")
	}
	system := fake.request(1)["messages"].([]any)[0].(map[string]any)[contentKey].(string)
	if !strings.Contains(system, "Reply with one JSON object") {
		t.Errorf("system %q", system)
	}
	if fake.headers[0].Get("Authorization") != "Bearer sk-local-not-real" {
		t.Errorf("headers %v", fake.headers[0])
	}
}

// A 400 about something else (a context-length error, a bad model name) is a failure as it is: no second try
// without the schema, and the next request asks with the schema.
func TestOpenAIOtherBadRequestKeepsTheSchema(t *testing.T) {
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"This model's maximum context length is 8192 tokens."}}`)
	})
	h := newHarness(t, openAIFor(fake, ""), Limits{})
	for i := 0; i < 2; i++ {
		if _, err := h.ask(Explain, "ls"); !errors.Is(err, ErrProviderUnavailable) {
			t.Fatalf("err %v", err)
		}
	}
	if fake.calls.Load() != 2 {
		t.Errorf("%d calls", fake.calls.Load())
	}
	for i := 0; i < 2; i++ {
		if _, ok := fake.request(i)[responseFormat]; !ok {
			t.Errorf("request %d without the schema", i)
		}
	}
	if strings.Contains(h.logs.String(), "maximum context") {
		t.Errorf("the provider's error reached the log: %s", h.logs.String())
	}
}

// max_completion_tokens always (OpenAI's reasoning models refuse max_tokens); max_tokens too everywhere else, since
// Ollama reads only that one.
func TestOpenAITokenLimitFields(t *testing.T) {
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		_, _ = io.WriteString(w, chatJSON(okAnswer, "stop", nil))
	})
	h := newHarness(t, openAIFor(fake, ""), Limits{})
	if _, err := h.ask(Explain, "ls"); err != nil {
		t.Fatal(err)
	}
	body := fake.request(0)
	if body["max_completion_tokens"] != float64(openAIMaxTokens) || body["max_tokens"] != float64(openAIMaxTokens) {
		t.Errorf("a local endpoint: %v %v", body["max_completion_tokens"], body["max_tokens"])
	}
	// Built only, never asked: no test reaches a real provider.
	for address, legacy := range map[string]bool{
		"https://api.openai.com/v1": false, "https://acme.openai.azure.com/openai/v1": false, "https://acme.services.ai.azure.com/models": false,
		"https://acme.cognitiveservices.azure.com/openai/v1": false, "http://ollama:11434/v1": true, "https://llm.internal/v1": true,
	} {
		if got := NewOpenAI(OpenAIOptions{URL: address, Model: "m"}).legacyMaxTokens; got != legacy {
			t.Errorf("%s: max_tokens sent %v", address, got)
		}
	}
}

func TestOpenAINoAnswer(t *testing.T) {
	refused := "I can't help with that"
	for name, body := range map[string]string{
		"refusal": chatJSON("", "stop", &refused),
		"length":  chatJSON(`{"explanation":"cut`, "length", nil),
		"filter":  chatJSON("", "content_filter", nil),
		"empty":   `{"choices":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) { _, _ = io.WriteString(w, body) })
			h := newHarness(t, openAIFor(fake, ""), Limits{})
			if _, err := h.ask(Explain, "x"); !errors.Is(err, ErrNoAnswer) {
				t.Errorf("err %v", err)
			}
		})
	}
}

func TestStripFence(t *testing.T) {
	for in, want := range map[string]string{"```json\n{}\n```": "{}\n", "```{}```": "{}", "{}": "{}", "``": "``"} {
		if got := stripFence(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
