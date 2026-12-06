package assist

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A redirect from the configured URL is not followed: the key and the terminal text never reach another host.
func TestProvidersFollowNoRedirect(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var reached atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached.Add(1)
			_, _ = io.WriteString(w, messageJSON(okAnswer, endTurn))
		}))
		gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// localhost, not 127.0.0.1: another host as far as the client is concerned.
			http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+r.URL.Path, status)
		}))
		for name, provider := range map[string]Provider{
			"anthropic": NewAnthropic(AnthropicOptions{URL: gateway.URL, Key: "sk-real-key-stays", Model: "m", Effort: "low"}),
			"openai":    NewOpenAI(OpenAIOptions{URL: gateway.URL + "/v1", Key: "sk-real-key-stays", Model: "m"}),
		} {
			h := newHarness(t, provider, Limits{})
			if _, err := h.ask(Explain, "SECRET TERMINAL TEXT"); !errors.Is(err, ErrProviderUnavailable) {
				t.Errorf("%s %d: %v", name, status, err)
			}
			if !strings.Contains(h.logs.String(), fmt.Sprintf(`"status":%d`, status)) || strings.Contains(h.logs.String(), "sk-real") {
				t.Errorf("%s %d: log %s", name, status, h.logs.String())
			}
		}
		if reached.Load() != 0 {
			t.Errorf("%d: the other host was asked %d times", status, reached.Load())
		}
		gateway.Close()
		other.Close()
	}
}

// A Retry-After the call's deadline has room for is waited for; a longer one ends the call at once, without a retry.
func TestRetryAfterIsHonoured(t *testing.T) {
	for name, c := range map[string]struct {
		header string
		calls  int32
	}{"room for it": {"1", 2}, "longer than the timeout": {"30", 1}} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAnthropic(t, func(n int, w http.ResponseWriter, _ map[string]any) {
				if n == 1 {
					w.Header().Set("Retry-After", c.header)
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_, _ = io.WriteString(w, messageJSON(okAnswer, endTurn))
			})
			h := newHarness(t, anthropicFor(fake, false), Limits{})
			started := time.Now()
			_, err := h.ask(Explain, "x")
			if fake.calls.Load() != c.calls || time.Since(started) > 3*time.Second {
				t.Errorf("%d calls in %v: %v", fake.calls.Load(), time.Since(started), err)
			}
			if c.calls == 2 && (err != nil || time.Since(started) < time.Second) {
				t.Errorf("retried after %v: %v", time.Since(started), err)
			}
		})
	}
}

func TestMaxTokensFollowsEffort(t *testing.T) {
	for effort, want := range map[string]int{"low": 4000, "medium": 8000, "high": 16000, "max": 16000, "": anthropicMaxTokensDefault} {
		if got := NewAnthropic(AnthropicOptions{URL: "http://127.0.0.1:1", Effort: effort}).MaxTokens(); got != want {
			t.Errorf("%q: %d", effort, got)
		}
	}
}
