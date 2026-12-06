package assist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// userAda is one person's key.
const userAda = "user:ada"

// spent is what the limiter has charged key today, and the instance.
func spent(s *Service, key string) (int, int) {
	s.limits.mu.Lock()
	defer s.limits.mu.Unlock()
	person := s.limits.people[key]
	if person == nil {
		return 0, s.limits.total
	}
	return person.tokens, s.limits.total
}

// Calls that are cancelled or time out are charged their estimate: asking and cancelling again and again ends in a
// refusal, as the budget says, not in free calls.
func TestCancelledCallsAreCharged(t *testing.T) {
	var served atomic.Int32
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		served.Add(1)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, messageJSON(okAnswer, endTurn))
	})
	// Each call reserves a token for every byte of its prompt and 4000 (low effort): over 12000 with 8000 bytes of input.
	h := newHarness(t, anthropicFor(fake, false), Limits{RatePerHour: 1000, TokensPerDay: 30000, TokensPerDayTotal: 1 << 30})
	refused := 0
	for i := 0; i < 40; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := h.service.Ask(ctx, Caller{Key: "user:mallory"}, Request{Kind: Explain, Input: strings.Repeat("x", 8000)})
		cancel()
		var refusal *Refusal
		if errors.As(err, &refusal) {
			if refusal.Reason != reasonBudget {
				t.Fatalf("refusal %+v", refusal)
			}
			refused++
		} else if !errors.Is(err, ErrCancelled) && !errors.Is(err, ErrProviderUnavailable) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	person, total := spent(h.service, "user:mallory")
	if refused == 0 || served.Load() > 5 || person < 30000 || total != person {
		t.Errorf("provider calls %d, refused %d, charged %d (instance %d)", served.Load(), refused, person, total)
	}
}

// A call that answers is charged what it used, not its estimate; a refusal is charged its usage too.
func TestCallsAreSettledFromTheirUsage(t *testing.T) {
	for name, stop := range map[string]string{"answer": endTurn, "refusal": "refusal"} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
				_, _ = io.WriteString(w, messageJSON(okAnswer, stop))
			})
			h := newHarness(t, anthropicFor(fake, false), Limits{})
			_, _ = h.ask(Explain, "x")
			// 100 input, 5 cache read, 20 output.
			if person, total := spent(h.service, userAda); person != 125 || total != 125 {
				t.Errorf("charged %d, instance %d", person, total)
			}
		})
	}
}

// With a refusal fallback, the usage of every attempt counts: the top level covers only the one that answered.
func TestUsageIterationsAreSummed(t *testing.T) {
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"{\"explanation\":\"ok\"}"}],"stop_reason":"end_turn",`+
			`"usage":{"input_tokens":100,"output_tokens":20,"iterations":[`+
			`{"input_tokens":300,"output_tokens":40,"cache_read_input_tokens":10},{"input_tokens":100,"output_tokens":20}]}}`)
	})
	h := newHarness(t, anthropicFor(fake, true), Limits{})
	if _, err := h.ask(Explain, "x"); err != nil {
		t.Fatal(err)
	}
	if person, _ := spent(h.service, userAda); person != 470 {
		t.Errorf("charged %d, want 410 input and 60 output", person)
	}
	if logs := h.logs.String(); !strings.Contains(logs, `"input_tokens":410`) || !strings.Contains(logs, `"output_tokens":60`) {
		t.Errorf("log %s", logs)
	}
}

// Concurrent calls see each other's reservations: the instance's cap cannot be overshot by asking many at once.
func TestReservationsHoldTheInstanceCap(t *testing.T) {
	release := make(chan struct{})
	var served atomic.Int32
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		served.Add(1)
		<-release
		_, _ = io.WriteString(w, messageJSON(okAnswer, endTurn))
	})
	provider := anthropicFor(fake, false)
	call, err := buildCall(Request{Kind: Explain, Input: "x"})
	if err != nil {
		t.Fatal(err)
	}
	// Room for three estimates at once, not four.
	h := newHarness(t, provider, Limits{RatePerHour: 100, TokensPerDay: 1 << 30, TokensPerDayTotal: 3*call.estimate(provider.MaxTokens()) - 1})
	done := make(chan error, 10)
	for i := 0; i < 10; i++ {
		go func() {
			_, err := h.service.Ask(context.Background(), Caller{Key: fmt.Sprintf("user:%d", i)}, Request{Kind: Explain, Input: "x"})
			done <- err
		}()
	}
	refused := 0
	timeout := time.After(time.Second)
waiting:
	for refused < 10 {
		select {
		case err := <-done:
			var refusal *Refusal
			if !errors.As(err, &refusal) {
				t.Fatalf("a call ended before any answer: %v", err)
			}
			refused++
		case <-timeout:
			break waiting
		}
	}
	close(release)
	// Three fit under the total at once, the rest are refused while they run.
	if served.Load() != 3 || refused != 7 {
		t.Errorf("served %d, refused %d", served.Load(), refused)
	}
}

// The people remembered never pass maxPeople while nobody has a call running, even when all asked within the hour.
func TestTheLimiterIsBounded(t *testing.T) {
	limiter := newLimiter(Limits{RatePerHour: 10, TokensPerDay: 1000, TokensPerDayTotal: 1 << 50})
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	for i := 0; i < maxPeople+100; i++ {
		if _, refusal := limiter.admit(fmt.Sprintf("addr:%d", i), 1, now.Add(time.Duration(i)*time.Millisecond)); refusal != nil {
			t.Fatalf("%d refused: %+v", i, refusal)
		}
	}
	if len(limiter.people) > maxPeople {
		t.Errorf("%d people remembered", len(limiter.people))
	}
	if _, ok := limiter.people["addr:0"]; ok {
		t.Error("the one who asked least recently was kept")
	}
}

// The reservation of a call that started yesterday does not lower today's totals when it settles.
func TestSettleAcrossMidnight(t *testing.T) {
	limiter := newLimiter(Limits{RatePerHour: 10, TokensPerDay: 100000, TokensPerDayTotal: 1 << 50})
	late := time.Date(2026, 12, 5, 23, 59, 59, 0, time.UTC)
	held, _ := limiter.admit(userAda, 5000, late)
	limiter.settle(held, 200, late.Add(2*time.Second))
	if person := limiter.people[userAda]; person.tokens != 200 || limiter.total != 200 {
		t.Errorf("person %d, instance %d", person.tokens, limiter.total)
	}
}

// countRedactions has the service count its calls to Redact.
func countRedactions(s *Service) *atomic.Int32 {
	var calls atomic.Int32
	s.redact = func(text string) (string, int) {
		calls.Add(1)
		return Redact(text)
	}
	return &calls
}

// A person over the rate is refused before anything is redacted: a flood of large requests costs the relay no
// redaction once the limit is reached.
func TestRefusedRequestsAreNotRedacted(t *testing.T) {
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		_, _ = io.WriteString(w, messageJSON(okAnswer, endTurn))
	})
	h := newHarness(t, anthropicFor(fake, false), Limits{RatePerHour: 2, TokensPerDay: 1 << 30, TokensPerDayTotal: 1 << 30})
	calls := countRedactions(h.service)
	for i := 0; i < 2; i++ {
		if _, err := h.ask(Explain, "password=hunter2xyz"); err != nil {
			t.Fatal(err)
		}
	}
	afterAllowed := calls.Load()
	for i := 0; i < 20; i++ {
		_, err := h.ask(Explain, strings.Repeat("token=a,", 1000))
		var refusal *Refusal
		if !errors.As(err, &refusal) || refusal.Code != CodeRateLimited {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if afterAllowed == 0 || calls.Load() != afterAllowed {
		t.Errorf("redactions: %d for the allowed requests, %d after the refused ones", afterAllowed, calls.Load())
	}
}

// With every redaction slot taken, a request is refused at once with a retry in a second, and costs nothing.
func TestBusyRedactionIsRefused(t *testing.T) {
	fake := newFakeAnthropic(t, func(_ int, w http.ResponseWriter, _ map[string]any) {
		_, _ = io.WriteString(w, messageJSON(okAnswer, endTurn))
	})
	h := newHarness(t, anthropicFor(fake, false), Limits{})
	calls := countRedactions(h.service)
	for i := 0; i < cap(h.service.redacting); i++ {
		h.service.redacting <- struct{}{}
	}
	_, err := h.ask(Explain, "ls -la")
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Code != CodeBusy || refusal.Reason != reasonBusy || refusal.RetryAfter != time.Second {
		t.Fatalf("with every slot taken: %v", err)
	}
	if person, _ := spent(h.service, userAda); person != 0 || calls.Load() != 0 {
		t.Errorf("a busy refusal charged %d tokens and ran %d redactions", person, calls.Load())
	}
	<-h.service.redacting
	if _, err := h.ask(Explain, "ls -la"); err != nil {
		t.Fatalf("with a slot free: %v", err)
	}
	if len(h.service.redacting) != cap(h.service.redacting)-1 {
		t.Errorf("the slot was not given back: %d of %d taken", len(h.service.redacting), cap(h.service.redacting))
	}
}
