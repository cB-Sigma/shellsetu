package relayclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fastBackoff makes the backoff's waits short for a test.
func fastBackoff(t *testing.T) {
	base, limit := backoffBase, backoffCap
	backoffBase, backoffCap = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { backoffBase, backoffCap = base, limit })
}

// answering is a relay that answers status with code (and retryAfter, when set) the first times times, then its
// config.
func answering(t *testing.T, status int, code, retryAfter string, times int) (*Client, func() []time.Time) {
	t.Helper()
	var mu sync.Mutex
	var seen []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		seen = append(seen, time.Now())
		count := len(seen)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if count <= times {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"success":false,"code":"` + code + `","message":"too many"}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"signIn":{"state":"off"}}`))
	}))
	t.Cleanup(server.Close)
	address, _ := url.Parse(server.URL)
	return &Client{Server: address, HTTP: server.Client()}, func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Time{}, seen...)
	}
}

// §3.4: a 429 and a 503 relay_busy are asked again after a wait that grows (capped, with jitter), at most three
// times; then the refusal is the answer. Other refusals, a 503 misconfigured among them, are answered at once.
func TestA429OrABusyRelayIsAskedAgainWithBackoff(t *testing.T) {
	fastBackoff(t)
	for _, refusal := range []struct {
		status int
		code   string
	}{{http.StatusTooManyRequests, "agent_limit"}, {http.StatusServiceUnavailable, codeRelayBusy}} {
		client, seen := answering(t, refusal.status, refusal.code, "", 2)
		if _, err := client.Config(context.Background()); err != nil {
			t.Errorf("%d twice, then an answer: %v", refusal.status, err)
		}
		times := seen()
		if len(times) != 3 || times[1].Sub(times[0]) < backoffBase || times[2].Sub(times[1]) < 2*backoffBase {
			t.Errorf("%d: asked at %v", refusal.status, times)
		}
	}
	client, seen := answering(t, http.StatusTooManyRequests, "agent_limit", "", 100)
	var refused *RelayError
	if _, err := client.Config(context.Background()); err == nil || !errors.As(err, &refused) || refused.Code != "agent_limit" || len(seen()) != 4 {
		t.Errorf("always 429: %v after %d requests", err, len(seen()))
	}
	for _, refusal := range []struct {
		status int
		code   string
	}{{http.StatusForbidden, "agent_target_not_allowed"}, {http.StatusServiceUnavailable, "misconfigured"}, {http.StatusServiceUnavailable, "access_unavailable"}} {
		client, seen = answering(t, refusal.status, refusal.code, "", 100)
		if _, err := client.Config(context.Background()); err == nil || len(seen()) != 1 {
			t.Errorf("%d %s was asked again: %d requests", refusal.status, refusal.code, len(seen()))
		}
	}
}

// A short Retry-After is honoured; one longer than the cap (an agent's limits ask for 60 s) is answered at once, with
// when to try again; and a wait never outlasts the caller's deadline.
func TestRetryAfterIsHonouredWithinTheCapAndTheDeadline(t *testing.T) {
	fastBackoff(t)
	backoffCap = 2 * time.Second
	client, seen := answering(t, http.StatusTooManyRequests, "agent_limit", "1", 1)
	if _, err := client.Config(context.Background()); err != nil {
		t.Fatal(err)
	}
	if times := seen(); len(times) != 2 || times[1].Sub(times[0]) < time.Second {
		t.Errorf("Retry-After 1 not honoured: %v", times)
	}
	client, seen = answering(t, http.StatusTooManyRequests, "agent_limit", "60", 100)
	started := time.Now()
	if _, err := client.Config(context.Background()); err == nil || !strings.Contains(err.Error(), "try again in 60 s") || len(seen()) != 1 || time.Since(started) > time.Second {
		t.Errorf("Retry-After 60: %v after %v, %d requests", err, time.Since(started), len(seen()))
	}
	client, seen = answering(t, http.StatusServiceUnavailable, codeRelayBusy, "2", 100)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started = time.Now()
	if _, err := client.Config(ctx); err == nil || time.Since(started) > time.Second || len(seen()) != 1 {
		t.Errorf("a wait past the deadline: %v after %v, %d requests", err, time.Since(started), len(seen()))
	}
}

// A Retry-After too large for a time.Duration is still "longer than the cap": answered at once, not retried.
func TestAHugeRetryAfterIsNotRetried(t *testing.T) {
	fastBackoff(t)
	for _, huge := range []string{"9223372036854775807", "9300000000"} {
		client, seen := answering(t, http.StatusTooManyRequests, "agent_limit", huge, 100)
		if _, err := client.Config(context.Background()); err == nil || len(seen()) != 1 {
			t.Errorf("Retry-After %s: %v, %d requests", huge, err, len(seen()))
		}
	}
}
