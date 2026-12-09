package mcphttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestARelayThatCannotBeReadIs503NotAnInvalidToken(t *testing.T) {
	w := newWorld(t, nil)
	w.relay.failing.Store(true)
	good := w.relay.token(t, w.resource, "deploy", nil, nil)
	response := w.post(t, "/mcp", good, nil)
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "5" ||
		strings.Contains(response.Header.Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("%d %q", response.StatusCode, response.Header.Get("WWW-Authenticate"))
	}
	if !strings.Contains(w.logged(), `msg="the relay's keys cannot be read"`) {
		t.Errorf("log: %s", w.logged())
	}
	// While it backs off it is not asked again, and still 503.
	if response := w.post(t, "/mcp", good, nil); response.StatusCode != http.StatusServiceUnavailable || w.relay.fetches.Load() != 1 {
		t.Errorf("backing off: %d, %d fetches", response.StatusCode, w.relay.fetches.Load())
	}
	// A failure arms no 30 s wait: once the relay answers, the next request after the short backoff fetches the keys.
	w.relay.failing.Store(false)
	w.clock.advance(failureBackoff + time.Second)
	if response := w.post(t, "/mcp", good, nil); response.StatusCode != http.StatusOK {
		t.Errorf("after the relay came back: %d", response.StatusCode)
	}
}

func TestKeysHeldWorkUntilTheirAgeThenFailClosed(t *testing.T) {
	w := newWorld(t, nil)
	long := map[string]any{"exp": time.Now().Add(time.Hour).Unix()}
	good := w.relay.token(t, w.resource, "deploy", long, nil)
	if response := w.post(t, "/mcp", good, nil); response.StatusCode != http.StatusOK {
		t.Fatalf("%d", response.StatusCode)
	}
	w.relay.failing.Store(true)
	// Within their age the keys held keep working while the relay is down.
	w.clock.advance(keyMaxAge - time.Minute)
	if response := w.post(t, "/mcp", w.relay.token(t, w.resource, "deploy", map[string]any{"jti": "deploy-2", "exp": long["exp"]}, nil), nil); response.StatusCode != http.StatusOK {
		t.Errorf("a fresh held key while the relay is down: %d", response.StatusCode)
	}
	// Past it, they are fetched again, which fails, and the key is no longer used: 503, never the stale key.
	w.clock.advance(2 * time.Minute)
	response := w.post(t, "/mcp", w.relay.token(t, w.resource, "deploy", map[string]any{"jti": "deploy-3", "exp": long["exp"]}, nil), nil)
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") == "" {
		t.Errorf("a stale key while the relay is down: %d", response.StatusCode)
	}
	if w.relay.fetches.Load() != 2 {
		t.Errorf("%d fetches", w.relay.fetches.Load())
	}
}

func TestKeyFetchesFollowNoRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"keys":[]}`)) }))
	t.Cleanup(target.Close)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL+req.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirecting.Close)
	k := &keySet{relay: redirecting.URL, issuer: testIssuer, client: http.DefaultClient, now: time.Now}
	var out map[string]any
	if err := k.get(context.Background(), redirecting.URL+relayJWKSPath, &out); err == nil {
		t.Error("a redirect was followed")
	}
}

func TestAKeyTheRelayDroppedStopsBeingTrusted(t *testing.T) {
	w := newWorld(t, nil)
	long := map[string]any{"exp": time.Now().Add(time.Hour).Unix()}
	old := w.relay.token(t, w.resource, "deploy", long, nil)
	if response := w.post(t, "/mcp", old, nil); response.StatusCode != http.StatusOK {
		t.Fatalf("%d", response.StatusCode)
	}
	// The relay rotates its key; once the keys held are older than keyMaxAge they are read again.
	w.relay.mu.Lock()
	w.relay.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.relay.kid = "relay-key-2"
	w.relay.mu.Unlock()
	w.clock.advance(keyMaxAge + time.Minute)
	if response := w.post(t, "/mcp", old, nil); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("the dropped key: %d", response.StatusCode)
	}
	if response := w.post(t, "/mcp", w.relay.token(t, w.resource, "deploy", long, nil), nil); response.StatusCode != http.StatusOK {
		t.Errorf("the new key: %d", response.StatusCode)
	}
}

func TestAFloodOfUnknownKeysFetchesOnceAndNeverHoldsUpAKnownOne(t *testing.T) {
	relay := newFakeRelay(t)
	w := newWorldWith(t, relay, nil)
	good := relay.token(t, w.resource, "deploy", nil, nil)
	if response := w.post(t, "/mcp", good, nil); response.StatusCode != http.StatusOK {
		t.Fatalf("%d", response.StatusCode)
	}
	w.clock.advance(keyRefreshEvery + time.Second)
	relay.jwksGate = make(chan struct{})
	forged := relay.token(t, w.resource, "deploy", nil, map[string]string{"kid": "forged"})
	var flood sync.WaitGroup
	for range 20 {
		flood.Go(func() { w.post(t, "/mcp", forged, nil) })
	}
	// The one fetch the flood started is held; a token of a key held is verified meanwhile.
	done := make(chan int, 1)
	go func() { done <- w.post(t, "/mcp", good, nil).StatusCode }()
	select {
	case status := <-done:
		if status != http.StatusOK {
			t.Errorf("a known key during the flood: %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Error("a known key waited for the flood's fetch")
	}
	close(relay.jwksGate)
	flood.Wait()
	if fetched := relay.fetches.Load(); fetched != 2 {
		t.Errorf("the flood fetched %d times", fetched-1)
	}
}
