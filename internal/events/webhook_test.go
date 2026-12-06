package events

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testSecret = "whsec-test-value"
	// keyReason is the dropped line's field that says why.
	keyReason = "reason"
)

// logBuffer is a log safe to write from the sender while the test reads it.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// received is one request the test receiver got.
type received struct {
	header http.Header
	body   []byte
}

// receiver answers each request with the next status of answers (the last one repeats) and records it.
type receiver struct {
	mu       sync.Mutex
	answers  []int
	requests []received
	hold     chan struct{}
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	if r.hold != nil {
		<-r.hold
	}
	r.mu.Lock()
	r.requests = append(r.requests, received{header: req.Header.Clone(), body: body})
	status := r.answers[min(len(r.requests), len(r.answers))-1]
	r.mu.Unlock()
	w.WriteHeader(status)
}

func (r *receiver) got() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received{}, r.requests...)
}

func newWebhook(t *testing.T, handler http.Handler, options Options) (*Webhook, *logBuffer) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	logs := &logBuffer{}
	options.URL = server.URL + "/hooks/web-ssh?token=receiver-own-token"
	options.Logger = slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if options.Backoff == 0 {
		options.Backoff = time.Millisecond
	}
	hook := New(options)
	t.Cleanup(func() { hook.Close(context.Background()) })
	return hook, logs
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func sample() Event {
	return Event{Type: TypeCertificateIssued, Certificate: &Certificate{User: "ada@example.com", Serial: "42", ValidBefore: time.Unix(1900000000, 0), Issuer: "vault"}}
}

func TestEachRequestIsSignedOverTheTimestampAndTheBody(t *testing.T) {
	r := &receiver{answers: []int{http.StatusNoContent}}
	hook, _ := newWebhook(t, r, Options{Secret: testSecret})
	hook.Emit(sample())
	waitFor(t, "a delivery", func() bool { return len(r.got()) == 1 })

	got := r.got()[0]
	timestamp := got.header.Get(HeaderTimestamp)
	if seconds, err := strconv.ParseInt(timestamp, 10, 64); err != nil || time.Since(time.Unix(seconds, 0)) > time.Minute {
		t.Errorf("timestamp %q", timestamp)
	}
	if want := Sign(testSecret, timestamp, got.body); got.header.Get(HeaderSignature) != want || !strings.HasPrefix(want, "sha256=") || len(want) != len("sha256=")+64 {
		t.Errorf("signature %q, want %q", got.header.Get(HeaderSignature), want)
	}
	if Sign(testSecret, timestamp, append(got.body, ' ')) == got.header.Get(HeaderSignature) || Sign("other", timestamp, got.body) == got.header.Get(HeaderSignature) {
		t.Error("the signature does not depend on the body and the secret")
	}
	var event Event
	if err := json.Unmarshal(got.body, &event); err != nil || event.V != 1 || event.Type != TypeCertificateIssued || event.ID == "" || got.header.Get(HeaderEventID) != event.ID {
		t.Errorf("body %s (%v)", got.body, err)
	}
	if got.header.Get("Content-Type") != "application/json" || got.header.Get(HeaderEvent) != TypeCertificateIssued {
		t.Errorf("headers %v", got.header)
	}
}

// TestAKnownSignatureValue pins the signing scheme of docs/WEBHOOKS.md: receivers implement it from the document.
func TestAKnownSignatureValue(t *testing.T) {
	got := Sign("s3cret", "1700000000", []byte(`{"v":1}`))
	if got != "sha256=bf81b0df9ab63212348caadf6ab8b1fc3d2c0c0cb838b2f767a6c1f11d1fa717" {
		t.Errorf("Sign = %s", got)
	}
}

func TestWithoutASecretNothingIsSigned(t *testing.T) {
	r := &receiver{answers: []int{http.StatusOK}}
	hook, _ := newWebhook(t, r, Options{})
	hook.Emit(sample())
	waitFor(t, "a delivery", func() bool { return len(r.got()) == 1 })
	if r.got()[0].header.Get(HeaderSignature) != "" {
		t.Error("signed without a secret")
	}
}

func TestA5xxIsTriedAgainWithTheSameEvent(t *testing.T) {
	r := &receiver{answers: []int{http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusTooManyRequests, http.StatusOK}}
	hook, logs := newWebhook(t, r, Options{Secret: testSecret})
	hook.Emit(sample())
	waitFor(t, "four tries", func() bool { return len(r.got()) == 4 })
	got := r.got()
	for _, request := range got[1:] {
		if !bytes.Equal(request.body, got[0].body) || request.header.Get(HeaderEventID) != got[0].header.Get(HeaderEventID) {
			t.Errorf("a retry sent another event: %s", request.body)
		}
	}
	waitFor(t, "the delivered line", func() bool { return strings.Contains(logs.String(), `"attempts":4`) })
	if strings.Contains(logs.String(), LogDropped) {
		t.Errorf("dropped:\n%s", logs)
	}
}

func TestATimeoutIsTriedAgain(t *testing.T) {
	var calls atomic.Int64
	slowOnce := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			// Longer than the sender waits; the server cannot tell that nobody is waiting any more.
			time.Sleep(300 * time.Millisecond)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	hook, logs := newWebhook(t, slowOnce, Options{Timeout: 50 * time.Millisecond})
	hook.Emit(sample())
	waitFor(t, "the delivered line", func() bool { return strings.Contains(logs.String(), "webhook event delivered") })
	if calls.Load() != 2 {
		t.Errorf("%d calls, want 2", calls.Load())
	}
}

func TestAnEventIsDroppedWhenTheTriesAreUsedUp(t *testing.T) {
	r := &receiver{answers: []int{http.StatusInternalServerError}}
	hook, logs := newWebhook(t, r, Options{Attempts: 3})
	hook.Emit(sample())
	waitFor(t, "the dropped line", func() bool { return strings.Contains(logs.String(), LogDropped) })
	line := dropLine(t, logs.String())
	if line[keyReason] != ReasonExhausted || line["attempts"] != 3.0 || line["status"] != 500.0 || line["level"] != "WARN" || line["event"] != TypeCertificateIssued {
		t.Errorf("dropped line %v", line)
	}
	if len(r.got()) != 3 {
		t.Errorf("%d tries, want 3", len(r.got()))
	}
	if strings.Contains(logs.String(), "receiver-own-token") {
		t.Errorf("the URL's query is in the log:\n%s", logs)
	}
}

func TestARefusalIsNotTriedAgainAndARedirectIsNotFollowed(t *testing.T) {
	var followed atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	t.Cleanup(elsewhere.Close)
	cases := map[int]http.Handler{
		http.StatusBadRequest: &receiver{answers: []int{http.StatusBadRequest}},
		http.StatusFound:      http.RedirectHandler(elsewhere.URL, http.StatusFound),
	}
	for status, handler := range cases {
		hook, logs := newWebhook(t, handler, Options{})
		hook.Emit(sample())
		waitFor(t, "the dropped line", func() bool { return strings.Contains(logs.String(), LogDropped) })
		if line := dropLine(t, logs.String()); line[keyReason] != ReasonRefused || line["attempts"] != 1.0 || line["status"] != float64(status) {
			t.Errorf("%d: dropped line %v", status, line)
		}
	}
	if followed.Load() != 0 {
		t.Error("a redirect was followed")
	}
}

// TestAFullQueueDropsWithoutWaiting: a receiver that does not answer holds the sender; Emit still returns at once,
// and an event beyond the queue is dropped with a warning.
func TestAFullQueueDropsWithoutWaiting(t *testing.T) {
	r := &receiver{answers: []int{http.StatusOK}, hold: make(chan struct{})}
	hook, logs := newWebhook(t, r, Options{Queue: 2, Timeout: 10 * time.Second})
	defer close(r.hold)
	// The first event is taken by the sender, which then waits for the receiver.
	hook.Emit(sample())
	waitFor(t, "the sender to take the first event", func() bool { return len(hook.queue) == 0 })
	started := time.Now()
	for range 9 {
		hook.Emit(sample())
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Errorf("Emit took %v with a stuck receiver", elapsed)
	}
	// One is being sent, two are queued, seven are dropped.
	if drops := strings.Count(logs.String(), `"reason":"queue_full"`); drops != 7 {
		t.Errorf("%d dropped, want 7:\n%s", drops, logs)
	}
}

func TestCloseDeliversWhatIsQueuedAndThenTakesNothing(t *testing.T) {
	r := &receiver{answers: []int{http.StatusOK}}
	hook, logs := newWebhook(t, r, Options{})
	for range 3 {
		hook.Emit(sample())
	}
	hook.Close(context.Background())
	if len(r.got()) != 3 {
		t.Errorf("%d delivered before Close returned, want 3", len(r.got()))
	}
	hook.Emit(sample())
	if line := dropLine(t, logs.String()); line[keyReason] != ReasonStopped {
		t.Errorf("an event after Close: %v", line)
	}
	var none *Webhook
	none.Emit(sample())
	none.Close(context.Background())
}

func TestCloseGivesUpWhenItsContextEnds(t *testing.T) {
	r := &receiver{answers: []int{http.StatusOK}, hold: make(chan struct{})}
	defer close(r.hold)
	hook, _ := newWebhook(t, r, Options{Timeout: time.Minute})
	hook.Emit(sample())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	hook.Close(ctx)
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("Close took %v", elapsed)
	}
}

// dropLine returns the first dropped-event line of logs.
func dropLine(t *testing.T, logs string) map[string]any {
	t.Helper()
	for _, text := range strings.Split(logs, "\n") {
		var line map[string]any
		if json.Unmarshal([]byte(text), &line) == nil && line["msg"] == LogDropped {
			return line
		}
	}
	t.Fatalf("no %q line:\n%s", LogDropped, logs)
	return nil
}

// TestAnEventEmittedWhileClosingIsDeliveredOrLogged: Close running between Emit's check and its enqueue must not
// lose the event silently. The seam runs Close at exactly that point.
func TestAnEventEmittedWhileClosingIsDeliveredOrLogged(t *testing.T) {
	r := &receiver{answers: []int{http.StatusOK}}
	hook, logs := newWebhook(t, r, Options{})
	closed := make(chan struct{})
	beforeEnqueue = func() {
		go func() {
			hook.Close(context.Background())
			close(closed)
		}()
		time.Sleep(50 * time.Millisecond)
	}
	defer func() { beforeEnqueue = nil }()
	hook.Emit(sample())
	<-closed
	if len(r.got()) != 1 && !strings.Contains(logs.String(), LogDropped) {
		t.Errorf("the event was neither delivered nor logged as dropped:\n%s", logs)
	}
}
