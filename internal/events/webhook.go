package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Defaults of Options.
const (
	DefaultQueue    = 1000
	DefaultTimeout  = 5 * time.Second
	DefaultAttempts = 4
	DefaultBackoff  = time.Second
)

// The headers of a delivery.
const (
	HeaderSignature = "X-WebSSH-Signature"
	HeaderTimestamp = "X-WebSSH-Timestamp"
	HeaderEvent     = "X-WebSSH-Event"
	HeaderEventID   = "X-WebSSH-Event-Id"
)

// LogDropped is the warning logged for an event that was not delivered (docs/LOGS.md).
const LogDropped = "webhook event dropped"

// Why an event was dropped: the "reason" field of LogDropped.
const (
	ReasonQueueFull = "queue_full"
	ReasonRefused   = "refused"
	ReasonExhausted = "retries_exhausted"
	ReasonStopped   = "stopped"
)

// Options configures a Webhook.
type Options struct {
	// URL receives every event as a POST.
	URL string
	// Secret, when set, signs every request (Sign). Empty: requests are not signed.
	Secret string
	Logger *slog.Logger
	// Queue bounds the events waiting to be sent (default DefaultQueue).
	Queue int
	// Timeout bounds one request (default DefaultTimeout).
	Timeout time.Duration
	// Attempts is how often one event is tried at most (default DefaultAttempts: once and three retries).
	Attempts int
	// Backoff is the wait before the first retry; it doubles for each further one (default DefaultBackoff).
	Backoff time.Duration
	// Client sends the requests; nil is one that follows no redirect. Tests replace it.
	Client *http.Client
}

// Webhook sends events to one receiver, in the background. The zero value is not usable; a nil *Webhook takes every
// event and sends nothing.
type Webhook struct {
	options Options
	queue   chan Event
	// stopping is closed by Close; ctx is cancelled when Close gives up waiting.
	stopping chan struct{}
	finished chan struct{}
	// mu guards closed: Emit holds it for reading from its check to its enqueue, so Close cannot stop the sender
	// in between and leave an event in a queue nobody reads.
	mu     sync.RWMutex
	closed bool
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

// beforeEnqueue, when a test sets it, runs in Emit between the check that the webhook is open and the enqueue.
var beforeEnqueue func()

// New starts a Webhook. Close stops it.
func New(options Options) *Webhook {
	options = withDefaults(options)
	ctx, cancel := context.WithCancel(context.Background())
	w := &Webhook{
		options: options, queue: make(chan Event, options.Queue),
		stopping: make(chan struct{}), finished: make(chan struct{}), ctx: ctx, cancel: cancel,
	}
	go w.run()
	return w
}

func withDefaults(options Options) Options {
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.Queue < 1 {
		options.Queue = DefaultQueue
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultTimeout
	}
	if options.Attempts < 1 {
		options.Attempts = DefaultAttempts
	}
	if options.Backoff <= 0 {
		options.Backoff = DefaultBackoff
	}
	if options.Client == nil {
		options.Client = &http.Client{CheckRedirect: noRedirects}
	}
	return options
}

// noRedirects makes a redirect the answer: a receiver that moved is a receiver to fix, and an event is never sent
// to an address that was not configured.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Emit queues the event and returns at once. When the queue is full, or the webhook is stopping, the event is
// dropped with a warning: a session never waits for its events.
func (w *Webhook) Emit(event Event) {
	if w == nil {
		return
	}
	event = stamped(event, time.Now())
	// The warning is written after the lock is released: a slow log writer must not hold up Close.
	if reason := w.enqueue(event); reason != "" {
		w.dropped(event, reason, 0, 0, nil)
	}
}

// enqueue puts the event in the queue, holding the read lock from the check to the send so that Close cannot stop
// the sender in between; it returns why the event was not queued, or "".
func (w *Webhook) enqueue(event Event) string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return ReasonStopped
	}
	if beforeEnqueue != nil {
		beforeEnqueue()
	}
	select {
	case w.queue <- event:
		return ""
	default:
		return ReasonQueueFull
	}
}

// Close stops taking events and delivers the queued ones until ctx ends; what is left then is dropped with a
// warning each. It returns when the sender has stopped.
func (w *Webhook) Close(ctx context.Context) {
	if w == nil {
		return
	}
	w.once.Do(func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.closed = true
		close(w.stopping)
	})
	select {
	case <-w.finished:
	case <-ctx.Done():
		w.cancel()
		<-w.finished
	}
	w.cancel()
}

func (w *Webhook) run() {
	defer close(w.finished)
	for {
		select {
		case event := <-w.queue:
			w.deliver(event)
		case <-w.stopping:
			w.drain()
			return
		}
	}
}

// drain delivers what is still queued.
func (w *Webhook) drain() {
	for {
		select {
		case event := <-w.queue:
			w.deliver(event)
		default:
			return
		}
	}
}

// deliver sends one event, trying again with backoff while the receiver cannot take it.
func (w *Webhook) deliver(event Event) {
	body, err := json.Marshal(event)
	if err != nil {
		w.dropped(event, ReasonRefused, 0, 0, err)
		return
	}
	wait := w.options.Backoff
	for attempt := 1; ; attempt++ {
		status, err := w.post(event, body)
		switch {
		case err == nil && status/100 == 2:
			w.options.Logger.Debug("webhook event delivered", "event", event.Type, "event_id", event.ID, "attempts", attempt)
			return
		case !retryable(status, err):
			w.dropped(event, ReasonRefused, attempt, status, err)
			return
		case attempt >= w.options.Attempts:
			w.dropped(event, ReasonExhausted, attempt, status, err)
			return
		case !w.sleep(wait):
			w.dropped(event, ReasonStopped, attempt, status, err)
			return
		}
		wait *= 2
	}
}

// retryable: the receiver could not take the event now (no answer, a 5xx, 429), as opposed to refusing it.
func retryable(status int, err error) bool {
	return err != nil || status >= 500 || status == http.StatusTooManyRequests
}

// sleep waits d, or reports false when the webhook gives up first.
func (w *Webhook) sleep(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-w.ctx.Done():
		return false
	}
}

// post sends the event once and returns the answer's status.
func (w *Webhook) post(event Event, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(w.ctx, w.options.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.options.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "web-ssh-relay")
	req.Header.Set(HeaderEvent, event.Type)
	req.Header.Set(HeaderEventID, event.ID)
	req.Header.Set(HeaderTimestamp, timestamp)
	if w.options.Secret != "" {
		req.Header.Set(HeaderSignature, Sign(w.options.Secret, timestamp, body))
	}
	response, err := w.options.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return response.StatusCode, nil
}

// Sign is the X-WebSSH-Signature of a request: "sha256=" and the hex HMAC-SHA256, keyed with the secret, of the
// timestamp header's value, a dot and the body.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// dropped logs an event that will not be delivered. Neither the body nor the URL's query is logged.
func (w *Webhook) dropped(event Event, reason string, attempts, status int, err error) {
	fields := []any{"event", event.Type, "event_id", event.ID, "reason", reason, "attempts", attempts}
	if status != 0 {
		fields = append(fields, "status", status)
	}
	if err != nil {
		fields = append(fields, "err", describe(err))
	}
	w.options.Logger.Warn(LogDropped, fields...)
}

// describe says why a request failed without repeating the URL, whose query may hold a token of the receiver's.
func describe(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout: no answer in time"
	case errors.Is(err, context.Canceled):
		return "stopped"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err.Error()
	}
	return err.Error()
}
