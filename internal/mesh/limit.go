package mesh

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// bucket is the relay's own budget of requests to the mesh API: a token bucket that holds one minute's requests and
// refills at perMinute. It never waits: a request over budget is not sent, and the decision that needed it fails
// closed. It stays under the API's own limit (NetBird cloud: 120 a minute), so the relay is not the one throttled.
type bucket struct {
	perMinute float64
	now       func() time.Time

	mu     sync.Mutex
	tokens float64
	at     time.Time
}

func newBucket(perMinute int, now func() time.Time) *bucket {
	return &bucket{perMinute: float64(perMinute), now: now, tokens: float64(perMinute), at: now()}
}

// take spends cost requests at once, leaving at least keep in the bucket; false, spending nothing, when it cannot.
// The rechecks of running sessions take with keep 0, everything else with the reserve (NetBird.reserve), so that
// tickets and host lists can never spend what the rechecks need.
func (b *bucket) take(cost, keep float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked()
	if b.tokens < cost+keep {
		return false
	}
	b.tokens -= cost
	return true
}

// give puts cost back into the bucket, never past full.
func (b *bucket) give(cost float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked()
	b.tokens = min(b.perMinute, b.tokens+cost)
}

// full reports whether the bucket has refilled completely: nothing of it is in use.
func (b *bucket) full() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked()
	return b.tokens >= b.perMinute
}

func (b *bucket) refillLocked() {
	now := b.now()
	if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(b.perMinute, b.tokens+elapsed.Minutes()*b.perMinute)
	}
	b.at = now
}

// personLimit bounds the requests to the management API that one person's questions cost (a ticket, a session
// opening, a host list, a certificate): over it, that person's decisions fail closed and nobody else's are touched.
// A person is charged for the loads their questions start (cache.get's admit), before the load is shared: a load
// that others wait on never fails for one person's limit. A load the relay's own budget refuses sends nothing, and
// is refunded (NetBird.load).
type personLimit struct {
	perMinute int
	now       func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

// allow spends cost of person's requests; false when they have not that many left, or when the relay already tracks
// maxEntries people who all asked within the last minute (fail closed).
func (l *personLimit) allow(person string, cost float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	found, ok := l.buckets[person]
	if !ok {
		if l.buckets == nil {
			l.buckets = map[string]*bucket{}
		}
		if len(l.buckets) >= maxEntries {
			l.forgetIdleLocked()
		}
		if len(l.buckets) >= maxEntries {
			return false
		}
		found = newBucket(l.perMinute, l.now)
		l.buckets[person] = found
	}
	return found.take(cost, 0)
}

// refund gives person back cost of their requests, which allow took for requests that were never sent. A person
// forgotten meanwhile has a full budget already.
func (l *personLimit) refund(person string, cost float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if found, ok := l.buckets[person]; ok {
		found.give(cost)
	}
}

// forgetIdleLocked drops the people whose budget has refilled: forgetting them changes nothing.
func (l *personLimit) forgetIdleLocked() {
	for person, found := range l.buckets {
		if found.full() {
			delete(l.buckets, person)
		}
	}
}

// forEach calls fn(0) to fn(n-1), at most workers at a time, and returns when all have returned.
func forEach(n, workers int, fn func(i int)) {
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(n, workers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				fn(i)
			}
		}()
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

// throttle lets one log line through per interval, so a mesh that keeps failing does not flood the log.
type throttle struct {
	every time.Duration

	mu   sync.Mutex
	last time.Time
}

func (t *throttle) allow(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.last.IsZero() && now.Sub(t.last) < t.every {
		return false
	}
	t.last = now
	return true
}

// cache keeps answers for the host list, at most ttl old, one load at a time per key. Errors are not kept.
type cache struct {
	ttl time.Duration
	now func() time.Time
	// order, when set, orders the reads behind this cache's answers and those offered to it (offer): each load takes
	// the next number as it starts, and each offered answer carries the number its read took as it started. Shared by
	// the caches that hold one answer, so that each keeps the read that started last. Nil: nothing is offered, and a
	// load is kept as it ends.
	order *readOrder

	mu      sync.Mutex
	entries map[string]*entry
}

// entry is one cached answer, or one load under way (done not yet closed).
type entry struct {
	done  chan struct{}
	value any
	err   error
	at    time.Time
	// read is the number of the read behind it (cache.reads); 0 without.
	read uint64
}

// maxEntries bounds the cache; past it, expired entries are dropped and then, if need be, all of them.
const maxEntries = 4096

// get returns the answer for key, loading it when there is none young enough. Callers that ask while a load is under
// way share it. The load runs on its own, bounded by loadWait and by no caller's context: a caller that gives up
// (its client went away) gets its context's error, and the others still get the answer. admit is asked only by the
// caller that would start a load, before it is shared: its error goes to that caller alone, and no load starts.
func (c *cache) get(ctx context.Context, key string, admit func() error, load func(context.Context) (any, error)) (any, error) {
	return c.getWithin(ctx, key, c.ttl, admit, load)
}

// getWithin is get with an answer at most maxAge old (and never older than the cache's ttl allows): for a decision
// that needs a younger answer than the host list, from the same entry, so that both see the latest one loaded.
func (c *cache) getWithin(ctx context.Context, key string, maxAge time.Duration, admit func() error, load func(context.Context) (any, error)) (any, error) {
	maxAge = min(maxAge, c.ttl)
	c.mu.Lock()
	now := c.now()
	if found, ok := c.entries[key]; ok {
		select {
		case <-found.done:
			if found.err == nil && now.Sub(found.at) < maxAge {
				c.mu.Unlock()
				return found.value, nil
			}
		default:
			c.mu.Unlock()
			return found.wait(ctx)
		}
	}
	if err := admit(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	loading := &entry{done: make(chan struct{}), read: c.nextRead()}
	c.storeLocked(key, loading, now)
	c.mu.Unlock()

	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadWait)
	go func() {
		defer cancel()
		value, err := load(loadCtx)
		c.mu.Lock()
		defer c.mu.Unlock()
		loading.value, loading.err, loading.at = value, err, c.now()
		// An error is not kept, nor an answer from a read older than one already applied (its waiters still get it); a
		// newer entry under the same key (an offer, or after a reset of the cache) is not this one's to drop.
		if (err != nil || loading.read < c.order.applied(key)) && c.entries[key] == loading {
			delete(c.entries, key)
		}
		close(loading.done)
	}()
	return loading.wait(ctx)
}

// nextRead is the number of a read that starts now (cache.order); 0 without.
func (c *cache) nextRead() uint64 { return c.order.next() }

// readOrder numbers the reads of the caches that hold one answer, and keeps, per key, the newest read number applied
// (offered and accepted): outside the caches' entries, so that neither a failed load (whose entry is dropped) nor a
// cache reset can let an older read back in. Its methods work on a nil *readOrder, which orders nothing.
type readOrder struct {
	reads atomic.Uint64

	mu     sync.Mutex
	newest map[string]uint64
}

// next is the number of a read that starts now; 0 without an order.
func (o *readOrder) next() uint64 {
	if o == nil {
		return 0
	}
	return o.reads.Add(1)
}

// apply raises key's newest applied read to read; false, changing nothing, when read is not newer than it.
func (o *readOrder) apply(key string, read uint64) bool {
	if o == nil {
		return true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if read <= o.newest[key] {
		return false
	}
	if o.newest == nil {
		o.newest = map[string]uint64{}
	}
	o.newest[key] = read
	return true
}

// applied is key's newest applied read; 0 without an order.
func (o *readOrder) applied(key string) uint64 {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.newest[key]
}

// offer keeps value, which a read numbered read (cache.order) has just loaded elsewhere, as the answer for key, unless
// a read that started later has been applied (readOrder.apply), or the entry there comes from one: a younger answer,
// or a load under way that started after read did. A load under way that started earlier gives way: those waiting on
// it still get its answer, but the cache keeps this one. So the caches of one answer each hold the answer of the read
// that started last, whatever order the reads end in and whatever happened to their entries meanwhile.
func (c *cache) offer(key string, value any, read uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if found, ok := c.entries[key]; (ok && found.read >= read) || read < c.order.applied(key) {
		return
	}
	done := &entry{done: make(chan struct{}), value: value, read: read}
	close(done.done)
	now := c.now()
	done.at = now
	c.storeLocked(key, done, now)
}

// loadWait bounds one load of the cache.
const loadWait = CheckWait

func (e *entry) wait(ctx context.Context) (any, error) {
	select {
	case <-e.done:
		return e.value, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *cache) storeLocked(key string, loading *entry, now time.Time) {
	if c.entries == nil {
		c.entries = map[string]*entry{}
	}
	if len(c.entries) >= maxEntries {
		for old, found := range c.entries {
			select {
			case <-found.done:
				if now.Sub(found.at) >= c.ttl {
					delete(c.entries, old)
				}
			default:
			}
		}
	}
	if len(c.entries) >= maxEntries {
		c.entries = map[string]*entry{}
	}
	c.entries[key] = loading
}
