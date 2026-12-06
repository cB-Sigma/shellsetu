package mesh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// heldFirstPeers serves fake, except that the first GET /api/peers is read at once but answered only once release is
// closed: a read that started before a change and ends after a newer read. started is closed once that read is in.
func heldFirstPeers(fake *devauth.NetBird) (handler http.Handler, started, release chan struct{}) {
	inner := fake.Handler()
	started, release = make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/peers" || !first.CompareAndSwap(false, true) {
			inner.ServeHTTP(w, req)
			return
		}
		answer := httptest.NewRecorder()
		inner.ServeHTTP(answer, req)
		close(started)
		<-release
		for key, values := range answer.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(answer.Code)
		_, _ = w.Write(answer.Body.Bytes())
	}), started, release
}

// olderReadLandsLate starts list (a host list) on h, holds its read of the peers, takes db out of every group while
// it is held, runs newer (the decisions that read after the change) and then lets the older read end.
func olderReadLandsLate(t *testing.T, list func(), started, release chan struct{}, fake *devauth.NetBird, newer func()) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); list() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the host list's read did not start")
	}
	fake.SetGroups(dbID, "other")
	newer()
	close(release)
	wg.Wait()
}

// TestDiscoveryAnOlderReadNeverOverwritesANewerOne: a host list's read of the peers that started before db left the
// server and target groups, and ends after a ticket's read that saw it leave, is not what the next ticket finds: the
// read that started last is kept, whatever order the reads end in (cache.offer).
func TestDiscoveryAnOlderReadNeverOverwritesANewerOne(t *testing.T) {
	fake := discoveryWorld()
	handler, started, release := heldFirstPeers(fake)
	h := newHarnessWith(t, fake, handler, harnessOptions{ttl: 30 * time.Second})
	d, err := h.gate.Discover([]string{targetGroup})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := Target{ID: "nb:" + dbID, Name: "db", Host: dbIP}
	olderReadLandsLate(t, func() { _, _ = d.Targets(ctx, ada()) }, started, release, fake, func() {
		if _, ok, err := d.Lookup(ctx, ada(), db.ID); ok || err != nil {
			t.Fatalf("the newer read holds db: %v %v", ok, err)
		}
		if err := h.gate.Check(ctx, ada(), db); !isRefusal(err, ReasonNotAServer) {
			t.Fatalf("the gate on the newer read: %v", err)
		}
	})
	// The clock has not moved: both caches' answers are young enough, and both must be the newer read.
	if _, ok, err := d.Lookup(ctx, ada(), db.ID); ok || err != nil {
		t.Errorf("a ticket after the older read ended found db: %v %v", ok, err)
	}
	if err := h.gate.Check(ctx, ada(), db); !isRefusal(err, ReasonNotAServer) {
		t.Errorf("the gate after the older read ended: %v", err)
	}
	if ts, err := d.Targets(ctx, ada()); err != nil || containsID(ts, db.ID) {
		t.Errorf("the host list after the older read ended: %s %v", ids(ts), err)
	}
}

// TestTheGateWithoutDiscoveryKeepsItsTwoReadsApart: without discovery nothing is offered, so the host list's older
// read stays in the host list's cache only, and a decision still answers from its own newer one, as before.
func TestTheGateWithoutDiscoveryKeepsItsTwoReadsApart(t *testing.T) {
	fake := discoveryWorld()
	handler, started, release := heldFirstPeers(fake)
	h := newHarnessWith(t, fake, handler, harnessOptions{ttl: 30 * time.Second})
	ctx := context.Background()
	db := Target{ID: "nb:" + dbID, Name: "db", Host: dbIP}
	olderReadLandsLate(t, func() { _, _ = h.gate.Filter(ctx, ada(), nil) }, started, release, fake, func() {
		if err := h.gate.Check(ctx, ada(), db); !isRefusal(err, ReasonNotAServer) {
			t.Fatalf("the gate on the newer read: %v", err)
		}
	})
	if err := h.gate.Check(ctx, ada(), db); !isRefusal(err, ReasonNotAServer) {
		t.Errorf("the gate after the older read ended: %v", err)
	}
	if h.gate.cache.order != nil || h.gate.recent.order != nil {
		t.Error("the caches order reads without discovery")
	}
}

func containsID(ts []Target, id string) bool {
	_, ok := find(ts, id)
	return ok
}

// TestCacheOfferKeepsTheReadThatStartedLast: an offer gives way to an answer, or a load under way, from a read that
// started later, and wins over one that started earlier, also while that one is under way (whose waiters still get
// its own answer).
func TestCacheOfferKeepsTheReadThatStartedLast(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	reads := &readOrder{}
	c := &cache{ttl: time.Minute, now: clock.Now, order: reads}
	ctx := context.Background()
	admit := func() error { return nil }
	get := func() any {
		value, err := c.get(ctx, "k", admit, func(context.Context) (any, error) { return "loaded", nil })
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	early := reads.next()
	c.offer("k", "late", reads.next())
	if c.offer("k", "early", early); get() != "late" {
		t.Error("an earlier read replaced a later one")
	}

	// A load under way, started before the offered read: the offer is kept; the load's waiter gets the load's answer.
	c = &cache{ttl: time.Minute, now: clock.Now, order: reads}
	hold, answered := make(chan struct{}), make(chan any, 1)
	go func() {
		value, _ := c.get(ctx, "k", admit, func(context.Context) (any, error) { <-hold; return "older", nil })
		answered <- value
	}()
	for !c.loading("k") {
		time.Sleep(time.Millisecond)
	}
	c.offer("k", "newer", reads.next())
	close(hold)
	if value := <-answered; value != "older" {
		t.Errorf("the load's waiter got %v", value)
	}
	if value := get(); value != "newer" {
		t.Errorf("the cache kept %v, the answer of the read that started first", value)
	}

	// A load under way, started after the offered read: the offer gives way to it.
	c = &cache{ttl: time.Minute, now: clock.Now, order: reads}
	stale := reads.next()
	hold = make(chan struct{})
	go func() {
		_, _ = c.get(ctx, "k", admit, func(context.Context) (any, error) { <-hold; return "fresher", nil })
	}()
	for !c.loading("k") {
		time.Sleep(time.Millisecond)
	}
	c.offer("k", "stale", stale)
	close(hold)
	if value := get(); value != "fresher" {
		t.Errorf("the cache kept %v over a load that started later", value)
	}
}

// loading reports whether a load of key is under way.
func (c *cache) loading(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	found, ok := c.entries[key]
	if !ok {
		return false
	}
	select {
	case <-found.done:
		return false
	default:
		return true
	}
}

// TestCacheNeverTakesBackAReadOlderThanOneApplied: the newest applied read survives its entry (a failed load dropped
// it, or the cache was reset): an older offer into the empty slot is refused, and a load that started before it ends
// with its answer given to its waiters but not kept.
func TestCacheNeverTakesBackAReadOlderThanOneApplied(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	reads := &readOrder{}
	c := &cache{ttl: time.Minute, now: clock.Now, order: reads}
	ctx := context.Background()
	admit := func() error { return nil }
	older := reads.next()
	hold, answered := make(chan struct{}), make(chan any, 1)
	go func() {
		value, _ := c.get(ctx, "k", admit, func(context.Context) (any, error) { <-hold; return "older load", nil })
		answered <- value
	}()
	for !c.loading("k") {
		time.Sleep(time.Millisecond)
	}
	newer := reads.next()
	if !reads.apply("k", newer) || reads.apply("k", newer) || reads.apply("k", older) {
		t.Fatal("apply does not keep the newest")
	}
	c.offer("k", "newer", newer)
	c.entries = nil // a reset, or a failed load that dropped the entry
	c.offer("k", "older offer", older)
	close(hold)
	if value := <-answered; value != "older load" {
		t.Errorf("the load's waiter got %v", value)
	}
	if c.loading("k") || len(c.entries) != 0 {
		t.Errorf("the cache kept a read older than one applied: %v", c.entries)
	}
	if value, _ := c.get(ctx, "k", admit, func(context.Context) (any, error) { return "reloaded", nil }); value != "reloaded" {
		t.Errorf("the next answer is %v, not a new read", value)
	}
	var none *readOrder
	if none.next() != 0 || !none.apply("k", 1) || none.applied("k") != 0 {
		t.Error("no order orders something")
	}
}

// TestDiscoveryAFailedNewerLoadNeverLetsAnOlderReadBackIn: a read that started before db left its groups lands after
// a recheck saw it leave and after the next ticket's load failed (dropping the cache's entry): the ticket after that
// still never finds db (the review's second PoC).
func TestDiscoveryAFailedNewerLoadNeverLetsAnOlderReadBackIn(t *testing.T) {
	fake := discoveryWorld()
	handler, started, release := heldFirstPeers(fake)
	h := newHarnessWith(t, fake, handler, harnessOptions{ttl: 30 * time.Second})
	d, err := h.gate.Discover([]string{targetGroup})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := Target{ID: "nb:" + dbID, Name: "db", Host: dbIP}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _, _, _ = d.Lookup(ctx, ada(), "nb:"+webID) }() // read A, held
	<-started
	fake.SetGroups(dbID, "other")
	h.gate.Recheck(ctx, []LiveRef{{Person: ada(), Target: db}}) // read B sees db leave
	if _, ok, err := d.Lookup(ctx, ada(), db.ID); ok || err != nil {
		t.Fatalf("after the recheck: %v %v", ok, err)
	}
	h.clock.advance(CheckReuse)
	fake.SetStatus(http.StatusServiceUnavailable)
	if _, _, err := d.Lookup(ctx, ada(), db.ID); err == nil {
		t.Fatal("the ticket's load did not fail")
	}
	fake.SetStatus(0)
	close(release) // read A lands
	wg.Wait()
	if _, ok, err := d.Lookup(ctx, ada(), db.ID); ok || err != nil {
		t.Errorf("a ticket after the older read landed found db: %v %v", ok, err)
	}
	if err := h.gate.Check(ctx, ada(), db); !isRefusal(err, ReasonNotAServer) {
		t.Errorf("the gate after the older read landed: %v", err)
	}
}
