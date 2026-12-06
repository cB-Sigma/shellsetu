package sshclient

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

// fakeClock is a clock whose time moves only when a test says so; armed receives every timer it hands out.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []fakeTimer
	armed  chan time.Duration
}

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC), armed: make(chan time.Duration, 16)}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) After(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	ch := make(chan time.Time, 1)
	f.timers = append(f.timers, fakeTimer{at: f.now.Add(d), ch: ch})
	f.mu.Unlock()
	f.armed <- d
	return ch
}

// advance moves the time on by d and fires every timer due by then.
func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	kept := f.timers[:0]
	for _, timer := range f.timers {
		if timer.at.After(f.now) {
			kept = append(kept, timer)
			continue
		}
		timer.ch <- f.now
	}
	f.timers = kept
}

// jump moves the wall clock on by d while the computer is suspended: the timers, which run on a clock that stands
// still meanwhile (performance.now() in Chromium on macOS and Linux), come due that much later.
func (f *fakeClock) jump(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	for i := range f.timers {
		f.timers[i].at = f.timers[i].at.Add(d)
	}
}

// waitArmed waits for the next timer the code under test starts, and returns its duration.
func (f *fakeClock) waitArmed(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-f.armed:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("no timer was started")
		return 0
	}
}

// noTimer fails when the code under test starts a timer within a moment.
func (f *fakeClock) noTimer(t *testing.T) {
	t.Helper()
	select {
	case d := <-f.armed:
		t.Fatalf("a %v timer was started", d)
	case <-time.After(50 * time.Millisecond):
	}
}

// bareConn is a Conn with no connection under it: enough for the keepalive's waiting and judging.
func bareConn(t *testing.T) (*Conn, *fakeClock) {
	t.Helper()
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &Conn{
		opts: Options{KeepaliveInterval: 30 * time.Second, KeepaliveTimeout: 30 * time.Second, clock: clock},
		ctx:  ctx, cancel: cancel, live: newLiveness(clock),
	}
	return c, clock
}

type waited struct {
	measured bool
	failure  *Error
}

// awaitInBackground runs awaitAnswer for a keepalive sent now, in the background.
func awaitInBackground(c *Conn, answered <-chan error) <-chan waited {
	result := make(chan waited, 1)
	sent := c.live.visibleNow()
	go func() {
		measured, failure := c.awaitAnswer(answered, sent)
		result <- waited{measured, failure}
	}()
	return result
}

func outcome(t *testing.T, result <-chan waited) waited {
	t.Helper()
	select {
	case got := <-result:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not end")
		return waited{}
	}
}

func pending(t *testing.T, result <-chan waited) {
	t.Helper()
	select {
	case got := <-result:
		t.Fatalf("the wait ended: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestKeepaliveTimesOutWhenNothingIsHeard(t *testing.T) {
	c, clock := bareConn(t)
	result := awaitInBackground(c, make(chan error))
	if d := clock.waitArmed(t); d != 30*time.Second {
		t.Fatalf("deadline in %v, want 30s", d)
	}
	clock.advance(30 * time.Second)
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeKeepaliveTimeout {
		t.Errorf("wait = %+v, want keepalive_timeout", got)
	}
}

func TestKeepaliveAnswered(t *testing.T) {
	c, clock := bareConn(t)
	answered := make(chan error, 1)
	result := awaitInBackground(c, answered)
	clock.waitArmed(t)
	clock.advance(time.Second)
	answered <- nil
	if got := outcome(t, result); got.failure != nil || !got.measured {
		t.Errorf("wait = %+v, want a measured answer", got)
	}
}

func TestKeepaliveLostPath(t *testing.T) {
	c, clock := bareConn(t)
	answered := make(chan error, 1)
	result := awaitInBackground(c, answered)
	clock.waitArmed(t)
	answered <- errors.New("EOF")
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeConnectionLost {
		t.Errorf("wait = %+v, want connection_lost", got)
	}
}

// Any bytes from the server show it is there: the deadline moves to a timeout after the last of them.
func TestKeepaliveAnyDataCountsAsAlive(t *testing.T) {
	c, clock := bareConn(t)
	answered := make(chan error, 1)
	result := awaitInBackground(c, answered)
	clock.waitArmed(t)
	clock.advance(20 * time.Second)
	c.live.heard()
	clock.advance(10 * time.Second)
	if d := clock.waitArmed(t); d != 20*time.Second {
		t.Fatalf("deadline re-armed in %v, want 20s (30 s after the bytes)", d)
	}
	pending(t, result)
	clock.advance(20 * time.Second)
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeKeepaliveTimeout {
		t.Errorf("wait = %+v, want keepalive_timeout 30 s after the last bytes", got)
	}
}

// A deadline that fires long after it was due (a frozen tab, a computer that slept) is the client coming back, not
// the server going quiet: the answer that is already on its way gets a whole timeout.
func TestKeepaliveSurvivesAFreeze(t *testing.T) {
	c, clock := bareConn(t)
	answered := make(chan error, 1)
	result := awaitInBackground(c, answered)
	clock.waitArmed(t)
	clock.advance(3 * time.Minute)
	if d := clock.waitArmed(t); d != 30*time.Second {
		t.Fatalf("deadline after the freeze in %v, want a whole 30s", d)
	}
	pending(t, result)
	answered <- nil
	if got := outcome(t, result); got.failure != nil || got.measured {
		t.Errorf("wait = %+v, want an answer that is not a measurement", got)
	}
}

// A computer suspended with a keepalive in flight: the timer runs on a clock that stood still meanwhile, so it fires
// with only what was left of the timeout, but the wall clock shows the jump. The answer, still on its way while the
// network comes back, gets a whole timeout.
func TestKeepaliveSurvivesASuspend(t *testing.T) {
	c, clock := bareConn(t)
	answered := make(chan error, 1)
	result := awaitInBackground(c, answered)
	clock.waitArmed(t)
	clock.advance(10 * time.Second)
	clock.jump(10 * time.Minute)
	clock.advance(20 * time.Second)
	if d := clock.waitArmed(t); d != 30*time.Second {
		t.Fatalf("deadline after the wake in %v, want a whole 30s", d)
	}
	clock.advance(25 * time.Second)
	pending(t, result)
	answered <- nil
	if got := outcome(t, result); got.failure != nil || got.measured {
		t.Errorf("wait = %+v, want an answer that is not a measurement", got)
	}
}

// A wall clock stepped back (an NTP correction) does not hold the timeout off for as long as the step.
func TestKeepaliveWallClockSteppedBack(t *testing.T) {
	c, clock := bareConn(t)
	result := awaitInBackground(c, make(chan error))
	clock.waitArmed(t)
	clock.advance(10 * time.Second)
	clock.jump(-time.Hour)
	clock.advance(20 * time.Second)
	d := clock.waitArmed(t)
	if d > 30*time.Second {
		t.Fatalf("deadline re-armed in %v, want at most the 30 s timeout", d)
	}
	clock.advance(d)
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeKeepaliveTimeout {
		t.Errorf("wait = %+v, want keepalive_timeout", got)
	}
}

// The real clock leaves out the monotonic reading, which in the browser stands still during a suspend.
func TestRealClockIsTheWallClock(t *testing.T) {
	if now := (realClock{}).Now(); now != now.Round(0) {
		t.Error("realClock.Now carries a monotonic reading")
	}
}

// Switching away and back does not give a silent server a new timeout: the count stands still while the page is
// hidden and goes on where it stopped, so it runs out after 30 s in view however often the person switches tabs.
func TestKeepaliveTabSwitchingDoesNotHideADeadServer(t *testing.T) {
	c, clock := bareConn(t)
	result := awaitInBackground(c, make(chan error))
	due := clock.waitArmed(t)
	shown := time.Duration(0)
	for range 40 {
		// 25 s in view at a time, then a second in another tab. The deadline fires when it is due.
		if due <= 25*time.Second {
			clock.advance(due)
			shown += due
			if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeKeepaliveTimeout || shown != 30*time.Second {
				t.Fatalf("wait = %+v after %v in view, want keepalive_timeout after 30 s", got, shown)
			}
			return
		}
		clock.advance(25 * time.Second)
		shown += 25 * time.Second
		c.SetHidden(true)
		clock.advance(time.Second)
		c.SetHidden(false)
		due = clock.waitArmed(t)
	}
	t.Fatal("a server silent for 40 tab switches (17 minutes) is still taken for alive")
}

// A deadline that fires a little late (within resumeSlack) is still a deadline.
func TestKeepaliveSlightlyLateDeadlineCounts(t *testing.T) {
	c, clock := bareConn(t)
	result := awaitInBackground(c, make(chan error))
	clock.waitArmed(t)
	clock.advance(30*time.Second + resumeSlack)
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeKeepaliveTimeout {
		t.Errorf("wait = %+v, want keepalive_timeout", got)
	}
}

// While the page is hidden nothing times out, however long it stays so; back in view the server has a whole timeout.
func TestKeepaliveNeverTimesOutWhileHidden(t *testing.T) {
	c, clock := bareConn(t)
	c.SetHidden(true)
	answered := make(chan error, 1)
	result := awaitInBackground(c, answered)
	clock.noTimer(t)
	clock.advance(time.Hour)
	pending(t, result)

	c.SetHidden(false)
	if d := clock.waitArmed(t); d != 30*time.Second {
		t.Fatalf("deadline after coming back in %v, want 30s", d)
	}
	clock.advance(10 * time.Second)
	answered <- nil
	if got := outcome(t, result); got.failure != nil || got.measured {
		t.Errorf("wait = %+v, want an answer that is not a measurement", got)
	}
}

// A path that died while the page was hidden is found out a timeout after the page comes back.
func TestKeepaliveDeadPathFoundAfterReturn(t *testing.T) {
	c, clock := bareConn(t)
	result := awaitInBackground(c, make(chan error))
	clock.waitArmed(t)
	c.SetHidden(true)
	clock.advance(10 * time.Minute)
	pending(t, result)
	c.SetHidden(false)
	clock.waitArmed(t)
	clock.advance(29 * time.Second)
	pending(t, result)
	clock.advance(time.Second)
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeKeepaliveTimeout {
		t.Errorf("wait = %+v, want keepalive_timeout", got)
	}
}

func TestKeepaliveWaitEndsWithTheConnection(t *testing.T) {
	c, clock := bareConn(t)
	result := awaitInBackground(c, make(chan error))
	clock.waitArmed(t)
	c.cancel()
	if got := outcome(t, result); got.failure == nil || got.failure.Code != CodeClosed {
		t.Errorf("wait = %+v, want closed", got)
	}
}

// The next keepalive is due after the interval, or at once when the page comes back into view.
func TestNextKeepalive(t *testing.T) {
	c, clock := bareConn(t)
	next := func() <-chan bool {
		done := make(chan bool, 1)
		go func() { done <- c.nextKeepalive() }()
		return done
	}
	expect := func(done <-chan bool, want bool) {
		t.Helper()
		select {
		case got := <-done:
			if got != want {
				t.Errorf("nextKeepalive = %v, want %v", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("nextKeepalive did not return")
		}
	}

	done := next()
	clock.waitArmed(t)
	clock.advance(30 * time.Second)
	expect(done, true)

	done = next()
	clock.waitArmed(t)
	c.SetHidden(true)
	select {
	case <-done:
		t.Fatal("going into the background made a keepalive due")
	case <-time.After(50 * time.Millisecond):
	}
	c.SetHidden(false)
	expect(done, true)

	done = next()
	clock.waitArmed(t)
	c.cancel()
	expect(done, false)
}

// readerConn is a transport whose reads always bring data.
type readerConn struct {
	net.Conn
	data []byte
}

func (r readerConn) Read(p []byte) (int, error) { return copy(p, r.data), nil }

func TestHeardConnNotesReads(t *testing.T) {
	c, clock := bareConn(t)
	before := c.live.heardAt
	clock.advance(time.Minute)
	conn := heardConn{Conn: readerConn{data: []byte("x")}, live: c.live}
	if _, err := conn.Read(make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if c.live.heardAt <= before {
		t.Error("a read with bytes did not count as hearing from the server")
	}
}

// On a real connection to a server that stopped answering: nothing ends it while the page is hidden, and the
// keepalive sent when it comes back ends it a timeout later.
func TestHiddenConnectionOutlivesAStalledServer(t *testing.T) {
	server := startServer(t, devsshd.Options{StallKeepalives: true})
	conn, rec := connect(t, server, func(o *Options) {
		o.KeepaliveInterval = 50 * time.Millisecond
		o.KeepaliveTimeout = 200 * time.Millisecond
	})
	conn.SetHidden(true)
	waitReady(t, rec)
	select {
	case reason := <-rec.closed:
		t.Fatalf("closed while hidden: %v", reason)
	case <-time.After(time.Second):
	}
	shown := time.Now()
	conn.SetHidden(false)
	if reason := waitClosed(t, rec); reason.Code != CodeKeepaliveTimeout {
		t.Errorf("close reason = %+v, want keepalive_timeout", reason)
	}
	if waited := time.Since(shown); waited < 200*time.Millisecond {
		t.Errorf("closed %v after coming back, before a whole timeout", waited)
	}
}
