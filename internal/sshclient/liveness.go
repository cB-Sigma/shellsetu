package sshclient

import (
	"net"
	"sync"
	"time"
)

// resumeSlack is how much later than it was due a keepalive's deadline may fire and still count. A deadline that
// fires later than that shows the client was not running in between (a frozen browser tab, a computer that slept, a
// background tab's timers held back), so the server had no chance to be heard either: it is given a full timeout
// from now instead of being declared dead.
const resumeSlack = 5 * time.Second

// clock is the time keepalives are judged by; tests replace it.
type clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

// Now is the wall clock without Go's monotonic reading. In the browser that reading comes from performance.now(),
// which in Chromium on macOS and Linux does not advance while the computer is suspended: compared by it, a deadline
// that fires after a wake would not look late at all, and a network that takes a moment to come back would end the
// session. The wall clock (Date.now) does count the suspend, so a deadline after one is seen to be late.
func (realClock) Now() time.Time                         { return time.Now().Round(0) }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// liveness is what keepalives judge a connection by: when the server was last heard from (any bytes at all), and
// whether the page that shows the connection is hidden. A keepalive's timeout counts only time the page is shown
// (visible time): while it is hidden its timers are held back or stopped by the browser, so a late answer says
// nothing about the server. The count pauses while the page is hidden and goes on where it stopped when it is shown
// again, so switching tabs never gives a silent server a new timeout.
type liveness struct {
	clock clock

	mu sync.Mutex
	// start is where visible time is counted from.
	start time.Time
	// heardAt is the visible time at which the server was last heard from.
	heardAt time.Duration
	hidden  bool
	// hiddenAt is when the page was hidden, while it is; hiddenFor is how long it was hidden before that.
	hiddenAt  time.Time
	hiddenFor time.Duration
	// changed is closed (and replaced) whenever hidden changes.
	changed chan struct{}
	// visible is the visible time last worked out, which the next may not go below.
	visible time.Duration
}

func newLiveness(clock clock) *liveness {
	return &liveness{clock: clock, start: clock.Now(), changed: make(chan struct{})}
}

// visibleLocked is the time the page has been shown since start, at now. It never goes back: a wall clock stepped
// back (an NTP correction) counts as no time passing, and the count goes on from there.
func (l *liveness) visibleLocked(now time.Time) time.Duration {
	visible := now.Sub(l.start) - l.hiddenFor
	if l.hidden {
		visible -= now.Sub(l.hiddenAt)
	}
	if visible < l.visible {
		l.start = l.start.Add(visible - l.visible)
		visible = l.visible
	}
	l.visible = visible
	return visible
}

// visibleNow is the visible time now: what a keepalive sent now counts its timeout from.
func (l *liveness) visibleNow() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.visibleLocked(l.clock.Now())
}

// heard notes bytes from the server.
func (l *liveness) heard() {
	l.mu.Lock()
	l.heardAt = l.visibleLocked(l.clock.Now())
	l.mu.Unlock()
}

// setHidden notes whether the page is hidden.
func (l *liveness) setHidden(hidden bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if hidden == l.hidden {
		return
	}
	now := l.clock.Now()
	if hidden {
		l.hiddenAt = now
	} else {
		l.hiddenFor += now.Sub(l.hiddenAt)
	}
	l.hidden = hidden
	close(l.changed)
	l.changed = make(chan struct{})
}

// view is the state a keepalive waits on: whether the page is hidden, the channel closed at the next change of that,
// and how much of a keepalive's timeout is left, in visible time, when it was sent at the visible time since (counted
// from since or the last bytes from the server, whichever is later). Nothing is left when it is zero or less, and
// never more than timeout is: a wall clock stepped back must not hold off the timeout for as long as the step.
//
// Every method reads the time inside the lock, so the moments they note are in the order they were noted.
func (l *liveness) view(since, timeout time.Duration) (hidden bool, changed <-chan struct{}, left time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hidden, l.changed, min(timeout, max(since, l.heardAt)+timeout-l.visibleLocked(l.clock.Now()))
}

// isHidden reports whether the page is hidden, and the channel closed at the next change of that.
func (l *liveness) isHidden() (bool, <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hidden, l.changed
}

// heardConn is a transport that tells liveness about every read that brought bytes.
type heardConn struct {
	net.Conn
	live *liveness
}

func (c heardConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.live.heard()
	}
	return n, err
}
