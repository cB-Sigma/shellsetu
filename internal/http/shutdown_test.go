package httpapi

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/events"
)

// TestShutdownEndsAndReportsASessionWithoutAnAccessService: no access service records a trial (SSH_TARGETS) session,
// so nothing else would end it at shutdown. Shutdown ends it with 1001 and returns only once its session.closed
// event, reason RELAY_SHUTDOWN, has been handed to the webhook.
func TestShutdownEndsAndReportsASessionWithoutAnAccessService(t *testing.T) {
	server, relay := relayServerFor(t, echoServer(t).Addr().String(), 4, "")
	sink := &recordedEvents{}
	relay.events = sink
	socket, _, err := dialRelay(context.Background(), relayURL(server, configured), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	greetsAndEchoes(t, socket)
	// Reading lets the browser's side answer the close.
	go func() {
		for {
			if _, _, err := socket.Read(context.Background()); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	relay.Shutdown(ctx)
	sink.mu.Lock()
	seen := append([]events.Event{}, sink.seen...)
	sink.mu.Unlock()
	if len(seen) != 2 || seen[1].Type != events.TypeSessionClosed {
		t.Fatalf("events when Shutdown returned: %+v", seen)
	}
	if closed := seen[1].Session; closed.EndReason != string(accessapi.EndRelayShutdown) || closed.CloseCode != int(websocket.StatusGoingAway) {
		t.Errorf("closed with %s %d, want RELAY_SHUTDOWN 1001", closed.EndReason, closed.CloseCode)
	}

	// A session that starts while the relay is stopping is ended at once, and reported the same way.
	late, _, err := dialRelay(context.Background(), relayURL(server, configured), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer late.CloseNow()
	if code := closeCode(t, late); code != websocket.StatusGoingAway {
		t.Errorf("a session opened while stopping closed with %d", code)
	}
}

// TestShutdownSaysHowManySessionsWereLeft: a session whose handler cannot finish in time is counted in a warning.
func TestShutdownSaysHowManySessionsWereLeft(t *testing.T) {
	_, relay := relayServerFor(t, echoServer(t).Addr().String(), 4, "")
	logs := jsonLogs(relay)
	stuck := &liveSession{}
	done := relay.track(stuck)
	defer done()
	stuck.once.Do(func() {}) // already closed: Shutdown's close does nothing, and the handler never returns
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	relay.Shutdown(ctx)
	waitForClosedLine(t, logs, `"msg":"relay sessions not closed before stopping","sessions":1`)
}

// TestSessionsStartingDuringShutdownDoNotPanic: a handler still dialling when Shutdown starts registers afterwards.
// The last earlier session ending and a new one registering at the same instant must neither panic (as a reused
// WaitGroup did) nor leave Shutdown waiting.
func TestSessionsStartingDuringShutdownDoNotPanic(t *testing.T) {
	for range 2000 {
		relay := NewRelay(newTestLogger(), nil, 4, nil)
		first := &liveSession{}
		first.once.Do(func() {})
		doneFirst := relay.track(first)
		stopped := make(chan struct{})
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			relay.Shutdown(ctx)
			close(stopped)
		}()
		late := &liveSession{}
		late.once.Do(func() {})
		go doneFirst()
		doneLate := relay.track(late)
		doneLate()
		<-stopped
	}
}
