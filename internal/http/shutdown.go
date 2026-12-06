package httpapi

import (
	"context"
	"sync"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// liveRegistry holds every session the relay is carrying, whatever kind (a listed server with or without an access
// service, SSH_TARGETS, a personal connection), so that stopping can end each one and wait until its handler has
// logged "relay closed" and emitted session.closed. http.Server.Shutdown does not wait for hijacked connections.
//
// The sessions are counted under mu rather than with a sync.WaitGroup: a handler still dialling when Shutdown starts
// registers afterwards, and a WaitGroup's Add racing its Wait panics the process.
type liveRegistry struct {
	mu       sync.Mutex
	sessions map[*liveSession]struct{}
	// byAssist finds a session by its assist handle (assist.go).
	byAssist map[string]*liveSession
	stopping bool
	// drained is closed when, after Shutdown started, the last session is done; nil when nobody waits.
	drained chan struct{}
}

// track adds a session; the function it returns removes it, once the handler is done with it (deferred in connect,
// so it runs after session.closed is emitted). A session that starts while the relay is stopping is ended at once.
func (r *Relay) track(live *liveSession) func() {
	registry := &r.live
	registry.mu.Lock()
	if registry.sessions == nil {
		registry.sessions = map[*liveSession]struct{}{}
	}
	registry.sessions[live] = struct{}{}
	registry.addAssistLocked(live)
	stopping := registry.stopping
	registry.mu.Unlock()
	if stopping {
		go live.close(websocket.StatusGoingAway, messageRestarting, accessapi.EndRelayShutdown)
	}
	return func() {
		registry.mu.Lock()
		defer registry.mu.Unlock()
		delete(registry.sessions, live)
		if live.assistHandle != "" && registry.byAssist[live.assistHandle] == live {
			delete(registry.byAssist, live.assistHandle)
		}
		if registry.stopping && len(registry.sessions) == 0 && registry.drained != nil {
			close(registry.drained)
			registry.drained = nil
		}
	}
}

// messageRestarting is the close reason the browser sees when the relay stops.
const messageRestarting = "the relay is restarting"

// Shutdown ends every session the relay carries (close code 1001, reported as RELAY_SHUTDOWN) and waits until each
// handler has finished, its "relay closed" line logged and its session.closed event handed to the webhook, or until
// ctx ends; then it logs how many were left. Call it when the process stops, before the webhook is closed.
func (r *Relay) Shutdown(ctx context.Context) {
	registry := &r.live
	registry.mu.Lock()
	registry.stopping = true
	if len(registry.sessions) == 0 {
		registry.mu.Unlock()
		return
	}
	drained := make(chan struct{})
	registry.drained = drained
	sessions := make([]*liveSession, 0, len(registry.sessions))
	for live := range registry.sessions {
		sessions = append(sessions, live)
	}
	registry.mu.Unlock()
	closeEach(sessions, websocket.StatusGoingAway, messageRestarting, accessapi.EndRelayShutdown)

	select {
	case <-drained:
	case <-ctx.Done():
		registry.mu.Lock()
		left := len(registry.sessions)
		registry.mu.Unlock()
		r.logger.Warn("relay sessions not closed before stopping", "sessions", left)
	}
}
