package httpapi

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

const (
	// heartbeatEvery is how often the relay reports its sessions to the directory and learns which to cut. The access service
	// records a session as ended after 2 minutes without a report and asks about access again every minute, so
	// a cut reaches the browser within this interval.
	heartbeatEvery = 20 * time.Second
	// silenceLimit is how long the relay keeps recorded sessions open without an answered heartbeat. It is the access service's
	// own limit (session-silence-limit, 2 minutes): after it the access service has closed its record of them, so the relay
	// ends them too instead of carrying sessions nobody has on record.
	silenceLimit = 2 * time.Minute
	// directoryWait bounds one question to the directory.
	directoryWait = 10 * time.Second
	// maxUnreported bounds the ended sessions kept for a directory that does not answer.
	maxUnreported = 10 * accessapi.MaxPerHeartbeat
)

// liveSession is one relayed connection.
type liveSession struct {
	// id is the session's ID in the directory; empty when there is no directory.
	id string
	// localID names a personal connection in the relay's own log; the directory never sees it.
	localID string
	// eventID names a session that has neither of the two above in its events (events.go).
	eventID string
	target  Target
	// dialled is the address an agent's pinned session was dialled at (agents.go); empty otherwise.
	dialled  string
	socket   *websocket.Conn
	upstream net.Conn
	cancel   context.CancelFunc

	once sync.Once
	// ended is set once close has run: the session may still be registered while its handler finishes.
	ended atomic.Bool
	// assistHandle names the session in the page's AI requests (assist.go), and assistOwner is who opened it (a
	// person, or without sign-in a client address); both empty without AI suggestions.
	assistHandle string
	assistOwner  string
	// code and end say how the session ended: the close code the browser saw and the reason the directory is told.
	code websocket.StatusCode
	end  accessapi.EndReason
}

// close ends the session once: the first caller's reason stands.
func (s *liveSession) close(code websocket.StatusCode, text string, end accessapi.EndReason) {
	s.once.Do(func() {
		s.ended.Store(true)
		s.code, s.end = code, end
		_ = s.upstream.Close()
		// The close frame goes out before the context is cancelled: cancelling first tears the socket down
		// under it, and the browser then sees an abnormal closure (1006) instead of the code that says why.
		_ = s.socket.Close(code, text)
		s.cancel()
	})
}

// sessionBook is the relay's side of the directory's session record: the sessions it holds open, and the ended ones
// the directory has not been told about yet.
type sessionBook struct {
	heartbeatEvery time.Duration
	silenceLimit   time.Duration

	mu         sync.Mutex
	open       map[string]*liveSession
	unreported []accessapi.Closed
	// answered is when the directory last answered a heartbeat (or when the relay started).
	answered time.Time
}

func (b *sessionBook) add(live *liveSession) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open == nil {
		b.open = map[string]*liveSession{}
	}
	b.open[live.id] = live
}

// finished moves a recorded session from open to ended. A session without an ID was never recorded.
func (b *sessionBook) finished(live *liveSession, toServer, toBrowser int64) {
	if live.id == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.open, live.id)
	b.unreported = append(b.unreported, accessapi.Closed{SessionID: live.id, Reason: live.end, BytesToServer: toServer, BytesToBrowser: toBrowser})
	if extra := len(b.unreported) - maxUnreported; extra > 0 {
		b.unreported = b.unreported[extra:]
	}
}

// snapshot returns the open sessions' IDs and the ended sessions not yet reported.
func (b *sessionBook) snapshot() (open []string, ended []accessapi.Closed) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id := range b.open {
		open = append(open, id)
	}
	return open, append(ended, b.unreported...)
}

// reported forgets the first n ended sessions: the directory has them.
func (b *sessionBook) reported(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unreported = b.unreported[min(n, len(b.unreported)):]
}

// cut ends the open sessions with those IDs: the ones the directory listed. An empty or missing list ends nothing.
func (b *sessionBook) cut(ids []string, code websocket.StatusCode, text string, end accessapi.EndReason) int {
	b.mu.Lock()
	var sessions []*liveSession
	for _, id := range ids {
		if live, ok := b.open[id]; ok {
			sessions = append(sessions, live)
		}
	}
	b.mu.Unlock()
	return closeEach(sessions, code, text, end)
}

// cutAll ends every open session: the relay is stopping, or the directory has gone silent.
func (b *sessionBook) cutAll(code websocket.StatusCode, text string, end accessapi.EndReason) int {
	b.mu.Lock()
	sessions := make([]*liveSession, 0, len(b.open))
	for _, live := range b.open {
		sessions = append(sessions, live)
	}
	b.mu.Unlock()
	return closeEach(sessions, code, text, end)
}

// closeEach closes each session on its own goroutine: closing waits for the browser to acknowledge, and one that
// does not must not hold the others.
func closeEach(sessions []*liveSession, code websocket.StatusCode, text string, end accessapi.EndReason) int {
	for _, live := range sessions {
		go live.close(code, text, end)
	}
	return len(sessions)
}

// abandoned notes a session the directory may hold on record although the relay never carried it (the directory
// answered too late, or with a session the relay cannot carry): it is reported as ended, so that no record stays
// open for a session that does not exist.
func (b *sessionBook) abandoned(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unreported = append(b.unreported, accessapi.Closed{SessionID: id, Reason: accessapi.EndError})
}

func (b *sessionBook) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.open)
}

// record reports a new session to the directory, which decides once more whether it may run, before any byte is
// copied. It returns false, having closed the session, when the directory refuses it (close code 4004) or cannot be
// reached (4005). Without a directory there is nothing to record.
func (r *Relay) record(ctx context.Context, granted grant, live *liveSession) bool {
	if granted.personal {
		// Not the directory's to decide or to hold: the log is the record, under an ID of the relay's own.
		live.localID, _ = newSessionID()
		return true
	}
	if r.access == nil || r.access.Directory == nil {
		return true
	}
	id, err := newSessionID()
	if err == nil {
		openCtx, stop := context.WithTimeout(ctx, directoryWait)
		defer stop()
		session := accessapi.Session{
			SessionID: id, Person: granted.person, TargetID: live.target.ID, RelayInstance: r.access.Instance,
			// The page's claim, as the ticket holds it; empty fields are left out of the report altogether.
			CertificateSerial: granted.certificate.serial, CertificateFingerprint: granted.certificate.fingerprint,
			// Set only when this relay issued that certificate to this person; left out otherwise.
			CertificateVerified: granted.certificate.verified,
			// "cli" or "agent" (every agent session, whatever its client said); a browser's session is reported
			// without the field, as before it existed.
			ClientKind: granted.kind.reported(),
			// The port dialled; left out of the report on port 22, as before ports existed.
			Port: live.target.port(),
			// The person chose it (portchoice.go): the service's answer names its own port, not this one.
			PortChosen: granted.portChosen,
		}
		err = r.access.Directory.Open(openCtx, session, live.target.Host)
	}
	var refused *accessapi.Refused
	switch {
	case err == nil:
		live.id = id
		r.book.add(live)
		return true
	case errors.As(err, &refused):
		r.logger.Info("relay session refused by the access service", keyTarget, live.target.Name, "reason", refused.Reason)
		if refused.Recorded {
			r.book.abandoned(id)
		}
		live.close(closeAccessEnded, "the access service refused this session", accessapi.EndDisconnected)
	default:
		r.logger.Warn("relay session not recorded", keyTarget, live.target.Name, "err", err)
		// The directory may have recorded it and the answer got lost: say that it ended.
		if id != "" {
			r.book.abandoned(id)
		}
		live.close(closeAccessUnknown, "the access service can't be reached", accessapi.EndError)
	}
	return false
}

// Run keeps the directory informed and the mesh asked until ctx ends. With a directory, every heartbeatEvery it
// reports the open and ended sessions and cuts the ones the directory lists, and when ctx ends (the process is
// stopping) it ends every recorded session and reports that, within grace. With a mesh, it asks about the running
// sessions the mesh allowed every MeshRecheckEvery (mesh.go). It returns at once when there is neither.
func (r *Relay) Run(ctx context.Context, grace time.Duration) {
	if r.gate() != nil {
		var meshDone sync.WaitGroup
		meshDone.Add(1)
		go func() {
			defer meshDone.Done()
			r.runMesh(ctx)
		}()
		defer meshDone.Wait()
	}
	if r.access == nil || r.access.Directory == nil {
		if r.gate() != nil {
			<-ctx.Done()
		}
		return
	}
	r.book.mu.Lock()
	r.book.answered = time.Now()
	r.book.mu.Unlock()
	ticker := time.NewTicker(r.book.heartbeatEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.sayGoodbye(grace)
			return
		case <-ticker.C:
			r.heartbeat(ctx)
		}
	}
}

// heartbeat reports to the directory and acts on its answer. A directory that has not answered for silenceLimit no
// longer has these sessions on record, so they are ended.
func (r *Relay) heartbeat(ctx context.Context) {
	open, ended := r.book.snapshot()
	err := r.report(ctx, open, ended)
	r.book.mu.Lock()
	if err == nil {
		r.book.answered = time.Now()
	}
	silent := time.Since(r.book.answered)
	r.book.mu.Unlock()
	if err == nil {
		return
	}
	r.logger.Warn("relay heartbeat failed", "err", err, "open", len(open), "unreported", len(ended))
	if silent >= r.book.silenceLimit {
		if n := r.book.cutAll(closeAccessUnknown, "the access service has not answered for too long", accessapi.EndError); n > 0 {
			r.logger.Warn("relay sessions ended: the access service has not answered", "sessions", n)
		}
	}
}

// report sends the sessions in heartbeats of at most accessService.MaxPerHeartbeat open and ended ones, cutting what each
// answer lists. With nothing to say it says nothing.
func (r *Relay) report(ctx context.Context, open []string, ended []accessapi.Closed) error {
	for len(open) > 0 || len(ended) > 0 {
		openPart := open[:min(len(open), accessapi.MaxPerHeartbeat)]
		endedPart := ended[:min(len(ended), accessapi.MaxPerHeartbeat)]
		beatCtx, stop := context.WithTimeout(ctx, directoryWait)
		cut, err := r.access.Directory.Heartbeat(beatCtx, r.access.Instance, openPart, endedPart)
		stop()
		if err != nil {
			return err
		}
		r.book.reported(len(endedPart))
		if n := r.book.cut(cut, closeAccessEnded, "your access to this server was ended", accessapi.EndDisconnected); n > 0 {
			r.logger.Info("relay sessions cut by the access service", "sessions", n)
		}
		open, ended = open[len(openPart):], ended[len(endedPart):]
	}
	return nil
}

// sayGoodbye ends every recorded session because the relay is stopping, and tells the directory.
func (r *Relay) sayGoodbye(grace time.Duration) {
	r.book.cutAll(websocket.StatusGoingAway, messageRestarting, accessapi.EndRelayShutdown)
	deadline := time.Now().Add(grace)
	for r.book.count() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ctx, stop := context.WithDeadline(context.Background(), deadline.Add(time.Second))
	defer stop()
	_, ended := r.book.snapshot()
	if err := r.report(ctx, nil, ended); err != nil {
		r.logger.Warn("relay could not report its sessions before stopping", "err", err, "unreported", len(ended))
	}
}

// SetDirectoryTiming changes how often the relay reports to the directory and how long it keeps sessions without an
// answer. For tests and the end-to-end suite's server, which cannot wait 20 seconds for a cut; call it before Run.
func (r *Relay) SetDirectoryTiming(heartbeat, silence time.Duration) {
	r.book.mu.Lock()
	defer r.book.mu.Unlock()
	r.book.heartbeatEvery, r.book.silenceLimit = heartbeat, silence
}
