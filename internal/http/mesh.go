package httpapi

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// The mesh access check (internal/mesh, docs/GUIDE.md "Mesh access check (NetBird)") is asked at four points, whatever the
// servers come from (SSH_TARGETS, the access service, a personal connection), always after the relay's own decision,
// so that it can only take access away:
//
//  1. the host list (targetsFor): Gate.Filter; an error refuses the whole list;
//  2. a ticket (issueTicket, after authorize or personalTarget): Gate.Check;
//  3. the session (connect), before port 22 is dialled: Gate.Check again;
//  4. running sessions (Run): Gate.Recheck every MeshRecheckEvery; a "no" cuts the session (4004), and a session
//     the mesh has not confirmed for MeshSilenceLimit is cut too (4005). Each session is confirmed on its own.
//
// And for a certificate (issueCertificate): Gate.CheckDevice, the device and its owner with no server in question.

// keyProvider is the log field that names the mesh.
const keyProvider = "provider"

// keyErr is the log field that says why the mesh was not asked.
const keyErr = "err"

// messageMeshUnavailable is the refusal while the mesh cannot be asked.
const messageMeshUnavailable = "the network's access rules can't be checked right now; try again shortly"

// messageNotFromDevice is the refusal of a server or address the person may not reach, by the access service or the
// mesh (and of a server the person may not see, personal.go, refuseHidden).
const messageNotFromDevice = "you may not reach this from this device"

// closeMeshUnchecked is the close reason of a session the mesh could not be asked about.
const closeMeshUnchecked = "the network's access rules can't be checked"

// logMeshUnreachable is the line for a mesh that could not be asked.
const logMeshUnreachable = "mesh unreachable"

// logMeshPersonal is the line for a question the mesh was not asked for one person's own reason (mesh.ErrPersonal):
// their request limit, or more devices than are asked about. It says nothing of the mesh, so it is no WARN.
const logMeshPersonal = "mesh unavailable to a person"

// meshWarnEvery keeps the "mesh unreachable" lines of tickets, host lists, sessions opening and certificates to one
// per interval: anyone signed in can ask as often as they like while the mesh is down.
const meshWarnEvery = 10 * time.Second

// warnEvery lets one log line through per interval.
type warnEvery struct {
	mu   sync.Mutex
	last time.Time
}

func (w *warnEvery) allow(now time.Time, every time.Duration) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.last.IsZero() && now.Sub(w.last) < every {
		return false
	}
	w.last = now
	return true
}

// warnMeshUnreachable writes "mesh unreachable" for a person's request, at most once per meshWarnEvery; for a
// reason of that person's own, "mesh unavailable to a person" instead (INFO, as often). Nothing when the request was
// given up (ctx, the request's or the socket's, is done: a closed tab, an aborted request): the question was cut
// short by the caller, which says nothing about the mesh.
func (r *Relay) warnMeshUnreachable(ctx context.Context, gate mesh.Gate, who accessapi.Person, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, mesh.ErrPersonal) {
		if r.meshPersonLogged.allow(time.Now(), meshWarnEvery) {
			r.logger.Info(logMeshPersonal, append([]any{keyProvider, gate.Name(), keyErr, err}, r.personFields(who)...)...)
		}
		return
	}
	if r.meshWarned.allow(time.Now(), meshWarnEvery) {
		r.logger.Warn(logMeshUnreachable, keyProvider, gate.Name(), keyErr, err)
	}
}

// gate returns the mesh access check; nil when there is none.
func (r *Relay) gate() mesh.Gate {
	if r.access == nil || r.access.Broken {
		return nil
	}
	return r.access.Gate
}

// refuseForMesh answers for a gate's error: 403 with its reason when it said no, 503 when it could not be asked. The
// bodies are those of the access service's refusals, which the page already explains.
func (r *Relay) refuseForMesh(w http.ResponseWriter, req *http.Request, who accessapi.Person, target string, err error) {
	var refused *accessapi.Refused
	if errors.As(err, &refused) {
		r.logMeshRefused(who, target, refused.Reason)
		respond.JSON(w, http.StatusForbidden, RefusalBody{Code: codeAccessRefused, Reason: refused.Reason, Message: messageNotFromDevice})
		return
	}
	r.warnMeshUnreachable(req.Context(), r.access.Gate, who, err)
	respond.Refusal(w, http.StatusServiceUnavailable, codeAccessUnavailable, messageMeshUnavailable)
}

// logMeshRefused writes the line for a gate's "no"; target is empty for the host list.
func (r *Relay) logMeshRefused(who accessapi.Person, target, reason string) {
	fields := []any{keyProvider, r.access.Gate.Name(), "reason", reason}
	if target != "" {
		fields = append(fields, keyTarget, target)
	}
	r.logger.Info("mesh refused", append(fields, r.personFields(who)...)...)
}

// meshFilter narrows the host list; when it cannot, it has answered.
func (r *Relay) meshFilter(w http.ResponseWriter, req *http.Request, who accessapi.Person, targets []Target) ([]Target, bool) {
	gate := r.gate()
	if gate == nil {
		return targets, true
	}
	r.meshAsked(req, who)
	asked := make([]mesh.Target, 0, len(targets))
	for _, target := range targets {
		asked = append(asked, mesh.Target(target))
	}
	kept, err := gate.Filter(req.Context(), who, asked)
	if err != nil {
		r.refuseForMesh(w, req, who, "", err)
		return nil, false
	}
	// Only what was listed, as it was listed, in its order: whatever the gate returns, it can only take away.
	allowed := make(map[mesh.Target]bool, len(kept))
	for _, target := range kept {
		allowed[target] = true
	}
	narrowed := make([]Target, 0, len(kept))
	for _, target := range targets {
		if allowed[mesh.Target(target)] {
			narrowed = append(narrowed, target)
		}
	}
	return narrowed, true
}

// meshAllows asks the gate about a ticket; when it says no or cannot be asked, it has answered.
func (r *Relay) meshAllows(w http.ResponseWriter, req *http.Request, who accessapi.Person, target Target) bool {
	gate := r.gate()
	if gate == nil {
		return true
	}
	r.meshAsked(req, who)
	if err := gate.Check(req.Context(), who, mesh.Target(target)); err != nil {
		r.refuseForMesh(w, req, who, target.Name, err)
		return false
	}
	return true
}

// meshKnowsDevice asks the gate, for a certificate, whether the person signs in from a device of theirs (no server
// is in question); when it says no or cannot be asked, it has answered.
func (r *Relay) meshKnowsDevice(w http.ResponseWriter, req *http.Request, who accessapi.Person) bool {
	gate := r.gate()
	if gate == nil {
		return true
	}
	r.meshAsked(req, who)
	if err := gate.CheckDevice(req.Context(), who); err != nil {
		r.refuseForMesh(w, req, who, "", err)
		return false
	}
	return true
}

// meshAdmits asks the gate once more as the session opens, before port 22 is dialled. It returns false, having
// closed the WebSocket, when the gate says no (4004) or cannot be asked (4005); nothing was dialled or recorded.
func (r *Relay) meshAdmits(ctx context.Context, granted grant, socket *websocket.Conn) bool {
	gate := r.gate()
	if gate == nil {
		return true
	}
	err := gate.Check(ctx, granted.person, mesh.Target(granted.target))
	var refused *accessapi.Refused
	switch {
	case err == nil:
		return true
	case errors.As(err, &refused):
		r.logMeshRefused(granted.person, granted.target.Name, refused.Reason)
		_ = socket.Close(closeAccessEnded, "the network's access rules refused this session")
	default:
		r.warnMeshUnreachable(ctx, gate, granted.person, err)
		_ = socket.Close(closeAccessUnknown, closeMeshUnchecked)
	}
	return false
}

// meshAsked is said before each question to the gate about a request: the warnings about what makes the mesh
// refuse everyone, once each.
func (r *Relay) meshAsked(req *http.Request, who accessapi.Person) {
	r.warnUntrustedProxy(req)
	if who.Identity == "" {
		r.identityWarned.Do(func() {
			r.logger.Warn("a sign-in carries no identity the mesh can match: check MESH_IDENTITY_CLAIM and MESH_REQUIRE_EMAIL_VERIFIED")
		})
	}
}

// warnUntrustedProxy says once (per relay) that requests carry X-Forwarded-For from an address that is not a trusted proxy: the
// mesh then sees the proxy's address, not the device's, and refuses everyone (DEVICE_UNKNOWN). The header is still
// not believed.
func (r *Relay) warnUntrustedProxy(req *http.Request) {
	if req.Header.Get("X-Forwarded-For") == "" || isTrusted(parseAddress(req.RemoteAddr), r.access.TrustedProxies) {
		return
	}
	r.proxyWarned.Do(func() {
		r.logger.Warn("TRUSTED_PROXIES does not name the proxy in front: the mesh sees the proxy's address, not the device's")
	})
}

// gatedSession is a running session the gate is asked about again.
type gatedSession struct {
	live   *liveSession
	person accessapi.Person
	// confirmed is when the gate last allowed it.
	confirmed time.Time
}

// gatedBook holds the running sessions the gate allowed, by the relay's own ID for them.
type gatedBook struct {
	mu   sync.Mutex
	open map[string]*gatedSession
}

// trackGated adds a session the gate allowed (meshAdmits) to those asked about again; the function it returns
// removes it. Nothing without a gate.
func (r *Relay) trackGated(granted grant, live *liveSession) func() {
	if r.gate() == nil {
		return func() {
			// No gate: nothing was added.
		}
	}
	id, err := newSessionID()
	if err != nil {
		// No ID, no recheck: a gated session is carried only while it can be asked about again.
		live.close(closeAccessUnknown, closeMeshUnchecked, accessapi.EndError)
		return func() {
			// Nothing was added.
		}
	}
	book := &r.gated
	book.mu.Lock()
	defer book.mu.Unlock()
	if book.open == nil {
		book.open = map[string]*gatedSession{}
	}
	book.open[id] = &gatedSession{live: live, person: granted.person, confirmed: time.Now()}
	return func() {
		book.mu.Lock()
		defer book.mu.Unlock()
		delete(book.open, id)
	}
}

// snapshot lists the sessions to ask about.
func (b *gatedBook) snapshot() []mesh.LiveRef {
	b.mu.Lock()
	defer b.mu.Unlock()
	refs := make([]mesh.LiveRef, 0, len(b.open))
	for id, session := range b.open {
		refs = append(refs, mesh.LiveRef{ID: id, Person: session.person, Target: mesh.Target(session.live.target)})
	}
	return refs
}

// confirm notes that the gate allowed these sessions, with the time its round started (the answer is no younger).
func (b *gatedBook) confirm(ids []string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, id := range ids {
		if session, ok := b.open[id]; ok {
			session.confirmed = at
		}
	}
}

// cut ends the sessions with these IDs.
func (b *gatedBook) cut(ids []string) int {
	b.mu.Lock()
	sessions := make([]*liveSession, 0, len(ids))
	for _, id := range ids {
		if session, ok := b.open[id]; ok {
			sessions = append(sessions, session.live)
		}
	}
	b.mu.Unlock()
	return closeEach(sessions, closeAccessEnded, "your access to this server was ended", accessapi.EndDisconnected)
}

// cutSilent ends the sessions not confirmed for limit, and returns how many and the longest silence among them.
func (b *gatedBook) cutSilent(limit time.Duration, now time.Time) (int, time.Duration) {
	b.mu.Lock()
	var sessions []*liveSession
	var longest time.Duration
	for _, session := range b.open {
		if silent := now.Sub(session.confirmed); silent >= limit {
			sessions = append(sessions, session.live)
			longest = max(longest, silent)
		}
	}
	b.mu.Unlock()
	return closeEach(sessions, closeAccessUnknown, "the network's access rules have not been confirmed for too long", accessapi.EndError), longest
}

// meshTiming is how often running sessions are asked about again, and how long they last unconfirmed.
func (a *Access) meshTiming() (every, silence time.Duration) {
	every, silence = a.MeshRecheckEvery, a.MeshSilenceLimit
	if every <= 0 {
		every = mesh.DefaultRecheckEvery
	}
	if silence <= 0 {
		silence = mesh.SilenceLimitFor(every)
	}
	return every, silence
}

// runMesh asks about the running sessions every MeshRecheckEvery until ctx ends.
func (r *Relay) runMesh(ctx context.Context) {
	every, silence := r.access.meshTiming()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.recheckMesh(ctx, silence)
		}
	}
}

// recheckMesh asks once: it cuts what the gate refuses, confirms what it allows, and cuts each session it has not
// confirmed for silence, as of the round's start: a slow round never ends a session it has just allowed. A session
// the gate did not answer for ages on its own; the others are not touched by it.
func (r *Relay) recheckMesh(ctx context.Context, silence time.Duration) {
	gate := r.access.Gate
	refs := r.gated.snapshot()
	if len(refs) == 0 {
		return
	}
	started := time.Now()
	result := gate.Recheck(ctx, refs)
	if ctx.Err() != nil {
		return
	}
	if n := r.gated.cut(result.Cut); n > 0 {
		r.logger.Info("relay sessions cut by the mesh", keyProvider, gate.Name(), "sessions", n)
	}
	r.gated.confirm(result.Allowed, started)
	switch {
	case errors.Is(result.Err, mesh.ErrPersonal):
		// The round's only reason is one person's own (Gate.Recheck prefers any other): the mesh answered.
		r.logger.Info(logMeshPersonal, keyProvider, gate.Name(), keyErr, result.Err)
	case result.Err != nil:
		r.logger.Warn(logMeshUnreachable, keyProvider, gate.Name(), keyErr, result.Err)
	}
	if n, silent := r.gated.cutSilent(silence, started); n > 0 {
		r.logger.Warn("relay sessions ended: the mesh has not answered", keyProvider, gate.Name(), "sessions", n, "silent_for", silent.Round(time.Second).String())
	}
}
