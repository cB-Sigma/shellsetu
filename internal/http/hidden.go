package httpapi

import (
	"net/http"
	"slices"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// A server the mesh hides from a person's host list does not exist, as far as that person can tell: asked for by its
// ID it is refused as an ID nobody lists (refuseAsUnknown), typed as an address or chosen as a port it is refused as
// an address they may not reach (refuseHidden), and it is never named. The lists are read, and the gate asked, in
// the same way whatever is asked for, so the time an answer takes does not tell a hidden server from anything else.

// reasonListedHidden is the log's reason for a server the person may not see.
const reasonListedHidden = "listed_hidden"

// serverViews are the servers listed for a person before the mesh narrows them (listed: listedFor) and those of them
// the person may see (shown: the gate's Filter of them, as their host list shows them, targetsFor). gated says that a
// gate made shown, which then may hide what listed has.
type serverViews struct {
	listed, shown []Target
	gated         bool
}

// shows reports whether the person may see the server with that ID: always without a gate.
func (v serverViews) shows(id string) bool {
	return !v.gated || slices.ContainsFunc(v.shown, func(t Target) bool { return t.ID == id })
}

// configuredViews are SSH_TARGETS, all shown: what a person without sign-in may see.
func (r *Relay) configuredViews() serverViews {
	return serverViews{listed: r.ordered, shown: r.ordered}
}

// serverViewsFor reads the servers listed for who and those of them the gate lets the host list show. Without a gate
// both are the same list; without sign-in (who nil) both are SSH_TARGETS. With a gate it asks it every time, whatever
// is then looked for in the lists. When it cannot read them it has answered.
func (r *Relay) serverViewsFor(w http.ResponseWriter, req *http.Request, who *accessapi.Person) (serverViews, bool) {
	if who == nil || r.access == nil {
		return r.configuredViews(), true
	}
	listed, ok := r.listedFor(w, req, *who)
	if !ok {
		return serverViews{}, false
	}
	shown, ok := r.meshFilter(w, req, *who, listed)
	if !ok {
		return serverViews{}, false
	}
	return serverViews{listed: listed, shown: shown, gated: r.gate() != nil}, true
}

// ticketViews are the views a ticket for a listed server needs: with a gate, to know whether the person may see the
// server they ask for; on a chosen port, to know the servers that port must not turn into (chosenPortPin). Neither:
// nothing is read (the zero views hide nothing). They are read before the server is authorized, so that an ID
// nobody lists costs the access service and the gate what a hidden one does. When it cannot it has answered.
func (r *Relay) ticketViews(w http.ResponseWriter, req *http.Request, who accessapi.Person, port int) (serverViews, bool) {
	if r.gate() == nil && port == 0 {
		return serverViews{}, true
	}
	return r.serverViewsFor(w, req, &who)
}

// refuseAsUnknown answers a ticket for a server the person may not see as one for an ID nobody lists: with an access
// service, its refusal of a server it does not know (403 access_refused, NOT_A_SERVER: docs/ACCESS_SERVICE.md); with
// SSH_TARGETS or the mesh's own list, 404 unknown_target.
func (r *Relay) refuseAsUnknown(w http.ResponseWriter, who accessapi.Person, target Target) {
	r.logger.Info(logRefused, append([]any{"reason", reasonListedHidden, keyTarget, target.Name}, r.personFields(who)...)...)
	if r.access.Directory != nil && r.access.Discovery == nil {
		respond.JSON(w, http.StatusForbidden, RefusalBody{Code: codeAccessRefused, Reason: mesh.ReasonNotAServer, Message: messageNotFromDevice})
		return
	}
	respond.Refusal(w, http.StatusNotFound, codeUnknownTarget, messageUnknownTarget)
}

// refuseHidden answers for an address and port that are a server the relay knows of but the person may not see (the
// mesh hides it from their host list): exactly as for any address they may not reach, so that the answer says
// neither that it is listed nor what it is. The gate is asked about target as it is for any other address (mesh.go,
// meshAllows), and its refusal is the answer; should it allow target (its host list's answer was older), the
// refusal is the one it gives for an address it does not let the device reach. Without a gate (a server of
// SSH_TARGETS the access service does not list), that same refusal. who is nil without sign-in, where every known
// server is shown and this is never asked.
func (r *Relay) refuseHidden(w http.ResponseWriter, req *http.Request, who *accessapi.Person, target Target) {
	if who != nil && !r.meshAllows(w, req, *who, target) {
		return
	}
	respond.JSON(w, http.StatusForbidden, RefusalBody{Code: codeAccessRefused, Reason: mesh.ReasonNotReachable, Message: messageNotFromDevice})
}
