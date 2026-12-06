package httpapi

import (
	"net/http"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// Discovery (internal/mesh, Source; docs/GUIDE.md "Servers found in the mesh"): the servers are read from the mesh in place
// of SSH_TARGETS or the access service. The list is the source's (at most MESH_CACHE_TTL old) narrowed by the gate as
// any other list is; a ticket finds its server in a list at most a few seconds old (mesh.CheckReuse), so a server
// that list no longer holds is unknown (404) and never dialled, and the gate is then asked about it as about any
// other. A list that cannot be read refuses the whole host list and every ticket (503), never shows one partial.

// discoveryUsable: discovery comes with its gate and without an access service (internal/config allows nothing else;
// set otherwise, nothing is listed or opened). When it is not, it has answered.
func (r *Relay) discoveryUsable(w http.ResponseWriter) bool {
	if r.access.Gate == nil || r.access.Directory != nil || r.access.Gate.Name() != r.access.Discovery.Name() {
		respond.Refusal(w, http.StatusServiceUnavailable, codeMisconfigured, messageMisconfigured)
		return false
	}
	return true
}

// discovered lists the servers found in the mesh, before the gate narrows them. When it cannot, it has answered.
func (r *Relay) discovered(w http.ResponseWriter, req *http.Request, who accessapi.Person) ([]Target, bool) {
	if !r.discoveryUsable(w) {
		return nil, false
	}
	found, err := r.access.Discovery.Targets(req.Context(), who)
	if err != nil {
		r.refuseForMesh(w, req, who, "", err)
		return nil, false
	}
	targets := make([]Target, 0, len(found))
	for _, target := range found {
		targets = append(targets, Target(target))
	}
	// Names are told apart only after the gate has narrowed the list (targetsFor): by what the person can see.
	return targets, true
}

// discoveredTarget finds the server a ticket is for in the latest list (mesh.Source.Lookup). When it is not there, or
// no list can be read, it has answered.
func (r *Relay) discoveredTarget(w http.ResponseWriter, req *http.Request, who accessapi.Person, targetID string) (Target, bool) {
	if !r.discoveryUsable(w) {
		return Target{}, false
	}
	found, ok, err := r.access.Discovery.Lookup(req.Context(), who, targetID)
	switch {
	case err != nil:
		r.refuseForMesh(w, req, who, "", err)
		return Target{}, false
	case !ok:
		respond.Refusal(w, http.StatusNotFound, codeUnknownTarget, messageUnknownTarget)
		return Target{}, false
	}
	return Target(found), true
}
