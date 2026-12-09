package httpapi

import (
	"net/http"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// An agent with a Workload Authorization Grant exchanges it for one of the relay's own access tokens (wag.go,
// internal/agentauth) and presents that as its bearer token. The relay checks it itself and knows the agent by the
// name WAG_CONFIG maps it to: "wag:<name>" stands where a person's sign-in name would, so that logs, events and the
// agent limits name the agent and no person. Such an agent is held to the agent policy (agents.go) and, besides, to
// its own mapping: the listed servers both allow, no addr: target, certificates for its own principal only, and
// nothing that is a person's (the AI suggestions, a person's keychain or connections, which take a person's token).

// codeAgentNotAllowed refuses an agent of the relay's something only a person may have.
const codeAgentNotAllowed = "agent_not_allowed"

// signedInAgent verifies one of the relay's access tokens and answers the agent it names, as signedIn answers a
// person. When it cannot it has answered 401, as for any token that is not good.
func (r *Relay) signedInAgent(w http.ResponseWriter, req *http.Request, token string) (accessapi.Person, oidc.Claims, bool) {
	agent, err := r.wag.VerifyAccessToken(token)
	if err != nil {
		r.logger.Debug("sign-in refused", "err", err)
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		respond.Refusal(w, http.StatusUnauthorized, codeSignInRequired, "this access token is not valid; exchange a new grant for one")
		return accessapi.Person{}, oidc.Claims{}, false
	}
	name := agentauth.SubjectPrefix + agent.Name
	who := accessapi.Person{Email: name, Agent: agent.Name, ClientAddress: clientAddress(req, r.access.TrustedProxies)}
	return who, oidc.Claims{Subject: name, User: name, Expires: agent.Expires, CLI: true, Agent: true}, true
}

// refuseRelayAgent answers 403 when who is an agent of the relay's, for what only a person may have; it reports
// whether it refused.
func (r *Relay) refuseRelayAgent(w http.ResponseWriter, who accessapi.Person, what string) bool {
	switch {
	case who.ViaClient != "":
		r.agentRefusal(w, who, http.StatusForbidden, codeViaClientNotAllowed, what+" is for people signed in themselves, not through a client")
		return true
	case who.Agent == "":
		return false
	}
	r.agentRefusal(w, who, http.StatusForbidden, codeAgentNotAllowed, what+" is for people, not agents")
	return true
}

// relayAgentTargets is the servers a relay agent's mapping lets it reach now; ok is false when it is no longer mapped.
func (r *Relay) relayAgentTargets(who accessapi.Person) ([]string, bool) {
	if r.wag == nil {
		return nil, false
	}
	agent, ok := r.wag.Mapped(who.Agent)
	return agent.Targets, ok
}

// relayAgentAllows: a relay agent's ticket is for a listed server its mapping allows (agentAllows has applied
// AGENT_TARGETS): never an addr: target. When it refuses it has answered.
func (r *Relay) relayAgentAllows(w http.ResponseWriter, who accessapi.Person, targetID string) bool {
	targets, mapped := r.relayAgentTargets(who)
	if !mapped || r.isPersonal(targetID) || !matchesAny(targets, targetID) {
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentTargetNotAllowed, "this agent may not reach this server")
		return false
	}
	return true
}

// relayAgentListed narrows the servers listed for a relay agent to those AGENT_TARGETS and its mapping both allow.
func (r *Relay) relayAgentListed(who accessapi.Person, listed []Target) []Target {
	targets, mapped := r.relayAgentTargets(who)
	policy := r.access.Agents
	kept := make([]Target, 0, len(listed))
	for _, target := range listed {
		if mapped && policy != nil && matchesAny(policy.Targets, target.ID) && matchesAny(targets, target.ID) {
			kept = append(kept, target)
		}
	}
	return kept
}

// relayAgentNeedsNoDirectory: an access service is asked about people; it states nothing about the relay's agents in
// this version, so with one configured they are refused. When it refuses it has answered.
func (r *Relay) relayAgentNeedsNoDirectory(w http.ResponseWriter, who accessapi.Person) bool {
	if who.Agent == "" || r.access.Directory == nil {
		return true
	}
	r.agentRefusal(w, who, http.StatusForbidden, codeAgentPolicyRequired, "the access service states no policy for this service's agents")
	return false
}

// relayAgentSigning is what a relay agent's certificate request asks the agents' issuer: its mapping now and what its
// access token said about its grant. ok is false when the token or the mapping no longer holds.
func (r *Relay) relayAgentSigning(req *http.Request) (*certs.Agent, bool) {
	agent, err := r.wag.VerifyAccessToken(bearerOf(req))
	if err != nil {
		return nil, false
	}
	return &certs.Agent{Name: agent.Name, Principal: agent.Principal, Registration: agent.Registration, Workspace: agent.Workspace,
		AgentID: agent.AgentID}, true
}
