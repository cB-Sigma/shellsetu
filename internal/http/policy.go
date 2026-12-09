package httpapi

import (
	"net/http"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/policy"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// The refusals of the external policy (POLICY_DECISION_POINT).
const (
	// codePolicyDenied: the policy decision point did not say yes (403).
	codePolicyDenied = "policy_denied"
	// codePolicyUnavailable: it could not be asked, or did not answer usably (503).
	codePolicyUnavailable = "policy_unavailable"
)

// policyAllows asks the external policy decision point (Access.Policy), when there is one, about ask: after every
// rule of the relay's own has allowed it, so it can only narrow. When it refuses it has answered: 403 policy_denied
// for anything but a yes, 503 policy_unavailable when no answer could be had.
func (r *Relay) policyAllows(w http.ResponseWriter, req *http.Request, ask policy.Ask) bool {
	if r.access.Policy == nil {
		return true
	}
	decision := r.access.Policy.Decide(req.Context(), ask)
	switch {
	case decision.Allowed:
		return true
	case decision.Unavailable:
		respond.Refusal(w, http.StatusServiceUnavailable, codePolicyUnavailable, "the access policy cannot be asked right now; try again shortly")
	default:
		respond.Refusal(w, http.StatusForbidden, codePolicyDenied, "the access policy does not allow this")
	}
	return false
}

// policyAsk is what the decision point is asked when who, in a session of kind, wants action on resource: an agent of
// the relay's by its name, a person via a client or signed in themselves by their user ID (which the point is told
// as an HMAC unless configured otherwise), with the client and registration where there is one.
func (r *Relay) policyAsk(who accessapi.Person, kind sessionKind, action string, resource policy.Resource) policy.Ask {
	ask := policy.Ask{SubjectType: policy.SubjectUser, Name: who.Email, Action: action, Resource: resource,
		Context: policy.Context{ClientKind: kind.claimed.logged()}}
	if kind.agent() {
		ask.Context.ClientKind = string(clientAgent)
	}
	switch {
	case who.Agent != "":
		ask.SubjectType, ask.Context.ClientKind = policy.SubjectAgent, ""
		if agent, ok := r.wag.Mapped(who.Agent); ok {
			ask.Context.ClientID, ask.Context.Registration = agent.Registration, agent.Registration
		}
	case who.ViaClient != "":
		ask.SubjectType, ask.Context.ClientID, ask.Context.ClientKind = policy.SubjectUserViaClient, who.ViaClient, ""
	}
	return ask
}

// connectAsk is the decision point's question for a ticket to targetID: a listed server, or a personal address.
func (r *Relay) connectAsk(who accessapi.Person, kind sessionKind, targetID string) policy.Ask {
	ask := r.policyAsk(who, kind, policy.ActionConnect, policy.Resource{Type: policy.ResourceTarget, ID: targetID})
	ask.Context.Personal = strings.HasPrefix(targetID, personalPrefix)
	return ask
}

// certificateAsk is the decision point's question for a certificate from issuer: for the principals asked (an
// agent of the relay's: its one principal).
func (r *Relay) certificateAsk(who accessapi.Person, kind sessionKind, issuer string, principals []string) policy.Ask {
	ask := r.policyAsk(who, kind, policy.ActionIssueCertificate, policy.Resource{Type: policy.ResourceCertificateIssuer, ID: issuer})
	ask.Context.Principals = principals
	if who.Agent != "" {
		if agent, ok := r.wag.Mapped(who.Agent); ok {
			ask.Context.Principals = []string{agent.Principal}
		}
	}
	return ask
}
