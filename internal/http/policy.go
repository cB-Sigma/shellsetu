package httpapi

import (
	"context"
	"net/http"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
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
// for anything but a yes, 503 policy_unavailable when no answer could be had. It answers the decision too (a yes when
// there is no point).
func (r *Relay) policyAllows(w http.ResponseWriter, req *http.Request, ask policy.Ask) (policy.Decision, bool) {
	if r.access.Policy == nil {
		return policy.Decision{Allowed: true}, true
	}
	decision := r.access.Policy.Decide(req.Context(), ask)
	switch {
	case decision.Allowed:
		return decision, true
	case decision.Unavailable:
		respondPolicyUnavailable(w)
	default:
		respond.Refusal(w, http.StatusForbidden, codePolicyDenied, "the access policy does not allow this")
	}
	return decision, false
}

// respondPolicyUnavailable answers 503 policy_unavailable: the point could not be asked (or must be, and cannot).
func respondPolicyUnavailable(w http.ResponseWriter) {
	respond.Refusal(w, http.StatusServiceUnavailable, codePolicyUnavailable, "the access policy cannot be asked right now; try again shortly")
}

// policyAsk is what the decision point is asked when who, in a session of kind, wants action on resource: an agent of
// the relay's by its name, a person via a client or signed in themselves by their user ID (which the point is told
// as an HMAC unless configured otherwise), with the client and registration where there is one, and client_kind
// "agent" for the agent app's token, the one kind a credential proves.
func (r *Relay) policyAsk(who accessapi.Person, kind sessionKind, action string, resource policy.Resource) policy.Ask {
	ask := policy.Ask{SubjectType: policy.SubjectUser, Name: who.Email, Action: action, Resource: resource}
	switch {
	case who.Agent != "":
		ask.SubjectType = policy.SubjectAgent
		if agent, ok := r.wag.Mapped(who.Agent); ok {
			ask.Context.ClientID, ask.Context.Registration = agent.Registration, agent.Registration
		}
	case who.ViaClient != "":
		ask.SubjectType, ask.Context.ClientID = policy.SubjectUserViaClient, who.ViaClient
	case kind.credential:
		// Only what the credential proves: the agent app's token. What a client says of itself (browser, cli) is
		// not told: it is the client's word.
		ask.Context.ClientKind = string(clientAgent)
	}
	return ask
}

// connectAsk is the decision point's question for held, the ticket about to be issued: what will be dialled, never
// what the request spelled. A listed server by its ID; a personal connection by its address as the relay reads and
// dials it ("addr:" and sshaddr.PersonalText: one spelling for each address and port, so "addr:::ffff:192.0.2.10" is
// asked about as "addr:192.0.2.10"); and the port dialled, in every case.
func (r *Relay) connectAsk(who accessapi.Person, kind sessionKind, held ticket) policy.Ask {
	id := held.target.ID
	if held.personal {
		id = personalPrefix + held.target.Name
	}
	ask := r.policyAsk(who, kind, policy.ActionConnect, policy.Resource{Type: policy.ResourceTarget, ID: id})
	ask.Context.Personal, ask.Context.Port = held.personal, held.target.port()
	return ask
}

// certificateAsk is the decision point's question for request's certificate from issuer, with the principals it
// will be signed for where the relay knows them (signedPrincipals).
func (r *Relay) certificateAsk(ctx context.Context, who accessapi.Person, kind sessionKind, issuer string, request certs.Request) policy.Ask {
	ask := r.policyAsk(who, kind, policy.ActionIssueCertificate, policy.Resource{Type: policy.ResourceCertificateIssuer, ID: issuer})
	ask.Context.Principals = r.signedPrincipals(ctx, issuer, request)
	return ask
}

// signedPrincipals are the principals issuer signs request's certificate for, where the relay knows them: an agent's
// one mapped principal (whatever it asked for); with the gateway signing for a person via a client, those asked for
// that the mapping gives (agentauth.AskedOf); with the relay's own CA, exactly those asked for. Nil otherwise: Vault,
// OpenBao and step-ca sign what their role or provisioner grants, and the local CA asked for none signs what its
// policy grants, neither of which the relay knows before it signs.
func (r *Relay) signedPrincipals(ctx context.Context, issuer string, request certs.Request) []string {
	switch {
	case request.Agent != nil:
		return []string{request.Agent.Principal}
	case issuer == agentauth.GatewaySSHName && request.Client != "":
		person, err := r.wag.VerifyPerson(ctx, request.IDToken)
		if err != nil {
			return nil
		}
		return agentauth.AskedOf(person.Principals, request.Principals)
	case issuer == certs.NameLocal:
		return request.Principals
	}
	return nil
}
