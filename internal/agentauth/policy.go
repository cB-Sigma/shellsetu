package agentauth

import (
	"context"
	"strings"

	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/policy"
)

// Why the external policy refused a token (wag.Error's Reason, in the "WAG refused" and "ID-JAG refused" lines).
const (
	// ReasonPolicyDenied: the policy decision point did not say yes (no, undefined, not a boolean).
	ReasonPolicyDenied wag.Reason = "policy_denied"
	// ReasonPolicyUnavailable: the policy decision point could not be asked, or did not answer usably.
	ReasonPolicyUnavailable wag.Reason = "policy_unavailable"
)

// policyAllows asks the external policy decision point (POLICY_DECISION_POINT), when there is one, whether the token
// ask describes may be issued; it is asked after every rule of the relay's own and before the grant is spent, so a
// refusal leaves the grant unused. A no is invalid_grant (400); no answer is temporarily_unavailable (503, try
// again). Nil when it allows.
func (a *Authority) policyAllows(ctx context.Context, ask policy.Ask) error {
	if a.policy == nil {
		return nil
	}
	decision := a.policy.Decide(ctx, ask)
	switch {
	case decision.Allowed:
		return nil
	case decision.Unavailable:
		return &wag.Error{Code: ErrorTemporarilyUnavailable, Reason: ReasonPolicyUnavailable, Actor: wag.ActorAdministrator,
			Description: "the access policy cannot be asked right now; the grant has not been used, so present it again shortly"}
	}
	return &wag.Error{Code: wag.CodeInvalidGrant, Reason: ReasonPolicyDenied, Actor: wag.ActorAdministrator,
		Description: "the access policy does not allow this token (" + decision.Reason + ")"}
}

// Policy is the external policy decision point asked before each token is issued (Options.Policy); nil when off.
func (a *Authority) Policy() *policy.Point {
	if a == nil {
		return nil
	}
	return a.policy
}

// tokenAsk is what the policy decision point is asked about a token: subjectType named name, for resource.
func tokenAsk(subjectType, name, resource string, context policy.Context) policy.Ask {
	return policy.Ask{SubjectType: subjectType, Name: name, Action: policy.ActionIssueToken,
		Resource: policy.Resource{Type: policy.ResourceMCP, ID: resource}, Context: context}
}

// scopeList is a space-separated scope as a list (none for an empty one).
func scopeList(scope string) []string { return strings.Fields(scope) }
