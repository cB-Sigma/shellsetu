package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// An agent's session is one an AI agent asks for: the client says so (clientKind "agent", which may narrow what a
// request gets and never widens it), or the credential does (a token of the agent app, OIDC_AGENT_CLIENT_ID, whatever
// the client says). Every agent session is held to AgentPolicy, the relay's own outer bound (docs/GUIDE.md, "Agents"):
// which listed servers (by the ID asked for), which addresses, how long, how many and how often. An access service
// can only narrow it, and is asked only about what it already allows.
//
// The core controls reach and time, not privilege: an agent that logs in with the person's own key or certificate is
// that person on the server. A separate agent CA and a restricted server account (a certificate issuer's agent path,
// Access.AgentCertificates) are what bound privilege; without one the relay signs no certificate for an agent.

// AgentPolicy is the relay's agent policy (config.Agents). A nil *AgentPolicy refuses every agent session.
type AgentPolicy struct {
	// Targets are the IDs, or path.Match patterns, of the listed servers agents may reach, matched against the ID
	// asked for. Never applied to addr: targets.
	Targets []string
	// Networks are the only rule for addr: targets and, when set, bound the addresses dialled for listed ones
	// (resolved once, at ticket time; only the addresses inside are dialled).
	Networks []netip.Prefix
	// MaxSession ends an agent session at this age (close code 4006).
	MaxSession time.Duration
	// MaxPerPerson and MaxSessions bound the agent sessions at once, per person and on this relay (per replica).
	MaxPerPerson int
	MaxSessions  int
	// TicketsPerMinute and CertificatesPerMinute bound one person's agent tickets and certificate requests.
	TicketsPerMinute      int
	CertificatesPerMinute int
	// RequireAccessPolicy refuses agents where an access service is configured but states no policy for them. The
	// access service of this version states none (its agent fields are a later integration), so with a Directory
	// and this set, agent sessions are refused. Without a Directory it changes nothing.
	RequireAccessPolicy bool

	once         sync.Once
	tickets      signingLimit
	certificates signingLimit
	live         agentCount
}

// limits makes the rate limiters from the settings, once.
func (p *AgentPolicy) limits() {
	p.once.Do(func() {
		p.tickets.per, p.certificates.per = p.TicketsPerMinute, p.CertificatesPerMinute
	})
}

// The refusal codes of the agent policy.
const (
	codeAgentAccessOff         = "agent_access_off"
	codeAgentTargetNotAllowed  = "agent_target_not_allowed"
	codeAgentNetworkNotAllowed = "agent_network_not_allowed"
	codeAgentLimit             = "agent_limit"
	codeAgentPolicyRequired    = "agent_access_policy_required"
	codeAgentCertificatesOff   = "agent_certificates_off"
	codeTargetUnresolved       = "target_unresolved"
)

// closeAgentLimit: an agent session reached AGENT_MAX_SESSION ("agent session limit"; 4004 stays the access
// service's).
const closeAgentLimit websocket.StatusCode = 4006

// endAgentMaxSession is the session.closed event's endReason for closeAgentLimit (the access service is told
// TIMEOUT).
const endAgentMaxSession = "AGENT_MAX_SESSION"

// keySubject is the log key of the person's stable ID at the issuer (accessService.Person.Principal) on agent lines.
const keySubject = "subject"

// subjectFields are the subject field of an agent line: left out when the token named no stable ID.
func subjectFields(principal string) []any {
	if principal == "" {
		return nil
	}
	return []any{keySubject, principal}
}

// agentKey is who agent limits are kept per: the person's stable ID at the issuer, which a sign-in address (that an
// administrator can change, or give to another) is not. The address only where a token has no such ID.
func agentKey(who accessapi.Person) string {
	if who.Principal != "" {
		return "principal:" + who.Principal
	}
	return "user:" + who.Email
}

// keyCredentialKind is the log key that says what the credential is: agent (the agent app's token) or person.
const keyCredentialKind = "credential_kind"

// logAgentRefused is the log line of a refusal by the agent policy.
const logAgentRefused = "agent refused"

// resolveWait bounds the one resolution of a listed server's name for an agent.
const resolveWait = 5 * time.Second

// Resolver looks a host name up: its IPv4 and IPv6 addresses. Tests replace it; production uses the system's.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

func systemResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// sessionKind is who a request is for: what the client said, and whether the credential is the agent app's.
type sessionKind struct {
	claimed clientKind
	// credential: the token is the agent app's (oidc.Claims.Agent).
	credential bool
}

// agent: the agent policy applies.
func (k sessionKind) agent() bool { return k.credential || k.claimed == clientAgent }

// reported is the kind the access service is told: "agent" for every agent session, whatever the client said (an
// agent app's token that says cli is an agent's session to the service too); otherwise the claim, a browser's left out.
func (k sessionKind) reported() string {
	if k.agent() {
		return string(clientAgent)
	}
	return k.claimed.reported()
}

// credentialKind is what the log and the events call the credential.
func (k sessionKind) credentialKind() string {
	if k.credential {
		return string(clientAgent)
	}
	return "person"
}

// kindOf reads the session's kind from the client's claim and the verified token. An agent credential that says it
// is a browser is refused with 400: no page signs in with the agent app.
func kindOf(w http.ResponseWriter, claimed clientKind, claims oidc.Claims) (sessionKind, bool) {
	kind := sessionKind{claimed: claimed, credential: claims.Agent}
	if kind.credential && claimed == clientBrowser {
		respond.Refusal(w, http.StatusBadRequest, codeClientKindInvalid, `an agent's token cannot say it is a browser; send clientKind "agent" or "cli"`)
		return sessionKind{}, false
	}
	return kind, true
}

// agentRefusal answers a refusal by the agent policy and logs it.
func (r *Relay) agentRefusal(w http.ResponseWriter, who accessapi.Person, status int, code, message string) {
	fields := append(append([]any{"reason", code}, subjectFields(who.Principal)...), r.personFields(who)...)
	r.logger.Info(logAgentRefused, fields...)
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", strconv.Itoa(int(signingWindow.Seconds())))
	}
	respond.Refusal(w, status, code, message)
}

// agentAllows applies the agent policy to a ticket before anything is asked of anyone (§ "Agents" in docs/GUIDE.md):
// agent access on, the limits, then the target: an addr: target only inside AGENT_ALLOWED_NETWORKS, a listed one only
// when its requested ID matches AGENT_TARGETS; then an access service that states no agent policy. When it refuses
// it has answered.
func (r *Relay) agentAllows(w http.ResponseWriter, who accessapi.Person, targetID string) bool {
	policy := r.access.Agents
	if policy == nil {
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentAccessOff, "agent access is off on this service")
		return false
	}
	policy.limits()
	if !policy.tickets.allow(agentKey(who), time.Now()) || !policy.live.room(agentKey(who), policy) {
		r.agentRefusal(w, who, http.StatusTooManyRequests, codeAgentLimit, "too many agent sessions or tickets; try again shortly")
		return false
	}
	if !r.viaClientAllows(w, who, targetID) {
		return false
	}
	// An agent of the relay's: its own mapping too, a listed server only, and no access service to ask about it.
	if who.Agent != "" && (!r.relayAgentAllows(w, who, targetID) || !r.relayAgentNeedsNoDirectory(w, who)) {
		return false
	}
	if strings.HasPrefix(targetID, personalPrefix) {
		endpoint, ok := personalEndpoint(targetID)
		addr := endpoint.Addr()
		if !ok || !r.personalOn() || !isTrusted(addr, policy.Networks) || neverDialled(addr) != "" {
			r.agentRefusal(w, who, http.StatusForbidden, codeAgentNetworkNotAllowed, "agents may not reach this address")
			return false
		}
	} else if !matchesAny(policy.Targets, targetID) {
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentTargetNotAllowed, "agents may not reach this server")
		return false
	}
	if r.access.Directory != nil && policy.RequireAccessPolicy {
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentPolicyRequired, "the access service states no policy for agents, and this service requires one")
		return false
	}
	return true
}

// matchesAny: id is one of patterns, or matches one (path.Match).
func matchesAny(patterns []string, id string) bool {
	for _, pattern := range patterns {
		if matched, err := path.Match(pattern, id); err == nil && matched {
			return true
		}
	}
	return false
}

// agentPin is the network bound for an agent's listed server, when AGENT_ALLOWED_NETWORKS is set: the host (from
// SSH_TARGETS or the access service's answer) is resolved once, now, and only the addresses inside the networks that
// the relay may dial are kept, the only ones the session will dial. None kept: 403; none at all: 502. It returns nil
// when nothing is pinned (a person's session, an addr: target, no networks). When it refuses it has answered.
func (r *Relay) agentPin(w http.ResponseWriter, req *http.Request, who accessapi.Person, target Target) ([]netip.Addr, bool) {
	policy := r.access.Agents
	if policy == nil || len(policy.Networks) == 0 {
		return nil, true
	}
	addresses, err := r.lookup(req.Context(), target.Host)
	if err != nil || len(addresses) == 0 {
		r.logger.Warn("agent target unresolved", keyTarget, target.Name, "err", errText(err))
		respond.Refusal(w, http.StatusBadGateway, codeTargetUnresolved, "the server's address could not be resolved")
		return nil, false
	}
	var kept []netip.Addr
	var dropped []string
	for _, addr := range addresses {
		if isTrusted(addr, policy.Networks) && neverDialled(addr) == "" {
			kept = append(kept, addr)
		} else {
			dropped = append(dropped, addr.String())
		}
	}
	if len(dropped) > 0 {
		r.logger.Info("agent addresses dropped", keyTarget, target.Name, "dropped_addresses", dropped, "kept", len(kept))
	}
	if len(kept) == 0 {
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentNetworkNotAllowed, "this server's address is outside the networks agents may reach")
		return nil, false
	}
	return kept, true
}

// lookup is the host's addresses: itself when it is an IP address, otherwise the resolver's answer within resolveWait.
// Addresses are read as personal connections read them: an IPv4-mapped address as IPv4, without a zone.
func (r *Relay) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	resolve := r.resolve
	if resolve == nil {
		resolve = systemResolver
	}
	return lookupWith(ctx, host, resolve)
}

// lookupWith is lookup with resolve.
func lookupWith(ctx context.Context, host string, resolve Resolver) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap().WithZone("")}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, resolveWait)
	defer cancel()
	found, err := resolve(ctx, host)
	addresses := make([]netip.Addr, 0, len(found))
	for _, addr := range found {
		addresses = append(addresses, addr.Unmap().WithZone(""))
	}
	return addresses, err
}

func errText(err error) string {
	if err == nil {
		return "no address"
	}
	return err.Error()
}

// SetResolver replaces how the relay resolves a listed server's name for an agent. For tests; call it before serving.
func (r *Relay) SetResolver(resolve Resolver) { r.resolve = resolve }

// dialGrant connects to the session's server: for an agent whose addresses were pinned at ticket time, to those only,
// in order, the next one when one fails; otherwise to the target's host as for anyone. It reports the address dialled
// for a pinned session.
func (r *Relay) dialGrant(ctx context.Context, granted grant) (net.Conn, string, error) {
	if len(granted.pinned) == 0 {
		conn, err := r.dial(ctx, granted.target)
		return conn, "", err
	}
	var last error
	for _, addr := range granted.pinned {
		target := granted.target
		target.Host = addr.String()
		conn, err := r.dial(ctx, target)
		if err == nil {
			return conn, target.Host, nil
		}
		last = err
	}
	return nil, "", last
}

// agentCount counts the agent sessions being carried, per person and in all.
type agentCount struct {
	mu       sync.Mutex
	byPerson map[string]int
	total    int
}

// room: one more agent session for who would stay within the limits (asked at ticket time, counted at none).
func (c *agentCount) room(who string, policy *AgentPolicy) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byPerson[who] < policy.MaxPerPerson && c.total < policy.MaxSessions
}

// take counts one more agent session for who when the limits allow it.
func (c *agentCount) take(who string, policy *AgentPolicy) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byPerson[who] >= policy.MaxPerPerson || c.total >= policy.MaxSessions {
		return false
	}
	if c.byPerson == nil {
		c.byPerson = map[string]int{}
	}
	c.byPerson[who]++
	c.total++
	return true
}

// release gives back one of who's agent sessions.
func (c *agentCount) release(who string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byPerson[who]--
	if c.byPerson[who] <= 0 {
		delete(c.byPerson, who)
	}
	c.total--
}

// admitAgent counts an agent session that is about to be carried, and answers 429 when the limits are reached (the
// tickets were issued within them, but several can be redeemed at once). The function it returns gives the slot
// back; it does nothing for a person's session.
func (r *Relay) admitAgent(w http.ResponseWriter, granted grant) (func(), bool) {
	if !granted.kind.agent() || r.access == nil {
		return func() {
			// Not an agent's session: nothing was counted.
		}, true
	}
	policy := r.access.Agents
	if policy == nil || !policy.live.take(agentKey(granted.person), policy) {
		r.agentRefusal(w, granted.person, http.StatusTooManyRequests, codeAgentLimit, "too many agent sessions; try again shortly")
		return nil, false
	}
	return func() { policy.live.release(agentKey(granted.person)) }, true
}

// limitAgent ends an agent session at AGENT_MAX_SESSION; the function it returns stops the timer.
func (r *Relay) limitAgent(granted grant, live *liveSession) func() {
	if !granted.kind.agent() || r.access == nil || r.access.Agents == nil {
		return func() {
			// Not an agent's session: no limit of its own.
		}
	}
	timer := time.AfterFunc(r.access.Agents.MaxSession, func() {
		live.close(closeAgentLimit, "the agent session limit was reached", accessapi.EndTimeout)
	})
	return func() { timer.Stop() }
}

// agentCertificateAllowed applies the agent policy to a certificate request: agent access on, the per-person rate,
// and an issuer path for agents (Access.AgentCertificates): without one the relay never signs a certificate for an
// agent, because the person's certificate would make the agent that person on the server. When it refuses it has
// answered.
func (r *Relay) agentCertificateAllowed(w http.ResponseWriter, who accessapi.Person) bool {
	policy := r.access.Agents
	switch {
	case policy == nil:
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentAccessOff, "agent access is off on this service")
		return false
	case !r.certificateRateAllows(policy, who):
		r.agentRefusal(w, who, http.StatusTooManyRequests, codeAgentLimit, "too many certificates were asked for by agents; try again in a minute")
		return false
	case r.access.AgentCertificates == nil:
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentCertificatesOff, "this service signs no certificates for agents; an agent logs in with a key of its own")
		return false
	case who.Agent == "" && r.access.AgentCertificatesWAGOnly:
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentCertificatesOff,
			"this service signs certificates only for its agents with a Workload Authorization Grant; this agent logs in with a key of its own")
		return false
	}
	return r.relayAgentNeedsNoDirectory(w, who)
}

func (r *Relay) certificateRateAllows(policy *AgentPolicy, who accessapi.Person) bool {
	policy.limits()
	return policy.certificates.allow(agentKey(who), time.Now())
}
