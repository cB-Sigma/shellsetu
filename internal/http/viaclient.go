package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// A person acting through a client (ID-JAG, internal/agentauth) is the person, as the relay's configuration links
// them, held to the agent policy: their own servers, the access service asked about them, their agent limits, a
// certificate on a path of its own (Access.ClientCertificates, never the agents'), and the client named in every log
// line, event and ticket. They have nothing that needs the person themselves: no AI suggestions, no personal
// connections, no certificate or session where the mesh must know their device.

const (
	// keyViaClient is the log key that names the client a person acts through.
	keyViaClient = "via_client"
	// codeViaClientNotAllowed refuses a person via a client what only the person signed in themselves may have.
	codeViaClientNotAllowed = "via_client_not_allowed"
	// codeClientCertificatesOff: no certificate path for people via clients.
	codeClientCertificatesOff = "client_certificates_off"
)

// signedInViaClient verifies a person-via-client access token: its signature, audience and lifetime, and that its
// client and link are still in the configuration (every time).
func (r *Relay) signedInViaClient(w http.ResponseWriter, req *http.Request, token string) (accessapi.Person, oidc.Claims, bool) {
	person, err := r.wag.VerifyPerson(req.Context(), token)
	if err != nil {
		r.refuseToken(w, err, "this access token is not valid; exchange a new identity assertion for one")
		return accessapi.Person{}, oidc.Claims{}, false
	}
	who := accessapi.Person{Email: person.User, ViaClient: person.ClientID, ClientAddress: clientAddress(req, r.access.TrustedProxies)}
	claims := oidc.Claims{Subject: person.User, User: person.User, Expires: person.Expires, CLI: true, Agent: true}
	return who, claims, !r.reservedForAgents(w, who)
}

// viaClientAllows refuses a person via a client a personal connection, and any ticket where the mesh must know the
// person's device (a client is no device of theirs). When it refuses it has answered.
func (r *Relay) viaClientAllows(w http.ResponseWriter, who accessapi.Person, targetID string) bool {
	switch {
	case who.ViaClient == "":
		return true
	case strings.HasPrefix(targetID, personalPrefix):
		r.agentRefusal(w, who, http.StatusForbidden, codeViaClientNotAllowed, "personal connections are for people signed in themselves, not through a client")
		return false
	case r.gate() != nil:
		r.agentRefusal(w, who, http.StatusForbidden, codeViaClientNotAllowed, "the network checks the person's device, which a client is not")
		return false
	}
	return true
}

// clientCertificateAllowed applies the agent policy to a person via a client's certificate request: agent access on,
// the rate, a path for people via clients, and no mesh device check. When it refuses it has answered.
func (r *Relay) clientCertificateAllowed(w http.ResponseWriter, who accessapi.Person) bool {
	policy := r.access.Agents
	switch {
	case policy == nil:
		r.agentRefusal(w, who, http.StatusForbidden, codeAgentAccessOff, "agent access is off on this service")
		return false
	case !r.certificateRateAllows(policy, who):
		r.agentRefusal(w, who, http.StatusTooManyRequests, codeAgentLimit, "too many certificates were asked for by agents; try again in a minute")
		return false
	case r.access.ClientCertificates == nil:
		r.agentRefusal(w, who, http.StatusForbidden, codeClientCertificatesOff, "this service signs no certificates for people acting through a client")
		return false
	case r.gate() != nil:
		r.agentRefusal(w, who, http.StatusForbidden, codeViaClientNotAllowed, "the network checks the person's device, which a client is not")
		return false
	}
	return true
}

// certificateService is the path a certificate request is signed on: a person via a client's, an agent's or the
// person's own. When the request may not have one it has answered.
func (r *Relay) certificateService(w http.ResponseWriter, who accessapi.Person, kind sessionKind) (*certs.Service, bool) {
	switch {
	case who.ViaClient != "":
		return r.access.ClientCertificates, r.clientCertificateAllowed(w, who)
	case kind.agent():
		// An agent's certificate only on the issuer's agent path, never the person's (agents.go).
		return r.access.AgentCertificates, r.agentCertificateAllowed(w, who)
	}
	return r.access.Certificates, true
}

// viaClientFields name the client a person acts through, for a log line; none for anyone else.
func viaClientFields(who accessapi.Person) []any {
	if who.ViaClient == "" {
		return nil
	}
	return []any{keyViaClient, who.ViaClient}
}

// codeTokenUnavailable: the token cannot be checked now (gateway mode: the gateway's keys cannot be read), 503.
const codeTokenUnavailable = "temporarily_unavailable"

// refuseToken answers a token the relay does not take: 401 with the challenge, or, when the gateway's keys cannot be
// read now, 503 with Retry-After, so that a client keeps a token that may well be good instead of fetching new ones.
func (r *Relay) refuseToken(w http.ResponseWriter, err error, message string) {
	if errors.Is(err, agentauth.ErrKeysUnavailable) {
		w.Header().Set("Retry-After", "1")
		respond.Refusal(w, http.StatusServiceUnavailable, codeTokenUnavailable, "the access token cannot be checked right now; try again shortly")
		return
	}
	r.logger.Debug("sign-in refused", "err", err)
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	respond.Refusal(w, http.StatusUnauthorized, codeSignInRequired, message)
}
