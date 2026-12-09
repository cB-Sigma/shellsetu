package agentauth

import (
	"context"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
)

// CertificateIssuer signs agents' certificates (Access.AgentCertificates): only for an agent the configuration maps,
// only for its one principal, each agent on an issuer of its own. With Vault, OpenBao or step-ca the relay logs in for
// the agent with a one-minute token of its own (IssuerToken), never the agent's grant or access token; with the
// relay's own CA it signs the principal directly.
type CertificateIssuer struct {
	authority *Authority
	// audience is the relay's login tokens' aud (WAG_ISSUER_AUDIENCE); empty with the relay's own CA.
	audience string
	// issuers are each agent's issuer, by name, each allowing that agent's principal only.
	issuers map[string]certs.Issuer
	// base is checked for the issuer's reachability and names it in the log.
	base certs.Issuer
}

// NewCertificateIssuer builds the agents' issuer: perAgent makes each configured agent's issuer (its principal only),
// base is one of them or the person's issuer, for Name, Address and Check. audience is empty for the relay's own CA,
// which needs no login token.
func NewCertificateIssuer(authority *Authority, audience string, base certs.Issuer, perAgent func(principal string) certs.Issuer) *CertificateIssuer {
	issuers := map[string]certs.Issuer{}
	for _, agent := range authority.agents {
		issuers[agent.Name] = perAgent(agent.Principal)
	}
	return &CertificateIssuer{authority: authority, audience: audience, issuers: issuers, base: base}
}

// errNotAnAgent: the request is not an agent's of the relay's, or the agent is no longer mapped as it says.
var errNotAnAgent = &certs.Refused{Reason: "only an agent of this relay's has a certificate signed on the agents' path"}

// Name is the issuer's name.
func (c *CertificateIssuer) Name() string { return c.base.Name() }

// Address is where the issuer is, for the log.
func (c *CertificateIssuer) Address() string { return c.base.Address() }

// Check asks whether the issuer can be reached.
func (c *CertificateIssuer) Check(ctx context.Context) error { return c.base.Check(ctx) }

// BrowserCanSign is false: an agent's certificate is signed by the relay only.
func (c *CertificateIssuer) BrowserCanSign() bool { return false }

// Sign signs the agent's key for its principal, as its mapping says now.
func (c *CertificateIssuer) Sign(ctx context.Context, request certs.Request) (*ssh.Certificate, error) {
	agent := request.Agent
	if agent == nil {
		return nil, errNotAnAgent
	}
	mapped, ok := c.authority.agentNamed(agent.Name)
	issuer := c.issuers[agent.Name]
	if !ok || issuer == nil || mapped.Principal != agent.Principal {
		return nil, errNotAnAgent
	}
	signing := certs.Request{PublicKey: request.PublicKey, User: SubjectPrefix + agent.Name, Principals: []string{mapped.Principal},
		TokenExpires: request.TokenExpires, Agent: agent}
	if c.audience != "" {
		token, err := c.authority.IssuerToken(ctx, Agent{Name: agent.Name, Registration: agent.Registration, Workspace: agent.Workspace,
			AgentID: agent.AgentID, Principal: mapped.Principal}, c.audience)
		if err != nil {
			return nil, errors.Join(certs.ErrUnavailable, err)
		}
		signing.IDToken = token
		signing.TokenExpires = time.Now().Add(issuerTokenLifetime)
	}
	certificate, err := issuer.Sign(ctx, signing)
	if err != nil {
		return nil, err
	}
	if len(certificate.ValidPrincipals) != 1 || certificate.ValidPrincipals[0] != mapped.Principal {
		return nil, &certs.Refused{Reason: "the issuer signed principals other than the agent's own"}
	}
	return certificate, nil
}
