package agentauth

import (
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
)

// PersonCertificateIssuer signs the certificates of people acting through a client (ID-JAG) on a path of their own:
// never the agents' (an agent's certificate is not the person's), and never with the person's own sign-in token,
// which the relay does not have. With Vault, OpenBao or step-ca the relay logs in for the person with a one-minute
// token of its own (PersonLoginToken) on a role or provisioner for people via clients; with the relay's own CA it
// applies the person policy itself. Each request's token, link and client are checked again here.
type PersonCertificateIssuer struct {
	authority *Authority
	// audience is the login tokens' aud (IDJAG_ISSUER_AUDIENCE); empty with the relay's own CA.
	audience string
	// principals are what the person policy gives every person (VAULT_SSH_PRINCIPALS, STEP_CA_PRINCIPALS), named
	// in the login token; empty with the relay's own CA, which decides them itself.
	principals []string
	issuer     certs.Issuer
}

// NewPersonCertificateIssuer builds the path for people via clients on issuer. audience and principals are empty for
// the relay's own CA.
func NewPersonCertificateIssuer(authority *Authority, audience string, principals []string, issuer certs.Issuer) *PersonCertificateIssuer {
	return &PersonCertificateIssuer{authority: authority, audience: audience, principals: principals, issuer: issuer}
}

// errNotAPersonViaClient: the request is not a person's via a client, or the token, link or client no longer hold.
var errNotAPersonViaClient = &certs.Refused{Reason: "only a person acting through a client this relay knows has a certificate signed on this path"}

// Name is the issuer's name.
func (c *PersonCertificateIssuer) Name() string { return c.issuer.Name() }

// Address is where the issuer is, for the log.
func (c *PersonCertificateIssuer) Address() string { return c.issuer.Address() }

// Check asks whether the issuer can be reached.
func (c *PersonCertificateIssuer) Check(ctx context.Context) error { return c.issuer.Check(ctx) }

// BrowserCanSign is false: these certificates are signed by the relay only.
func (c *PersonCertificateIssuer) BrowserCanSign() bool { return false }

// Sign signs the key for the person the request's access token names, through its client, as the configuration says
// now.
func (c *PersonCertificateIssuer) Sign(ctx context.Context, request certs.Request) (*ssh.Certificate, error) {
	if request.Agent != nil || request.Client == "" {
		return nil, errNotAPersonViaClient
	}
	person, err := c.authority.VerifyPerson(ctx, request.IDToken)
	if err != nil || person.User != request.User || person.ClientID != request.Client {
		return nil, errNotAPersonViaClient
	}
	// The link is the administrator's word that this is the person: as good as a verified address for the policy.
	signing := certs.Request{PublicKey: request.PublicKey, User: person.User, Principals: request.Principals, TokenExpires: person.Expires,
		EmailVerified: true, Client: person.ClientID}
	if c.audience != "" {
		token, err := c.authority.PersonLoginToken(ctx, person, c.audience, c.principals)
		if err != nil {
			return nil, errors.Join(certs.ErrUnavailable, err)
		}
		signing.IDToken, signing.Principals = token, nil
		signing.TokenExpires = time.Now().Add(issuerTokenLifetime)
	}
	certificate, err := c.issuer.Sign(ctx, signing)
	if err != nil {
		return nil, err
	}
	if c.audience != "" && !onlyThese(certificate.ValidPrincipals, c.principals) {
		return nil, &certs.Refused{Reason: "the issuer signed principals the person policy does not give"}
	}
	return certificate, nil
}

// onlyThese: signed is not empty and holds nothing but allowed.
func onlyThese(signed, allowed []string) bool {
	if len(signed) == 0 {
		return false
	}
	for _, principal := range signed {
		if !slices.Contains(allowed, principal) {
			return false
		}
	}
	return true
}
