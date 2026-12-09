package agentauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/certs/policy"
)

// GatewaySSHName is the issuer's name, in the log, when the gateway signs (WAG_GATEWAY_SSH_SIGN=on).
const GatewaySSHName = "wag-gateway"

// gatewaySSHPath is the gateway's signing route, under its issuer.
const gatewaySSHPath = "/ssh/sign"

// gatewayCertificateSlack is how much longer than the access token a certificate from the gateway may be valid (the
// CA's backdating and rounding); the gateway itself never signs one that outlives the token.
const gatewayCertificateSlack = time.Minute

// DefaultGatewayCertificateLifetime is the longest a certificate from the gateway may be valid when
// GatewaySSHOptions.MaxLifetime is unset: LOCAL_CA_TTL's default, the relay's own CA's lifetime.
const DefaultGatewayCertificateLifetime = 8 * time.Hour

// GatewaySSHIssuer has the gateway sign certificates (WAG_GATEWAY_SSH_SIGN=on): the relay checks the access token as
// for any request, forwards it with the key to the gateway's /ssh/sign, asking for the principals the request asks for
// that the relay's own mapping allows (the agent's one principal; the person's principals in WAG_GATEWAY_CONFIG; all
// of them when the request asks for none), and takes back only a user certificate for that key, with none but those
// principals, that outlives neither the token nor the relay's own certificate lifetime. The gateway's
// policy for the token's resource must name an SSH backend (params.ssh_resource is the resource the relay takes).
type GatewaySSHIssuer struct {
	authority *Authority
	client    *http.Client
	url       string
	options   GatewaySSHOptions
	now       func() time.Time
}

// GatewaySSHOptions bound what a certificate from the gateway may be.
type GatewaySSHOptions struct {
	// Extensions are the only extensions it may carry (WAG_GATEWAY_SSH_EXTENSIONS); empty is permit-pty alone, as the
	// relay's own CA grants.
	Extensions []string
	// CAKey, when set, is the only CA it may be signed by (WAG_GATEWAY_SSH_CA_KEY).
	CAKey ssh.PublicKey
	// MaxLifetime is the longest it may be valid from when it is asked for, as the relay's own CA's certificates
	// (LOCAL_CA_TTL when the local CA is set, else its default); zero is DefaultGatewayCertificateLifetime.
	MaxLifetime time.Duration
}

// NewGatewaySSHIssuer is the gateway's signing for authority (in gateway mode); client calls it (nil: the default).
func NewGatewaySSHIssuer(authority *Authority, client *http.Client, options GatewaySSHOptions) *GatewaySSHIssuer {
	if len(options.Extensions) == 0 {
		options.Extensions = []string{policy.ExtensionPTY}
	}
	if options.MaxLifetime <= 0 {
		options.MaxLifetime = DefaultGatewayCertificateLifetime
	}
	return &GatewaySSHIssuer{authority: authority, client: noRedirects(client), options: options, now: time.Now,
		url: strings.TrimSuffix(authority.GatewayIssuer(), "/") + gatewaySSHPath}
}

// Name is the issuer's name.
func (g *GatewaySSHIssuer) Name() string { return GatewaySSHName }

// Address is where the gateway signs.
func (g *GatewaySSHIssuer) Address() string { return g.url }

// BrowserCanSign is false: only the relay asks the gateway.
func (g *GatewaySSHIssuer) BrowserCanSign() bool { return false }

// Check asks whether the gateway answers at all (its signing route takes POST only).
func (g *GatewaySSHIssuer) Check(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.url, http.NoBody)
	if err != nil {
		return err
	}
	response, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", certs.ErrUnavailable, err)
	}
	response.Body.Close()
	// The signing route takes POST only: 405 says it is there; 404, that the gateway signs nothing.
	if response.StatusCode != http.StatusMethodNotAllowed {
		return fmt.Errorf("%w: the gateway's %s answered %d, not 405: is an SSH backend configured?", certs.ErrUnavailable, gatewaySSHPath, response.StatusCode)
	}
	return nil
}

// errGatewayWho: the request is not an agent's or a person's via a client whose token and mapping hold now.
var errGatewayWho = &certs.Refused{Reason: "only an agent or a person via a client the relay maps has a certificate signed by the gateway"}

// Sign has the gateway sign request's key, for the principals the mapping allows.
func (g *GatewaySSHIssuer) Sign(ctx context.Context, request certs.Request) (*ssh.Certificate, error) {
	allowed, expires, err := g.allowed(ctx, request)
	if err != nil {
		return nil, err
	}
	if latest := g.now().Add(g.options.MaxLifetime); latest.Before(expires) {
		expires = latest
	}
	body, _ := json.Marshal(map[string]any{"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(request.PublicKey))), "principals": allowed})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+request.IDToken)
	req.Header.Set("Content-Type", "application/json")
	response, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", certs.ErrUnavailable, err)
	}
	defer response.Body.Close()
	certificate, err := gatewayAnswer(response)
	if err != nil {
		return nil, err
	}
	return g.options.check(certificate, request.PublicKey, allowed, expires)
}

// allowed checks the request's token as the relay does every request's, and answers the principals to ask for: those
// the request asks for that the mapping allows (all it allows when the request asks for none), never none, since a
// certificate without principals is valid for every account; and the token's expiry.
func (g *GatewaySSHIssuer) allowed(ctx context.Context, request certs.Request) ([]string, time.Time, error) {
	mapped, expires, err := g.mapped(ctx, request)
	if err != nil {
		return nil, time.Time{}, err
	}
	asked := AskedOf(mapped, request.Principals)
	if len(asked) == 0 {
		return nil, time.Time{}, errGatewayPrincipals
	}
	return asked, expires, nil
}

// AskedOf are the principals a request that asks for asked gets of mapped: those of mapped it asks for, or all of
// mapped when it asks for none. Empty when it asks only for others (never to be sent as is: no principals is every
// account, in OpenSSH).
func AskedOf(mapped, asked []string) []string {
	if len(asked) == 0 {
		return slices.Clone(mapped)
	}
	return slices.DeleteFunc(slices.Clone(mapped), func(p string) bool { return !slices.Contains(asked, p) })
}

// errGatewayPrincipals: the request asks only for principals the mapping does not allow.
var errGatewayPrincipals = &certs.Refused{Reason: "the relay's mapping allows none of the principals asked for"}

// mapped checks the request's token and answers the principals the mapping allows its agent or person, and its expiry.
func (g *GatewaySSHIssuer) mapped(ctx context.Context, request certs.Request) ([]string, time.Time, error) {
	switch {
	case request.Agent != nil:
		agent, err := g.authority.VerifyAgent(ctx, request.IDToken)
		if err != nil || agent.Name != request.Agent.Name || agent.Principal == "" {
			return nil, time.Time{}, errGatewayWho
		}
		return []string{agent.Principal}, agent.Expires, nil
	case request.Client != "":
		person, err := g.authority.VerifyPerson(ctx, request.IDToken)
		if err != nil || person.User != request.User || person.ClientID != request.Client {
			return nil, time.Time{}, errGatewayWho
		}
		return person.Principals, person.Expires, nil
	}
	return nil, time.Time{}, errGatewayWho
}

// gatewayAnswer reads the gateway's answer: the certificate, the gateway's refusal, or unavailable.
func gatewayAnswer(response *http.Response) (string, error) {
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	var answer struct {
		Certificate string `json:"certificate"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &answer)
	switch {
	case response.StatusCode == http.StatusOK && answer.Certificate != "":
		return answer.Certificate, nil
	case response.StatusCode == http.StatusOK:
		return "", certs.ErrBadAnswer
	case response.StatusCode >= http.StatusBadRequest && response.StatusCode < http.StatusInternalServerError:
		// The token, the policy or the key (a key type the CA does not sign): the gateway's word, not an outage.
		return "", &certs.Refused{Reason: "the gateway refused: " + answer.Description}
	}
	return "", fmt.Errorf("%w: the gateway answered %d", certs.ErrUnavailable, response.StatusCode)
}

// check takes only a user certificate for key, signed (by the pinned CA, when one is), with principals among allowed,
// extensions among the options', no critical option but source-address (which only narrows where it is used), and a
// validity that is not forever and does not outlive expires, the token's expiry or the relay's lifetime from now,
// whichever is sooner (with a minute's slack).
func (o GatewaySSHOptions) check(text string, key ssh.PublicKey, allowed []string, expires time.Time) (*ssh.Certificate, error) {
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	certificate, ok := parsed.(*ssh.Certificate)
	if err != nil || !ok || certificate.CertType != ssh.UserCert || !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) ||
		len(certificate.ValidPrincipals) == 0 || !signedByItself(certificate) {
		return nil, certs.ErrBadAnswer
	}
	switch {
	case o.CAKey != nil && !bytes.Equal(certificate.SignatureKey.Marshal(), o.CAKey.Marshal()):
		return nil, &certs.Refused{Reason: "the gateway's certificate is signed by a CA other than WAG_GATEWAY_SSH_CA_KEY"}
	case slices.ContainsFunc(certificate.ValidPrincipals, func(p string) bool { return !slices.Contains(allowed, p) }):
		return nil, &certs.Refused{Reason: "the gateway signed principals the relay's mapping does not allow"}
	case certificate.ValidBefore == ssh.CertTimeInfinity || certificate.ValidBefore > uint64(expires.Add(gatewayCertificateSlack).Unix()):
		return nil, &certs.Refused{Reason: "the gateway signed a certificate that outlives the access token or the relay's certificate lifetime"}
	case !onlyKeys(certificate.Extensions, o.Extensions) || !onlyKeys(certificate.CriticalOptions, []string{sourceAddress}):
		return nil, &certs.Refused{Reason: "the gateway's certificate carries an extension or critical option the relay does not grant"}
	}
	return certificate, nil
}

// sourceAddress is the one critical option a certificate from the gateway may carry.
const sourceAddress = "source-address"

// onlyKeys: every key of options is among allowed.
func onlyKeys(options map[string]string, allowed []string) bool {
	for name := range options {
		if !slices.Contains(allowed, name) {
			return false
		}
	}
	return true
}

// signedByItself: the certificate's signature holds under the key it names as its signer (whatever that is: the
// pinned CA, when one is, is checked apart). The signed bytes are the certificate without its signature, as OpenSSH
// and x/crypto/ssh sign them: its encoding with an empty signature, less that empty signature's length.
func signedByItself(certificate *ssh.Certificate) bool {
	if certificate.SignatureKey == nil || certificate.Signature == nil {
		return false
	}
	unsigned := *certificate
	unsigned.Signature = nil
	data := unsigned.Marshal()
	return len(data) > 4 && certificate.SignatureKey.Verify(data[:len(data)-4], certificate.Signature) == nil
}
