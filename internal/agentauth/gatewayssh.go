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
)

// GatewaySSHName is the issuer's name, in the log, when the gateway signs (WAG_GATEWAY_SSH_SIGN=on).
const GatewaySSHName = "wag-gateway"

// gatewaySSHPath is the gateway's signing route, under its issuer.
const gatewaySSHPath = "/ssh/sign"

// gatewayCertificateSlack is how much longer than the access token a certificate from the gateway may be valid (the
// CA's backdating and rounding); the gateway itself never signs one that outlives the token.
const gatewayCertificateSlack = time.Minute

// GatewaySSHIssuer has the gateway sign certificates (WAG_GATEWAY_SSH_SIGN=on): the relay checks the access token as
// for any request, forwards it with the key to the gateway's /ssh/sign, asking for the principals the relay's own
// mapping allows (the agent's one principal; the person's principals in WAG_GATEWAY_CONFIG), and takes back only a
// user certificate for that key, with none but those principals, that does not outlive the token. The gateway's
// policy for the token's resource must name an SSH backend (params.ssh_resource is the resource the relay takes).
type GatewaySSHIssuer struct {
	authority *Authority
	client    *http.Client
	url       string
}

// NewGatewaySSHIssuer is the gateway's signing for authority (in gateway mode); client calls it (nil: the default).
func NewGatewaySSHIssuer(authority *Authority, client *http.Client) *GatewaySSHIssuer {
	if client == nil {
		client = http.DefaultClient
	}
	return &GatewaySSHIssuer{authority: authority, client: client, url: strings.TrimSuffix(authority.GatewayIssuer(), "/") + gatewaySSHPath}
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
	if response.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("%w: the gateway answered %d", certs.ErrUnavailable, response.StatusCode)
	}
	return nil
}

// errGatewayWho: the request is not an agent's or a person's via a client whose token and mapping hold now.
var errGatewayWho = &certs.Refused{Reason: "only an agent or a person via a client the relay maps has a certificate signed by the gateway"}

// Sign has the gateway sign request's key, for the principals the mapping allows.
func (g *GatewaySSHIssuer) Sign(ctx context.Context, request certs.Request) (*ssh.Certificate, error) {
	allowed, expires, err := g.allowed(request)
	if err != nil {
		return nil, err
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
	return checkGatewayCertificate(certificate, request.PublicKey, allowed, expires)
}

// allowed checks the request's token as the relay does every request's, and answers the principals the mapping
// allows and the token's expiry.
func (g *GatewaySSHIssuer) allowed(request certs.Request) ([]string, time.Time, error) {
	switch {
	case request.Agent != nil:
		agent, err := g.authority.VerifyAccessToken(request.IDToken)
		if err != nil || agent.Name != request.Agent.Name || agent.Principal == "" {
			return nil, time.Time{}, errGatewayWho
		}
		return []string{agent.Principal}, agent.Expires, nil
	case request.Client != "":
		person, err := g.authority.VerifyPersonToken(request.IDToken)
		principals := g.authority.GatewayPrincipals(person.User)
		if err != nil || person.User != request.User || person.ClientID != request.Client || len(principals) == 0 {
			return nil, time.Time{}, errGatewayWho
		}
		return principals, person.Expires, nil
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
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		return "", &certs.Refused{Reason: "the gateway refused: " + answer.Description}
	}
	return "", fmt.Errorf("%w: the gateway answered %d", certs.ErrUnavailable, response.StatusCode)
}

// checkGatewayCertificate takes only a user certificate for key, with principals among allowed, that does not
// outlive the token (with a minute's slack).
func checkGatewayCertificate(text string, key ssh.PublicKey, allowed []string, expires time.Time) (*ssh.Certificate, error) {
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	certificate, ok := parsed.(*ssh.Certificate)
	if err != nil || !ok || certificate.CertType != ssh.UserCert || !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) {
		return nil, certs.ErrBadAnswer
	}
	if len(certificate.ValidPrincipals) == 0 || slices.ContainsFunc(certificate.ValidPrincipals, func(p string) bool { return !slices.Contains(allowed, p) }) {
		return nil, &certs.Refused{Reason: "the gateway signed principals the relay's mapping does not allow"}
	}
	if certificate.ValidBefore == ssh.CertTimeInfinity || certificate.ValidBefore > uint64(expires.Add(gatewayCertificateSlack).Unix()) {
		return nil, &certs.Refused{Reason: "the gateway signed a certificate that outlives the access token"}
	}
	return certificate, nil
}
