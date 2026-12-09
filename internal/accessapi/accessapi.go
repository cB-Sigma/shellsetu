// Package accessapi is the relay's client for the access service's four operations (POST /api/v1/web-ssh/...,
// docs/access-service.openapi.yaml): which servers a person may reach, whether one session may open, and the record
// of the sessions. In the comments below "the access service" means whichever access service is configured. The relay
// calls it as itself, with a static token or an OAuth2 client-credentials token; the browser never calls it.
package accessapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/sshaddr"
)

// ErrUnavailable is returned when the access service could not be asked or could not answer (network, 5xx, its own
// "UNAVAILABLE", the relay's token refused). Nothing is known, so nothing is allowed.
var ErrUnavailable = errors.New("the access service can't be reached")

// Refused is the access service's "no": the person on that device may not have what was asked.
type Refused struct {
	// Reason is the access service's code: DEVICE_UNKNOWN, IDENTITY_MISMATCH, NOT_REACHABLE, NOT_A_SERVER or SESSION_CONFLICT.
	Reason string
	// Recorded is true when the access service holds a record of the session all the same (it answered, but with a session the
	// relay cannot carry): the relay then owes the access service the report that it ended.
	Recorded bool
}

// refusals are the codes with which the access service says no about a person or a session. Any other code on a 403 or 409
// (CONCURRENT_MODIFICATION, say) is the access service failing to answer, not an answer.
var refusals = map[string]bool{
	"DEVICE_UNKNOWN": true, "IDENTITY_MISMATCH": true, "NOT_REACHABLE": true, "NOT_A_SERVER": true, reasonConflict: true,
}

// reasonConflict is the access service's code for a session ID it holds for another person, device or target.
const reasonConflict = "SESSION_CONFLICT"

func (r *Refused) Error() string { return "refused by the access service: " + r.Reason }

// reasonUnavailable is the access service's code for "NetBird could not be asked".
const reasonUnavailable = "UNAVAILABLE"

// EndReason is why a session ended, as the access service records it.
type EndReason string

// The end reasons a relay may report.
const (
	EndClientClosed  EndReason = "CLIENT_CLOSED"
	EndServerClosed  EndReason = "SERVER_CLOSED"
	EndDisconnected  EndReason = "DISCONNECTED"
	EndTimeout       EndReason = "TIMEOUT"
	EndRelayShutdown EndReason = "RELAY_SHUTDOWN"
	EndError         EndReason = "ERROR"
)

// MaxPerHeartbeat is the most open and the most closed sessions one heartbeat may carry.
const MaxPerHeartbeat = 500

// Person is who asks: the sign-in address the relay verified and the address the browser connected from.
type Person struct {
	Email         string `json:"email"`
	ClientAddress string `json:"clientAddress"`
	// Identity is what the mesh access check compares with a device owner's e-mail address (oidc.Claims.Identity):
	// empty when there is no mesh, or the sign-in carries no verified identity. Never sent to the access service.
	Identity string `json:"-"`
	// Principal is the person's stable ID at the issuer (oidc.Claims.Principal: "oid" at Entra ID, else "sub"), which
	// agent limits are kept per and agent records name. Never sent to the access service.
	Principal string `json:"-"`
	// Agent is the name of an agent of the relay's that presented one of its access tokens (internal/agentauth):
	// then Email is "wag:<name>", which no person's sign-in name is. Empty for a person, and for an agent app's
	// token. Never sent to the access service.
	Agent string `json:"-"`
	// ViaClient is the client a person acts through (an ID-JAG's, internal/agentauth): then Email is the person the
	// configuration links, the agent policy applies and the client is named wherever the person is. Empty when the
	// person signed in themselves. Never sent to the access service.
	ViaClient string `json:"-"`
}

// Target is a server a person may open a session to.
type Target struct {
	// ID is what the relay sends back to open a session.
	ID string `json:"id"`
	// Name is the server's name.
	Name string `json:"name"`
	// Host is the address the relay dials.
	Host string `json:"host"`
	// Port is the port the relay dials Host on (optional, since 1.5.0): absent or 0 is 22. One outside 1 to 65535
	// is not a server the relay dials: it is left out of the list (logged), and an authorization that names one is
	// not an answer (ErrUnavailable).
	Port int `json:"port,omitempty"`
}

// Session is a session the relay opened.
type Session struct {
	SessionID string `json:"sessionId"`
	Person
	TargetID      string `json:"targetId"`
	RelayInstance string `json:"relayInstance"`
	// CertificateSerial and CertificateFingerprint say which OpenSSH user certificate the session logs in with: its
	// serial number in canonical decimal (no leading zeros), and the fingerprint of its public key ("SHA256:" and 43
	// base64 characters), which are what sshd's log names at login. They are what the browser told the relay, which
	// cannot see inside the SSH connection, and are passed on as that: a claim. Empty (a password, a key without a
	// certificate) they are left out of the request altogether, so a service that knows nothing of them is sent
	// exactly what it always was.
	CertificateSerial      string `json:"certificateSerial,omitempty"`
	CertificateFingerprint string `json:"certificateFingerprint,omitempty"`
	// CertificateVerified is true when this relay process issued that certificate (serial and fingerprint) to this
	// person and it was valid when the session was asked for. False is left out altogether: it means "not known",
	// not "forged" (another relay instance may have issued it, or the person imported it).
	CertificateVerified bool `json:"certificateVerified,omitempty"`
	// ClientKind is "cli" (the command-line client) or "agent" (its MCP server, acting for an AI agent): what the
	// client said when it asked for the ticket, a claim like the certificate fields. Empty for the page in a
	// browser, and then left out of the request altogether, so a service that knows nothing of it (before 1.4.0)
	// is sent exactly what it always was.
	ClientKind string `json:"clientKind,omitempty"`
	// Port is the port the relay dialled, when it is not 22 (since 1.5.0). Port 22 is left out of the request
	// altogether, so a service that knows nothing of ports is sent exactly what it always was.
	Port int `json:"port,omitempty"`
	// PortChosen is true when the person chose Port (the relay's port choice, API 1.6.0), rather than the service
	// naming it. It is not sent: the service sees the port dialled in Port, and compares it with its own (and must
	// refuse one that is another of its servers'). It only tells Open not to
	// hold the answer's port against the session, since the service names its own port there, not the one chosen.
	PortChosen bool `json:"-"`
}

// Closed is a session that ended.
type Closed struct {
	SessionID      string    `json:"sessionId"`
	Reason         EndReason `json:"reason"`
	BytesToServer  int64     `json:"bytesToServer"`
	BytesToBrowser int64     `json:"bytesToBrowser"`
}

// Options configures a Client.
type Options struct {
	// APIURL is the access service's base URL, without a trailing slash.
	APIURL string
	// Token returns a static bearer token. Set: it is sent on every request, no token endpoint is ever asked and the
	// four fields below are not used. A function, so that the value sits in no struct that could be printed.
	Token func() string
	// TokenURL returns the OAuth2 token endpoint for the relay's own token.
	TokenURL func(ctx context.Context) (string, error)
	// ClientID and Credential are the relay's own; Scope is what the token is asked for.
	ClientID string
	Scope    string
	// Credential returns the client secret. A function, so that the value sits in no struct that could be printed.
	Credential func() string
	// Client makes the requests; nil means a client with a 10-second timeout.
	Client *http.Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Client calls the access service. It is safe for concurrent use.
type Client struct {
	options Options

	mu      sync.Mutex
	bearer  string
	renewAt time.Time
}

// New returns a Client. It makes no request until it is first used.
func New(options Options) *Client {
	if options.Client == nil {
		// Redirects are answered as they are: the token and the relay's credential go only where they were sent.
		options.Client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	options.APIURL = strings.TrimRight(options.APIURL, "/")
	return &Client{options: options}
}

// Targets lists the servers the person's device may reach now.
func (c *Client) Targets(ctx context.Context, who Person) ([]Target, error) {
	var answer struct {
		Targets []Target `json:"targets"`
	}
	if err := c.post(ctx, "/api/v1/web-ssh/targets", who, &answer); err != nil {
		return nil, err
	}
	return answer.Targets, nil
}

// Authorize says whether the person may open a session to the target, and where to dial.
func (c *Client) Authorize(ctx context.Context, who Person, targetID string) (Target, error) {
	question := struct {
		Person
		TargetID string `json:"targetId"`
	}{who, targetID}
	var answer struct {
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
		Host    string `json:"host"`
		Port    int    `json:"port"`
		Name    string `json:"name"`
	}
	if err := c.post(ctx, "/api/v1/web-ssh/authorize", question, &answer); err != nil {
		return Target{}, err
	}
	switch {
	case !answer.Allowed && answer.Reason == reasonUnavailable:
		return Target{}, fmt.Errorf("%w: the access service cannot decide now", ErrUnavailable)
	case !answer.Allowed:
		return Target{}, &Refused{Reason: answer.Reason}
	case answer.Host == "":
		return Target{}, fmt.Errorf("%w: allowed without an address to dial", ErrUnavailable)
	case answer.Port != 0 && !sshaddr.Valid(answer.Port):
		return Target{}, fmt.Errorf("%w: allowed on port %d, which is not a port", ErrUnavailable, answer.Port)
	}
	return Target{ID: targetID, Name: answer.Name, Host: answer.Host, Port: answer.Port}, nil
}

// Open reports a session the relay opened, dialled at host on session.Port (0: 22). The access service decides again before it
// records it, and answers where the session may connect: a session whose recorded address is not the one the relay
// dialled is treated as refused, and so is one whose recorded port is not (an answer without a port says nothing
// about it, as a service before 1.5.0 answers), unless the person chose the port (session.PortChosen): the service
// then answers its own port, and is told the one dialled.
func (c *Client) Open(ctx context.Context, session Session, dialled string) error {
	var answer struct {
		State string `json:"state"`
		Host  string `json:"host"`
		Port  int    `json:"port"`
	}
	if session.Port == sshaddr.DefaultPort {
		session.Port = 0
	}
	if err := c.post(ctx, "/api/v1/web-ssh/sessions", session, &answer); err != nil {
		return err
	}
	portDiffers := !session.PortChosen && answer.Port != 0 && answer.Port != sshaddr.OrDefault(session.Port)
	if answer.State != "OPEN" || answer.Host != dialled || portDiffers {
		return &Refused{Reason: reasonConflict, Recorded: true}
	}
	return nil
}

// Heartbeat reports a relay instance's open and closed sessions (at most MaxPerHeartbeat each) and returns the
// sessions it must cut now.
func (c *Client) Heartbeat(ctx context.Context, instance string, open []string, closed []Closed) ([]string, error) {
	report := struct {
		RelayInstance string   `json:"relayInstance"`
		Open          []string `json:"open"`
		Closed        []Closed `json:"closed"`
	}{instance, append([]string{}, open...), append([]Closed{}, closed...)}
	var answer struct {
		Disconnect []string `json:"disconnect"`
	}
	if err := c.post(ctx, "/api/v1/web-ssh/sessions/heartbeat", report, &answer); err != nil {
		return nil, err
	}
	return answer.Disconnect, nil
}

// post sends body as JSON with the relay's token and decodes a 2xx answer into out. A 401 makes it fetch a new token
// and try once more; with a static token there is nothing to fetch, and a 401 is the service refusing the relay.
func (c *Client) post(ctx context.Context, path string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	status, answer, err := c.send(ctx, path, payload, false)
	if err == nil && status == http.StatusUnauthorized {
		if c.options.Token != nil {
			return fmt.Errorf("%w: %s: the access service refused the relay's token (401); check ACCESS_API_TOKEN", ErrUnavailable, path)
		}
		status, answer, err = c.send(ctx, path, payload, true)
	}
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		if err := json.Unmarshal(answer, out); err != nil {
			return fmt.Errorf("%w: %s answered what is not JSON", ErrUnavailable, path)
		}
		return nil
	}
	return failure(path, status, answer)
}

// failure turns a non-2xx answer into Refused (403 and 409 with one of the access service's refusal codes) or ErrUnavailable. A
// 403 with a sentence is the access service refusing the relay itself (no app role), which is not an answer about a person.
func failure(path string, status int, answer []byte) error {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(answer, &body)
	refusal := status == http.StatusForbidden || status == http.StatusConflict
	if refusal && refusals[body.Error] {
		return &Refused{Reason: body.Error}
	}
	return fmt.Errorf("%w: %s answered %d", ErrUnavailable, path, status)
}

// oauthCode returns text if it is an OAuth error code ("invalid_client"), and nothing otherwise: whatever else an
// endpoint puts there does not belong in a log.
func oauthCode(text string) string {
	if len(text) > 64 {
		return ""
	}
	for _, char := range text {
		if (char < 'a' || char > 'z') && char != '_' {
			return ""
		}
	}
	return text
}

func (c *Client) send(ctx context.Context, path string, payload []byte, fresh bool) (int, []byte, error) {
	bearer, err := c.token(ctx, fresh)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.options.APIURL+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := c.options.Client.Do(request)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, path, err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, path, err)
	}
	return response.StatusCode, answer, nil
}

// token returns the relay's own access token: the static one when there is one, otherwise one from the token
// endpoint, asking for a new one a minute before the current one expires (or now, when fresh). Errors never contain
// the credential or a token.
func (c *Client) token(ctx context.Context, fresh bool) (string, error) {
	if c.options.Token != nil {
		if static := c.options.Token(); static != "" {
			return static, nil
		}
		return "", fmt.Errorf("%w: the relay's static token is empty", ErrUnavailable)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.options.Now()
	if !fresh && c.bearer != "" && now.Before(c.renewAt) {
		return c.bearer, nil
	}
	c.bearer = ""
	endpoint, err := c.options.TokenURL(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: no token endpoint: %v", ErrUnavailable, err)
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.options.ClientID},
		"client_secret": {c.options.Credential()},
		"scope":         {c.options.Scope},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: the token request could not be built", ErrUnavailable)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := c.options.Client.Do(request)
	if err != nil {
		// A *url.Error names only the endpoint; the form is in the body and is not part of it.
		return "", fmt.Errorf("%w: the token endpoint: %v", ErrUnavailable, err)
	}
	defer response.Body.Close()
	var granted struct {
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
		Error       string  `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&granted)
	if response.StatusCode != http.StatusOK || granted.AccessToken == "" {
		return "", fmt.Errorf("%w: the token endpoint answered %d %s", ErrUnavailable, response.StatusCode, oauthCode(granted.Error))
	}
	lifetime := time.Duration(granted.ExpiresIn) * time.Second
	if lifetime < 2*time.Minute {
		lifetime = 2 * time.Minute
	}
	c.bearer, c.renewAt = granted.AccessToken, now.Add(lifetime-time.Minute)
	return c.bearer, nil
}
