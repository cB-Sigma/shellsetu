package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// What the relay reads of NetBird's management API (https://docs.netbird.io/api): the peers, the users and, for one
// peer, the peers it may connect to. Unknown fields are ignored.

// nbPeer is a peer in GET /api/peers.
type nbPeer struct {
	ID               string    `json:"id"`
	IP               string    `json:"ip"`
	IPv6             string    `json:"ipv6"`
	UserID           string    `json:"user_id"`
	DNSLabel         string    `json:"dns_label"`
	Name             string    `json:"name"`
	Hostname         string    `json:"hostname"`
	Groups           []nbGroup `json:"groups"`
	LoginExpired     bool      `json:"login_expired"`
	ApprovalRequired bool      `json:"approval_required"`
}

// nbGroup is a group a peer is in.
type nbGroup struct {
	ID string `json:"id"`
}

// nbUser is a user in GET /api/users.
type nbUser struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	Status        string `json:"status"`
	IsServiceUser bool   `json:"is_service_user"`
	IsBlocked     bool   `json:"is_blocked"`
	// PendingApproval: a user who joined and waits for an administrator's approval.
	PendingApproval bool `json:"pending_approval"`
}

// nbReachable is a peer in GET /api/peers/{id}/accessible-peers.
type nbReachable struct {
	ID   string `json:"id"`
	IP   string `json:"ip"`
	IPv6 string `json:"ipv6"`
}

// maxAnswer bounds one answer read from the API (a peer list of a large network).
const maxAnswer = 32 << 20

// peerID is what a NetBird ID may look like before it goes into a request path.
var peerID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// errTokenRefused is the API's 401 or 403 to the relay's token.
var errTokenRefused = errors.New("the mesh API refused the relay's token")

// errOverBudget: the relay's own request budget (MESH_API_RATE) is spent.
var errOverBudget = errors.New("the relay's request budget for the mesh API is spent")

// netBirdAPI reads the management API with the relay's token, which it sends to the configured origin only.
type netBirdAPI struct {
	origin *url.URL
	token  func() string
	client *http.Client
	budget *bucket
	// reserve is how much of the budget only the rechecks of running sessions may spend (forRecheck).
	reserve float64
	// people charges the requests that a person's questions start to that person (NetBird.load).
	people *personLimit
	// overBudget and tokenRefused are told when a request is not sent for want of budget, and when the token is
	// refused (the gate logs them).
	overBudget   func()
	tokenRefused func(status int)
}

// newHTTPClient is the client the gate uses: it follows no redirect (a 3xx is an answer, and an unusable one), so
// the token goes nowhere but the configured origin.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       CheckWait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// allowedOrigin: https, or http to a loopback address (tests and a management server on the same machine).
func allowedOrigin(origin *url.URL) bool {
	if origin.Scheme == "https" {
		return origin.Host != ""
	}
	if origin.Scheme != "http" {
		return false
	}
	host := origin.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// spend takes cost requests of the relay's budget at once, before any of them is sent: a read of several requests
// either has them all or sends none. Only a recheck round's may spend the reserve.
func (a *netBirdAPI) spend(ctx context.Context, cost float64) error {
	keep := a.reserve
	if ctx.Value(recheckKey{}) != nil {
		keep = 0
	}
	if !a.budget.take(cost, keep) {
		a.overBudget()
		return fmt.Errorf("%w: %w", ErrUnavailable, errOverBudget)
	}
	return nil
}

// get reads path (always one of the fixed API paths, with escaped IDs) into into. The caller has spent its request.
func (a *netBirdAPI) get(ctx context.Context, path string, into any) error {
	target := *a.origin
	target.Path, target.RawPath, target.RawQuery, target.Fragment, target.User = path, "", "", "", nil
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	// The one place the token is written into a request: only when the request goes to the configured origin.
	if req.URL.Scheme != a.origin.Scheme || req.URL.Host != a.origin.Host || !allowedOrigin(req.URL) {
		return fmt.Errorf("%w: refusing to send the token to another origin", ErrUnavailable)
	}
	req.Header.Set("Authorization", "Token "+a.token())
	req.Header.Set("Accept", "application/json")
	response, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: GET %s: %s", ErrUnavailable, path, describe(err))
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		a.tokenRefused(response.StatusCode)
		return fmt.Errorf("%w: GET %s: %d: %w", ErrUnavailable, path, response.StatusCode, errTokenRefused)
	case response.StatusCode != http.StatusOK:
		// 429, 5xx, a redirect not followed, anything else: no answer.
		return fmt.Errorf("%w: GET %s answered %d", ErrUnavailable, path, response.StatusCode)
	}
	if !decodeOne(io.LimitReader(response.Body, maxAnswer), into) {
		return fmt.Errorf("%w: GET %s: unreadable answer", ErrUnavailable, path)
	}
	return nil
}

// decodeOne reads exactly one JSON value into into: anything after it but white space makes the answer unreadable.
func decodeOne(body io.Reader, into any) bool {
	decoder := json.NewDecoder(body)
	if decoder.Decode(into) != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

// recheckKey marks the context of a recheck round, whose requests may spend the reserved part of the budget.
type recheckKey struct{}

// forRecheck is ctx for the requests of a recheck round.
func forRecheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, recheckKey{}, true)
}

// personKey marks the context of a person's question: the loads it starts are charged to them (by the user claim).
type personKey struct{}

// forPerson is ctx for the requests of who's question.
func forPerson(ctx context.Context, who accessapi.Person) context.Context {
	return context.WithValue(ctx, personKey{}, who.Email)
}

// describe is a network error without the URL (which holds nothing secret, but a log line needs no more).
func describe(err error) string {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		err = urlError.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	return strings.TrimSpace(err.Error())
}

// snapshotCost is what reading the peers and the users costs: two requests.
const snapshotCost = 2

// peersAndUsers reads the peers and the users, their two requests taken from the budget together.
func (a *netBirdAPI) peersAndUsers(ctx context.Context) ([]nbPeer, []nbUser, error) {
	if err := a.spend(ctx, snapshotCost); err != nil {
		return nil, nil, err
	}
	var peers []nbPeer
	if err := a.get(ctx, "/api/peers", &peers); err != nil {
		return nil, nil, err
	}
	var users []nbUser
	if err := a.get(ctx, "/api/users", &users); err != nil {
		return nil, nil, err
	}
	return peers, users, nil
}

// accessible returns the peers the peer with that ID may connect to.
func (a *netBirdAPI) accessible(ctx context.Context, id string) ([]nbReachable, error) {
	if !peerID.MatchString(id) {
		return nil, fmt.Errorf("%w: a peer ID of an unexpected shape", ErrUnavailable)
	}
	if err := a.spend(ctx, 1); err != nil {
		return nil, err
	}
	var reachable []nbReachable
	return reachable, a.get(ctx, "/api/peers/"+url.PathEscape(id)+"/accessible-peers", &reachable)
}
