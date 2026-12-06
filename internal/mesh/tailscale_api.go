package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// What the relay reads of the LocalAPI of the tailscaled running beside it: whether it is running
// (GET /localapi/v0/status?peers=false) and WhoIs (GET /localapi/v0/whois?addr=<ip>), in the shapes of tailscale.com/client/tailscale/apitype.WhoIsResponse and
// tailscale.com/tailcfg (Node, UserProfile, PeerCapMap). Unknown fields are ignored. The LocalAPI is not a stable
// API ("v0"); the fields read here are the ones `tailscale whois` and tsnet's WhoIs rely on.

// tsWhoIs is the answer for one address: the node that has it, its owner and the capabilities the node has towards
// this one (the relay's), from the grants in the tailnet policy file.
type tsWhoIs struct {
	Node        *tsNode
	UserProfile *tsUser
	CapMap      map[string][]json.RawMessage
}

// tsNode is a tailcfg.Node.
type tsNode struct {
	ID       int64
	StableID string
	// Name is the node's MagicDNS name (laptop.tail1234.ts.net.).
	Name string
	// User is the owner's user ID; for a tagged node, Tailscale's "tagged-devices" user.
	User int64
	// Sharer is non-zero for a node shared into this tailnet from another one.
	Sharer int64
	// KeyExpiry is zero when the node's key does not expire.
	KeyExpiry time.Time
	Expired   bool
	// Addresses are the node's own addresses, as prefixes (100.101.102.103/32).
	Addresses []string
	Tags      []string
	Hostinfo  struct {
		// ShareeNode: the node is in the network map because it is owned by a user it was shared to (a node of
		// another tailnet's user, shared into this one).
		ShareeNode bool
	}
}

// tsUser is a tailcfg.UserProfile.
type tsUser struct {
	ID        int64
	LoginName string
}

// localAPIHost is the Host header tailscaled requires on its LocalAPI (apitype.LocalAPIHost).
const localAPIHost = "local-tailscaled.sock"

// maxWhoIsAnswer bounds one WhoIs answer (a node, its owner, and the capability values granted to it).
const maxWhoIsAnswer = 4 << 20

// maxStatusAnswer bounds the status with every peer (a large tailnet's network map).
const maxStatusAnswer = 32 << 20

// localAPIConcurrency bounds the LocalAPI requests in flight at once, so a burst of decisions queues instead of
// piling onto tailscaled.
const localAPIConcurrency = 16

// errNoNode is the LocalAPI's 404: no node of the tailnet has that address.
var errNoNode = errors.New("no tailnet node has that address")

// localAPI reads tailscaled's LocalAPI over its unix socket. It sends no credential: tailscaled lets whoever can open
// the socket read (WhoIs needs read access only), so who may use the socket is decided by its file permissions.
type localAPI struct {
	socket string
	client *http.Client
	slots  chan struct{}
}

func newLocalAPI(socket string, timeout time.Duration) *localAPI {
	transport := &http.Transport{
		// Never a proxy, whatever HTTPS_PROXY says: every request goes to the socket.
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:          localAPIConcurrency,
		MaxIdleConnsPerHost:   localAPIConcurrency,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &localAPI{
		socket: socket,
		client: &http.Client{
			Transport:     transport,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		slots: make(chan struct{}, localAPIConcurrency),
	}
}

// whois asks which node has addr. errNoNode when none has it; an ErrUnavailable when tailscaled could not be asked
// or answered in a way that decides nothing.
func (a *localAPI) whois(ctx context.Context, addr netip.Addr) (*tsWhoIs, error) {
	var answer tsWhoIs
	if err := a.get(ctx, "/localapi/v0/whois", url.Values{"addr": {addr.String()}}, &answer); err != nil {
		return nil, err
	}
	if answer.Node == nil || answer.UserProfile == nil {
		return nil, fmt.Errorf("%w: whois on %s: an answer without its node or owner", ErrUnavailable, a.socket)
	}
	return &answer, nil
}

// get reads one LocalAPI path into into: errNoNode for a 404, an ErrUnavailable for anything but a readable 200.
func (a *localAPI) get(ctx context.Context, path string, query url.Values, into any) error {
	return a.getUpTo(ctx, path, query, into, maxWhoIsAnswer)
}

// getUpTo is get for an answer of at most limit bytes.
func (a *localAPI) getUpTo(ctx context.Context, path string, query url.Values, into any, limit int64) error {
	name := strings.TrimPrefix(path, "/localapi/v0/")
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-ctx.Done():
		return fmt.Errorf("%w: %s: %s", ErrUnavailable, name, describeLocal(ctx.Err()))
	}
	target := url.URL{Scheme: "http", Host: localAPIHost, Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnavailable, name, err)
	}
	req.Header.Set("Accept", "application/json")
	response, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s on %s: %s", ErrUnavailable, name, a.socket, describeLocal(err))
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return errNoNode
	default:
		// 403 (the relay may not read the LocalAPI), 5xx, a redirect: no answer.
		return fmt.Errorf("%w: %s on %s answered %d", ErrUnavailable, name, a.socket, response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, limit)).Decode(into); err != nil {
		return fmt.Errorf("%w: %s on %s: unreadable answer", ErrUnavailable, name, a.socket)
	}
	return nil
}

// tsStatus is what the relay reads of ipnstate.Status.
type tsStatus struct {
	// BackendState is Running once tailscaled is logged in and has its network map (else NoState, Starting,
	// NeedsLogin, NeedsMachineAuth or Stopped).
	BackendState string
	Self         *struct {
		TailscaleIPs []string
	}
}

// backendRunning is the one BackendState in which WhoIs answers from a network map.
const backendRunning = "Running"

// running says whether tailscaled is Running, with its own node and addresses: the one state in which its WhoIs
// answers are believed. Without a network map (starting, logged out) its WhoIs answers 404 for every address, which
// would read as "no such node" when it means "no answer"; in other states (Stopped, its key expired) it may still
// answer 200 from the last map it had, which is no longer current.
func (a *localAPI) running(ctx context.Context) error {
	var status tsStatus
	err := a.get(ctx, "/localapi/v0/status", url.Values{"peers": {"false"}}, &status)
	switch {
	case errors.Is(err, errNoNode):
		return fmt.Errorf("%w: status on %s answered 404", ErrUnavailable, a.socket)
	case err != nil:
		return err
	case status.BackendState != backendRunning || status.Self == nil || len(status.Self.TailscaleIPs) == 0:
		return fmt.Errorf("%w: tailscaled on %s is not running (state %q): it has no network map to answer from", ErrUnavailable, a.socket, status.BackendState)
	}
	return nil
}

// describeLocal is a network error without the URL.
func describeLocal(err error) string {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		err = urlError.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	return strings.TrimSpace(err.Error())
}

// has reports whether addr is one of the node's own addresses (a /32 or /128 of it), not one it routes.
func (n *tsNode) has(addr netip.Addr) bool {
	for _, text := range n.Addresses {
		prefix, err := netip.ParsePrefix(text)
		if err == nil && prefix.IsSingleIP() && prefix.Addr().Unmap() == addr {
			return true
		}
	}
	return false
}

// expired: the node's key has expired (Tailscale says so, or its expiry has passed by the relay's clock).
func (n *tsNode) expired(now time.Time) bool {
	return n.Expired || (!n.KeyExpiry.IsZero() && !now.Before(n.KeyExpiry))
}

// shared: the node was shared into this tailnet from another; its owner is someone else's tailnet's user.
func (n *tsNode) shared() bool {
	return n.Sharer != 0 || n.Hostinfo.ShareeNode
}

// tsPeer is what the relay reads of an ipnstate.PeerStatus, for discovery.
type tsPeer struct {
	// ID is the node's stable ID (tailcfg.StableNodeID).
	ID       string
	HostName string
	// DNSName is the node's MagicDNS name (web.tail1234.ts.net.).
	DNSName      string
	TailscaleIPs []string
	Tags         []string
	// AltSharerUserID is non-zero for a node shared into this tailnet from another one (tailcfg.Node.Sharer).
	AltSharerUserID int64
	// ShareeNode: a node of another tailnet's user that a node here was shared to (Hostinfo.ShareeNode).
	ShareeNode bool
}

// sharedIn: the node is another tailnet's, in this one's network map only through a share, either way round; its
// tags are not this tailnet's.
func (p *tsPeer) sharedIn() bool { return p.AltSharerUserID != 0 || p.ShareeNode }

// tsPeers is ipnstate.Status with its peers.
type tsPeers struct {
	BackendState string
	Self         *struct {
		TailscaleIPs []string
	}
	Peer map[string]*tsPeer
}

// peers reads the status with every peer (GET /localapi/v0/status), believed only from a running tailscaled with its
// own node and addresses, as running says: otherwise its peers are none, or those of an old map.
func (a *localAPI) peers(ctx context.Context) ([]*tsPeer, error) {
	var status tsPeers
	err := a.getUpTo(ctx, "/localapi/v0/status", nil, &status, maxStatusAnswer)
	switch {
	case errors.Is(err, errNoNode):
		return nil, fmt.Errorf("%w: status on %s answered 404", ErrUnavailable, a.socket)
	case err != nil:
		return nil, err
	case status.BackendState != backendRunning || status.Self == nil || len(status.Self.TailscaleIPs) == 0:
		return nil, fmt.Errorf("%w: tailscaled on %s is not running (state %q): it has no network map to list from", ErrUnavailable, a.socket, status.BackendState)
	}
	peers := make([]*tsPeer, 0, len(status.Peer))
	for _, peer := range status.Peer {
		if peer != nil {
			peers = append(peers, peer)
		}
	}
	return peers, nil
}
