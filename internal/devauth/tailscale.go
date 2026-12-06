package devauth

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TailscaleNode is a node the fake tailscaled knows.
type TailscaleNode struct {
	ID       int64
	StableID string
	// Addresses are the node's own IP addresses (written as /32 or /128 prefixes, as Tailscale does).
	Addresses []string
	// Reported, when set, are the prefixes the answer gives as the node's addresses instead of Addresses (a subnet
	// router found by an address it routes).
	Reported []string
	// UserID and Login are its owner's; a tagged node's owner is the "tagged-devices" user.
	UserID int64
	Login  string
	Tags   []string
	// Sharer is non-zero for a node shared in from another tailnet, by that user.
	Sharer int64
	// ShareeNode: the node is in the network map because its owner shared it to a user here (Hostinfo.ShareeNode);
	// Tailscale may say so with or without Sharer.
	ShareeNode bool
	Expired    bool
	KeyExpiry  time.Time
	// Targets are the capability's targets the node is granted towards the relay, one grant per slice; nil: no
	// grant at all.
	Targets [][]string
	// Raw, when set, are the capability's values as given (for values of the wrong shape), in place of Targets.
	Raw []json.RawMessage
	// HostName is the node's host name in the status; empty means its StableID. Its MagicDNS name is
	// <HostName>.tail0000.ts.net.
	HostName string
}

const (
	// tsRunning is the BackendState of a tailscaled with a network map.
	tsRunning = "Running"
	// tsIPsField is ipnstate.Status's (and its Self's) field for the node's own addresses.
	tsIPsField = "TailscaleIPs"
	// tsOnline is a node's field that says it is connected.
	tsOnline = "Online"
)

// Tailscale stands in for the LocalAPI of the tailscaled beside the relay: the two reads the relay's mesh check
// makes (GET /localapi/v0/status?peers=false and GET /localapi/v0/whois?addr=), in tailscale.com's shapes
// (ipnstate.Status, apitype.WhoIsResponse, tailcfg.Node, tailcfg.UserProfile), with the capability Capability
// carrying each node's Targets. Like tailscaled it answers only requests with Host "local-tailscaled.sock" and
// without Origin or Referer (403 otherwise), and 404 for an address no node has. SetBackendState makes it a
// tailscaled that is not running (e.g. "NeedsLogin"): no Self in its status, and, having no network map, 404 to every
// WhoIs; SetSelf and SetStaleMap make it report its own node or answer from an old map all the same, and
// LoseMapAfter logs it out part-way through. MaxInFlight is the most requests it was answering at once. A test takes a target out of every grant with Revoke, makes WhoIs fail with SetStatus, answer garbage with
// SetBody, or answer late with SetDelay. Admin serves the same controls for the end-to-end suite.
type Tailscale struct {
	Capability string
	Nodes      []TailscaleNode

	mu      sync.Mutex
	backend string
	status  int
	body    string
	delay   time.Duration
	revoked map[string]bool
	// raws are SetRaw's values, by StableID.
	raws  map[string][]json.RawMessage
	calls int
	// statuses counts the status requests.
	statuses int
	// self, when selfSet, are the addresses Self reports in every state.
	self    []string
	selfSet bool
	stale   bool
	// statusDelay is how long each status request waits before it answers.
	statusDelay time.Duration
	// lose counts down the answers until the state becomes NeedsLogin (0: never).
	lose     int
	inFlight int
	most     int
	// tags are SetTags's tags, by StableID, in place of the node's Tags.
	tags map[string][]string
}

// Handler serves the fake LocalAPI.
func (t *Tailscale) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /localapi/v0/whois", t.whois)
	mux.HandleFunc("GET /localapi/v0/status", t.serveStatus)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.mu.Lock()
		t.inFlight++
		t.most = max(t.most, t.inFlight)
		t.mu.Unlock()
		defer func() {
			t.mu.Lock()
			t.inFlight--
			t.mu.Unlock()
		}()
		mux.ServeHTTP(w, req)
		t.countDown()
	})
}

// MaxInFlight is the most requests the fake was answering at the same time.
func (t *Tailscale) MaxInFlight() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.most
}

// SetSelf makes the status report Self, with these addresses (none: no addresses), in every state.
func (t *Tailscale) SetSelf(addresses ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.self, t.selfSet = append([]string{}, addresses...), true
}

// SetStaleMap makes WhoIs answer from the nodes in every state, as a stopped tailscaled may from its last map.
func (t *Tailscale) SetStaleMap(stale bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stale = stale
}

// SetStatusDelay makes every status request wait d before it answers.
func (t *Tailscale) SetStatusDelay(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.statusDelay = d
}

// LoseMapAfter makes the state NeedsLogin once n more requests (status or WhoIs) have been answered.
func (t *Tailscale) LoseMapAfter(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lose = n
}

// Admin serves the controls: POST /_admin/revoke?target=<entry>[&restore=1], POST /_admin/status?code=<n>, and
// GET /_admin/calls ({"whois": n}).
func (t *Tailscale) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /_admin/revoke", func(w http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		t.Revoke(query.Get("target"), query.Get("restore") == "")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /_admin/status", func(w http.ResponseWriter, req *http.Request) {
		code, _ := strconv.Atoi(req.URL.Query().Get("code"))
		t.SetStatus(code)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /_admin/backend", func(w http.ResponseWriter, req *http.Request) {
		t.SetBackendState(req.URL.Query().Get("state"))
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /_admin/tags", func(w http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		var tags []string
		if list := query.Get("tags"); list != "" {
			tags = strings.Split(list, ",")
		}
		t.SetTags(query.Get("node"), tags...)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /_admin/calls", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]int{"whois": t.Calls(), "status": t.StatusCalls()})
	})
	return mux
}

// ListenUnix serves the fake LocalAPI on a unix socket at path (removed first if it is there) until the listener it
// returns is closed.
func (t *Tailscale) ListenUnix(path string) (net.Listener, error) {
	_ = os.Remove(path)
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: t.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	return listener, nil
}

// Revoke takes the entry (an address or a tag) out of every grant, or with revoke false gives it back.
func (t *Tailscale) Revoke(entry string, revoke bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.revoked == nil {
		t.revoked = map[string]bool{}
	}
	t.revoked[entry] = revoke
}

// SetRaw gives the node with that StableID these capability values from now on (in place of Raw and Targets).
func (t *Tailscale) SetRaw(stableID string, values ...json.RawMessage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.raws == nil {
		t.raws = map[string][]json.RawMessage{}
	}
	t.raws[stableID] = values
}

// SetTags gives the node with that StableID these tags from now on (in its status and its WhoIs answer).
func (t *Tailscale) SetTags(stableID string, tags ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tags == nil {
		t.tags = map[string][]string{}
	}
	t.tags[stableID] = append([]string{}, tags...)
}

// tagsOf are the node's tags now.
func (t *Tailscale) tagsOf(node TailscaleNode) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tags, ok := t.tags[node.StableID]; ok {
		return tags
	}
	return node.Tags
}

// SetBackendState makes tailscaled's state state ("": Running).
func (t *Tailscale) SetBackendState(state string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.backend = state
}

func (t *Tailscale) backendState() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.backend == "" {
		return tsRunning
	}
	return t.backend
}

// StatusCalls counts the status requests.
func (t *Tailscale) StatusCalls() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statuses
}

// localAPIRequest: tailscaled's own checks of a LocalAPI request (403 otherwise).
func localAPIRequest(w http.ResponseWriter, req *http.Request) bool {
	if req.Host != "local-tailscaled.sock" || req.Header.Get("Origin") != "" || req.Referer() != "" {
		http.Error(w, "invalid localapi request", http.StatusForbidden)
		return false
	}
	return true
}

// serveStatus answers as tailscaled's status: its state and, when running, its own node and (unless peers=false) its
// peers, every node, as ipnstate.PeerStatus keyed by a node key. A tailscaled that is not running has no peers; one
// answering from a stale map (SetStaleMap) still lists them.
func (t *Tailscale) serveStatus(w http.ResponseWriter, req *http.Request) {
	if !localAPIRequest(w, req) {
		return
	}
	t.mu.Lock()
	t.statuses++
	delay := t.statusDelay
	t.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-req.Context().Done():
			return
		}
	}
	state := t.backendState()
	t.mu.Lock()
	addresses, selfSet := t.self, t.selfSet
	t.mu.Unlock()
	if !selfSet {
		addresses = []string{"100.100.100.100"}
	}
	body := map[string]any{"Version": "fake", "BackendState": state, tsIPsField: []string{}}
	if state == tsRunning || selfSet {
		body["Self"] = map[string]any{"ID": "n-relay", "HostName": "relay", tsIPsField: addresses, tsOnline: true}
		body[tsIPsField] = addresses
	}
	t.mu.Lock()
	stale := t.stale
	t.mu.Unlock()
	if req.URL.Query().Get("peers") != "false" && (state == tsRunning || stale) {
		body["Peer"] = t.peerStatuses()
	}
	writeJSON(w, http.StatusOK, body)
}

// peerStatuses are the nodes as the status's Peer map.
func (t *Tailscale) peerStatuses() map[string]any {
	peers := map[string]any{}
	for i, node := range t.Nodes {
		host := node.HostName
		if host == "" {
			host = node.StableID
		}
		status := map[string]any{
			"ID": node.StableID, "PublicKey": "nodekey:" + strconv.Itoa(i), "HostName": host, "DNSName": host + ".tail0000.ts.net.",
			"UserID": node.UserID, tsIPsField: node.Addresses, tsOnline: true,
		}
		if tags := t.tagsOf(node); len(tags) > 0 {
			status["Tags"] = tags
		}
		// As ipnlocal fills ipnstate.PeerStatus: AltSharerUserID from Node.Sharer, ShareeNode from Hostinfo.
		if node.Sharer != 0 {
			status["AltSharerUserID"] = node.Sharer
		}
		if node.ShareeNode {
			status["ShareeNode"] = true
		}
		if node.Expired {
			status["Expired"] = true
		}
		peers["nodekey:"+strconv.Itoa(i)] = status
	}
	return peers
}

// SetStatus makes every WhoIs answer code (0: answer normally).
func (t *Tailscale) SetStatus(code int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.status = code
}

// SetBody makes every WhoIs answer 200 with body ("": answer normally).
func (t *Tailscale) SetBody(body string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.body = body
}

// SetDelay makes every WhoIs wait d before it answers.
func (t *Tailscale) SetDelay(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.delay = d
}

// Calls counts the WhoIs requests.
func (t *Tailscale) Calls() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

func (t *Tailscale) whois(w http.ResponseWriter, req *http.Request) {
	t.mu.Lock()
	t.calls++
	status, body, delay, stale := t.status, t.body, t.delay, t.stale
	t.mu.Unlock()
	if !localAPIRequest(w, req) {
		return
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-req.Context().Done():
			return
		}
	}
	switch {
	case t.backendState() != tsRunning && !stale:
		// No network map: no node matches.
		http.Error(w, "no match for IP:port", http.StatusNotFound)
		return
	case status != 0:
		http.Error(w, "fake failure", status)
		return
	case body != "":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
		return
	}
	addr, err := parseWhoIsAddr(req.FormValue("addr"))
	if err != nil {
		http.Error(w, "invalid 'addr' parameter", http.StatusBadRequest)
		return
	}
	for _, node := range t.Nodes {
		if node.hasAddress(addr) {
			writeJSON(w, http.StatusOK, t.answer(node))
			return
		}
	}
	http.Error(w, "no match for IP:port", http.StatusNotFound)
}

// countDown logs the fake out when LoseMapAfter's count is reached.
func (t *Tailscale) countDown() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lose > 0 {
		t.lose--
		if t.lose == 0 {
			t.backend = "NeedsLogin"
		}
	}
}

// parseWhoIsAddr reads "addr" as tailscaled does: an IP address or an IP:port.
func parseWhoIsAddr(value string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr, nil
	}
	addrPort, err := netip.ParseAddrPort(value)
	return addrPort.Addr(), err
}

func (n TailscaleNode) hasAddress(addr netip.Addr) bool {
	for _, text := range n.Addresses {
		if parsed, err := netip.ParseAddr(text); err == nil && parsed == addr {
			return true
		}
	}
	return false
}

// answer is the WhoIs answer for node, in Tailscale's field names.
func (t *Tailscale) answer(node TailscaleNode) map[string]any {
	prefixes := make([]string, 0, len(node.Addresses))
	for _, text := range node.Addresses {
		if addr, err := netip.ParseAddr(text); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()).String())
		}
	}
	if node.Reported != nil {
		prefixes = node.Reported
	}
	body := map[string]any{
		"ID": node.ID, "StableID": node.StableID, "Name": node.StableID + ".tail0000.ts.net.", "User": node.UserID,
		"Key": "nodekey:0000", "Addresses": prefixes, "AllowedIPs": prefixes, tsOnline: true,
		"Hostinfo": map[string]any{"Hostname": node.StableID, "ShareeNode": node.ShareeNode},
	}
	tags := t.tagsOf(node)
	if len(tags) > 0 {
		body["Tags"] = tags
	}
	if node.Sharer != 0 {
		body["Sharer"] = node.Sharer
	}
	if node.Expired {
		body["Expired"] = true
	}
	if !node.KeyExpiry.IsZero() {
		body["KeyExpiry"] = node.KeyExpiry.UTC().Format(time.RFC3339)
	}
	login := node.Login
	if len(tags) > 0 && login == "" {
		login = "tagged-devices"
	}
	capMap := map[string]any{}
	if values := t.capabilityValues(node); values != nil {
		capMap[t.Capability] = values
	}
	return map[string]any{
		"Node":        body,
		"UserProfile": map[string]any{"ID": node.UserID, "LoginName": login, "DisplayName": login},
		"CapMap":      capMap,
	}
}

// capabilityValues are the node's grants of the capability, minus what was revoked; nil when it has none.
func (t *Tailscale) capabilityValues(node TailscaleNode) []json.RawMessage {
	t.mu.Lock()
	set, ok := t.raws[node.StableID]
	t.mu.Unlock()
	if ok {
		return set
	}
	if node.Raw != nil {
		return node.Raw
	}
	if node.Targets == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	values := make([]json.RawMessage, 0, len(node.Targets))
	for _, grant := range node.Targets {
		kept := []string{}
		for _, entry := range grant {
			if !t.revoked[entry] {
				kept = append(kept, entry)
			}
		}
		value, _ := json.Marshal(map[string][]string{"targets": kept})
		values = append(values, value)
	}
	return values
}
