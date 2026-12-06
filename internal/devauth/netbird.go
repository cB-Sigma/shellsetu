package devauth

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// NetBirdPeer is a peer the fake NetBird knows.
type NetBirdPeer struct {
	ID     string
	IP     string
	IPv6   string
	UserID string
	// Groups are group IDs.
	Groups           []string
	LoginExpired     bool
	ApprovalRequired bool
	// DNSLabel is the peer's dns_label; empty means "peer-<ID>.netbird.cloud".
	DNSLabel string
}

// NetBirdUser is a user the fake NetBird knows.
type NetBirdUser struct {
	ID          string
	Email       string
	ServiceUser bool
	Blocked     bool
	// Status is NetBird's status; empty means "active" ("blocked" when Blocked).
	Status          string
	PendingApproval bool
}

// NetBird stands in for NetBird's management API, the three reads the relay's mesh check makes (GET /api/peers,
// GET /api/users, GET /api/peers/{id}/accessible-peers), in NetBird's shapes. Only "Authorization: Token <Token>"
// is let in (401 otherwise). Reach says which peers each peer may connect to, as NetBird's policies would; a test
// changes it with Revoke and makes the API fail with SetStatus. /_admin/ controls the same for the end-to-end suite.
type NetBird struct {
	Token string
	Peers []NetBirdPeer
	Users []NetBirdUser
	// Reach maps a peer ID to the IDs of the peers it may connect to.
	Reach map[string][]string

	mu      sync.Mutex
	status  int
	failing map[string]int
	revoked map[[2]string]bool
	calls   map[string]int
	// groups are SetGroups's memberships, by peer ID, in place of the peer's Groups.
	groups map[string][]string
}

// keyMessage is the field of NetBird's error bodies.
const keyMessage = "message"

// Handler serves the fake API and its controls.
func (n *NetBird) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/peers", n.guarded("peers", n.peers))
	mux.HandleFunc("GET /api/users", n.guarded("users", n.users))
	mux.HandleFunc("GET /api/peers/{id}/accessible-peers", n.guarded("accessible-peers", n.accessible))
	mux.HandleFunc("POST /_admin/revoke", func(w http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		n.Revoke(query.Get("from"), query.Get("to"), query.Get("restore") == "")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /_admin/status", func(w http.ResponseWriter, req *http.Request) {
		code, _ := strconv.Atoi(req.URL.Query().Get("code"))
		n.SetStatus(code)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /_admin/groups", func(w http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		var groups []string
		if list := query.Get("groups"); list != "" {
			groups = strings.Split(list, ",")
		}
		n.SetGroups(query.Get("peer"), groups...)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /_admin/calls", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, n.Calls()) })
	return mux
}

// Revoke takes away (or with revoke false gives back) the reach from one peer to another.
func (n *NetBird) Revoke(from, to string, revoke bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.revoked == nil {
		n.revoked = map[[2]string]bool{}
	}
	n.revoked[[2]string{from, to}] = revoke
}

// SetGroups puts the peer with that ID in these groups (IDs) only, from now on.
func (n *NetBird) SetGroups(id string, groups ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.groups == nil {
		n.groups = map[string][]string{}
	}
	n.groups[id] = append([]string{}, groups...)
}

// SetStatus makes every API request answer code (0: answer normally).
func (n *NetBird) SetStatus(code int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.status = code
}

// FailPeer makes the accessible-peers request of one peer answer code (0: answer normally).
func (n *NetBird) FailPeer(id string, code int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.failing == nil {
		n.failing = map[string]int{}
	}
	n.failing[id] = code
}

// Calls counts the API requests by endpoint ("peers", "users", "accessible-peers").
func (n *NetBird) Calls() map[string]int {
	n.mu.Lock()
	defer n.mu.Unlock()
	calls := map[string]int{}
	for name, count := range n.calls {
		calls[name] = count
	}
	return calls
}

func (n *NetBird) guarded(name string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		n.mu.Lock()
		if n.calls == nil {
			n.calls = map[string]int{}
		}
		n.calls[name]++
		status := n.status
		n.mu.Unlock()
		want := "Token " + n.Token
		if n.Token == "" || subtle.ConstantTimeCompare([]byte(req.Header.Get("Authorization")), []byte(want)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{keyMessage: "token invalid", "code": "401"})
			return
		}
		if status != 0 {
			writeJSON(w, status, map[string]string{keyMessage: "fake failure"})
			return
		}
		next(w, req)
	}
}

type netBirdGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type netBirdPeerBody struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Hostname         string         `json:"hostname"`
	IP               string         `json:"ip"`
	IPv6             string         `json:"ipv6,omitempty"`
	DNSLabel         string         `json:"dns_label"`
	UserID           string         `json:"user_id"`
	Groups           []netBirdGroup `json:"groups"`
	LoginExpired     bool           `json:"login_expired"`
	ApprovalRequired bool           `json:"approval_required"`
	Connected        bool           `json:"connected"`
}

// peerBody is the peer in NetBird's shape. The caller holds n.mu.
func (n *NetBird) peerBody(peer NetBirdPeer) netBirdPeerBody {
	memberOf := peer.Groups
	if set, ok := n.groups[peer.ID]; ok {
		memberOf = set
	}
	groups := make([]netBirdGroup, 0, len(memberOf))
	for _, id := range memberOf {
		groups = append(groups, netBirdGroup{ID: id, Name: "group " + id})
	}
	label := peer.DNSLabel
	if label == "" {
		label = "peer-" + peer.ID + ".netbird.cloud"
	}
	return netBirdPeerBody{
		ID: peer.ID, Name: "peer-" + peer.ID, Hostname: "host-" + peer.ID, IP: peer.IP, IPv6: peer.IPv6, DNSLabel: label, UserID: peer.UserID,
		Groups: groups, LoginExpired: peer.LoginExpired, ApprovalRequired: peer.ApprovalRequired, Connected: true,
	}
}

func (n *NetBird) peers(w http.ResponseWriter, _ *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	bodies := make([]netBirdPeerBody, 0, len(n.Peers))
	for _, peer := range n.Peers {
		bodies = append(bodies, n.peerBody(peer))
	}
	writeJSON(w, http.StatusOK, bodies)
}

func (n *NetBird) users(w http.ResponseWriter, _ *http.Request) {
	type userBody struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		Name          string `json:"name"`
		Role          string `json:"role"`
		Status        string `json:"status"`
		IsServiceUser bool   `json:"is_service_user"`
		IsBlocked     bool   `json:"is_blocked"`
		Pending       bool   `json:"pending_approval"`
	}
	bodies := make([]userBody, 0, len(n.Users))
	for _, user := range n.Users {
		status := user.Status
		switch {
		case status != "":
		case user.Blocked:
			status = "blocked"
		default:
			status = "active"
		}
		bodies = append(bodies, userBody{
			ID: user.ID, Email: user.Email, Name: user.ID, Role: "user", Status: status, IsServiceUser: user.ServiceUser, IsBlocked: user.Blocked,
			Pending: user.PendingApproval,
		})
	}
	writeJSON(w, http.StatusOK, bodies)
}

func (n *NetBird) accessible(w http.ResponseWriter, req *http.Request) {
	from := req.PathValue("id")
	known := false
	for _, peer := range n.Peers {
		known = known || peer.ID == from
	}
	if !known {
		writeJSON(w, http.StatusNotFound, map[string]string{keyMessage: "peer not found"})
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if code := n.failing[from]; code != 0 {
		writeJSON(w, code, map[string]string{keyMessage: "fake failure"})
		return
	}
	bodies := []netBirdPeerBody{}
	for _, to := range n.Reach[from] {
		if n.revoked[[2]string{from, to}] {
			continue
		}
		for _, peer := range n.Peers {
			if peer.ID == to {
				body := n.peerBody(peer)
				body.Groups = nil
				bodies = append(bodies, body)
			}
		}
	}
	writeJSON(w, http.StatusOK, bodies)
}
