// Command access-service is a reference access service for ShellSetu: the four operations of
// docs/access-service.openapi.yaml (targets, authorize, sessions, heartbeat), answered from a YAML file of servers
// and rules, with the sessions kept in memory and the relay let in by a static token (the relay's ACCESS_API_TOKEN).
//
// It is meant to be copied and changed, not run as it is: replace the YAML file with your CMDB, NetBox, LDAP groups
// or a database, and the in-memory sessions with a table. It imports nothing from ShellSetu, so this directory can be
// copied anywhere and built with `go build`. See README.md.
//
//	ACCESS_API_TOKEN=$(openssl rand -hex 32) CONFIG=access.yaml LISTEN=127.0.0.1:8090 go run .
package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config is the YAML file: the servers there are, the groups people are in, and who may open what.
type Config struct {
	Servers []Server `yaml:"servers"`
	// Groups maps a group name to its members' sign-in addresses. The relay sends only the person's sign-in address
	// (the `email` field), never their groups, so a real service looks the groups up itself: in the identity
	// provider (Microsoft Graph, Okta, Keycloak's admin API), in LDAP, or in SCIM data it receives.
	Groups map[string][]string `yaml:"groups"`
	Rules  []Rule              `yaml:"rules"`
}

// Server is one server a person may be offered.
type Server struct {
	// ID is what the relay sends back in authorize and sessions; it defaults to the name. Keep it stable.
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	// Host is the address the relay dials. An IP address is best (see docs/ACCESS_SERVICE.md).
	Host string `yaml:"host"`
	// Port is the port the relay dials Host on (API 1.5.0); 0 (not given) is 22.
	Port int `yaml:"port"`
}

// Rule lets some people open some servers, optionally only from some networks.
type Rule struct {
	Users   []string `yaml:"users"`
	Groups  []string `yaml:"groups"`
	Servers []string `yaml:"servers"` // server names; "*" is every server
	// From, when set, are the networks the person's browser must connect from: a stand-in for a device check (an
	// MDM, a VPN or a ZTNA product, or asking a mesh network such as NetBird). None of them is needed.
	From []netip.Prefix `yaml:"from"`
}

// person is what the relay says about who asks: verified sign-in address and the browser's address.
type person struct {
	Email         string `json:"email"`
	ClientAddress string `json:"clientAddress"`
}

// session is one session on record. A real service stores these in a database: the record is the point.
type session struct {
	person
	SessionID              string `json:"sessionId"`
	TargetID               string `json:"targetId"`
	RelayInstance          string `json:"relayInstance"`
	CertificateSerial      string `json:"certificateSerial,omitempty"`
	CertificateFingerprint string `json:"certificateFingerprint,omitempty"`
	CertificateVerified    bool   `json:"certificateVerified,omitempty"`
	// Port is the port the relay dialled, absent for 22 (API 1.5.0); since 1.6.0 it may be one the person chose.
	Port           int       `json:"port,omitempty"`
	State          string    `json:"state"` // OPEN or ENDED
	Started        time.Time `json:"startedAt"`
	LastSeen       time.Time `json:"-"`
	EndReason      string    `json:"endReason,omitempty"`
	BytesToServer  int64     `json:"bytesToServer"`
	BytesToBrowser int64     `json:"bytesToBrowser"`
}

// The states of a session on record.
const (
	stateOpen  = "OPEN"
	stateEnded = "ENDED"
)

const (
	// silenceLimit: a session no relay has reported for this long is ended, as the relay itself does.
	silenceLimit = 2 * time.Minute
	// keepEnded: how long an ended session stays in memory. A real service keeps its records in a database.
	keepEnded = time.Hour
)

// target is a server as the relay reads it, in targets, authorize and sessions answers.
type target struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	Host string `json:"host"`
	// Port is left out for port 22, as a service before API 1.5.0 answers.
	Port int `json:"port,omitempty"`
}

// Service answers the relay.
type Service struct {
	config Config
	token  string
	log    *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	token := os.Getenv("ACCESS_API_TOKEN")
	config, err := loadConfig(envOr("CONFIG", "access.yaml"))
	if err == nil && len(token) < 32 {
		err = errors.New("ACCESS_API_TOKEN must be set, at least 32 characters (openssl rand -hex 32)")
	}
	if err != nil {
		logger.Error("not starting", "err", err)
		os.Exit(1)
	}
	service := New(config, token, logger)
	server := &http.Server{Addr: envOr("LISTEN", "127.0.0.1:8090"), Handler: service.Handler(), ReadHeaderTimeout: 10 * time.Second}
	logger.Info("listening", "addr", server.Addr, "servers", len(config.Servers), "rules", len(config.Rules))
	// Behind TLS in production: the relay accepts plain http only for localhost.
	if err := server.ListenAndServe(); err != nil {
		logger.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// New builds the service.
func New(config Config, token string, logger *slog.Logger) *Service {
	return &Service{config: config, token: token, log: logger, sessions: map[string]*session{}}
}

// Handler routes the four operations. The relay appends them to its ACCESS_API_URL.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/web-ssh/targets", s.targets)
	mux.HandleFunc("POST /api/v1/web-ssh/authorize", s.authorize)
	mux.HandleFunc("POST /api/v1/web-ssh/sessions", s.openSession)
	mux.HandleFunc("POST /api/v1/web-ssh/sessions/heartbeat", s.heartbeat)
	return s.onlyTheRelay(mux)
}

// onlyTheRelay lets in requests that carry the static token, compared in constant time; everything else is 401.
func (s *Service) onlyTheRelay(next http.Handler) http.Handler {
	want := []byte("Bearer " + s.token)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if subtle.ConstantTimeCompare([]byte(req.Header.Get("Authorization")), want) != 1 {
			refuse(w, http.StatusUnauthorized, "UNAUTHORIZED")
			return
		}
		next.ServeHTTP(w, req)
	})
}

// allowed returns the servers who may open from where they are, in the file's order.
func (s *Service) allowed(who person) []Server {
	var servers []Server
	for _, server := range s.config.Servers {
		if slices.ContainsFunc(s.config.Rules, func(rule Rule) bool { return s.grants(rule, who, server) }) {
			servers = append(servers, server)
		}
	}
	return servers
}

// grants reports whether rule lets who open server.
func (s *Service) grants(rule Rule, who person, server Server) bool {
	if !slices.Contains(rule.Servers, "*") && !slices.Contains(rule.Servers, server.Name) {
		return false
	}
	if !slices.Contains(rule.Users, who.Email) && !slices.ContainsFunc(rule.Groups, func(group string) bool {
		return slices.Contains(s.config.Groups[group], who.Email)
	}) {
		return false
	}
	return len(rule.From) == 0 || inNetworks(who.ClientAddress, rule.From)
}

func inNetworks(address string, networks []netip.Prefix) bool {
	addr, err := netip.ParseAddr(address)
	return err == nil && slices.ContainsFunc(networks, func(network netip.Prefix) bool { return network.Contains(addr.Unmap()) })
}

// find returns the server with that ID among those who may open now.
func (s *Service) find(who person, targetID string) (Server, bool) {
	for _, server := range s.allowed(who) {
		if server.ID == targetID {
			return server, true
		}
	}
	return Server{}, false
}

// targets: the servers this person may open. 200 with an empty list for someone with none.
func (s *Service) targets(w http.ResponseWriter, req *http.Request) {
	var who person
	if !decode(w, req, &who) {
		return
	}
	list := s.allowed(who)
	targets := make([]target, 0, len(list))
	for _, server := range list {
		targets = append(targets, target(server))
	}
	reply(w, http.StatusOK, map[string]any{"targets": targets})
}

// authorize: may this person open this one server now, and where is it. A "no" is a 200 with allowed false.
func (s *Service) authorize(w http.ResponseWriter, req *http.Request) {
	var body struct {
		person
		TargetID string `json:"targetId"`
	}
	if !decode(w, req, &body) {
		return
	}
	type decision struct {
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason,omitempty"`
		*target
	}
	server, ok := s.find(body.person, body.TargetID)
	if !ok {
		reply(w, http.StatusOK, decision{Reason: reasonNotReachable})
		return
	}
	reply(w, http.StatusOK, decision{Allowed: true, target: &target{Name: server.Name, Host: server.Host, Port: server.Port}})
}

// openSession records a session the relay is about to carry, deciding again rather than trusting that the relay
// asked authorize. The same session reported twice changes nothing; the same ID for something else is a conflict.
func (s *Service) openSession(w http.ResponseWriter, req *http.Request) {
	var body session
	if !decode(w, req, &body) {
		return
	}
	if body.SessionID == "" || body.RelayInstance == "" {
		refuse(w, http.StatusBadRequest, badRequest)
		return
	}
	server, ok := s.find(body.person, body.TargetID)
	// A port the person chose (API 1.6.0) is fine, unless it is where another server of the file is: then the session
	// would be that server, recorded as this one.
	if !ok || s.portOfAnother(server, body.Port) {
		refuse(w, http.StatusForbidden, reasonNotReachable)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	known, exists := s.sessions[body.SessionID]
	if exists && (known.person != body.person || known.TargetID != body.TargetID) {
		refuse(w, http.StatusConflict, "SESSION_CONFLICT")
		return
	}
	if !exists {
		now := time.Now().UTC()
		body.State, body.Started, body.LastSeen = stateOpen, now, now
		s.sessions[body.SessionID], known = &body, &body
		// This line is the audit record here; a real service writes a row.
		s.log.Info("session opened", "session", body.SessionID, "user", body.Email, "target", body.TargetID, "cert_serial", body.CertificateSerial)
	}
	reply(w, http.StatusCreated, struct {
		SessionID string    `json:"sessionId"`
		State     string    `json:"state"`
		StartedAt time.Time `json:"startedAt"`
		target
	}{known.SessionID, known.State, known.Started, target{Name: server.Name, Host: server.Host, Port: server.Port}})
}

// portOfAnother reports whether port (the one the relay dialled; 0 is 22) on server's host is another server of the
// file: a port the person chose that is not server's own.
func (s *Service) portOfAnother(server Server, port int) bool {
	dialled := orPort22(port)
	if dialled == orPort22(server.Port) {
		return false
	}
	for _, other := range s.config.Servers {
		if other.ID != server.ID && hostKey(other.Host) == hostKey(server.Host) && orPort22(other.Port) == dialled {
			return true
		}
	}
	return false
}

// hostKey is how a host is spelled for comparing: an IP address unmapped and without a zone, a name in lower case
// without a trailing dot. Two names for one machine (a CNAME) are told apart this way: a service that knows its
// servers' addresses compares those.
func hostKey(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().WithZone("").String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// orPort22 is port, 22 for 0.
func orPort22(port int) int {
	if port == 0 {
		return 22
	}
	return port
}

// heartbeatBody is what a relay instance reports every 20 seconds.
type heartbeatBody struct {
	RelayInstance string   `json:"relayInstance"`
	Open          []string `json:"open"`
	Closed        []struct {
		SessionID      string `json:"sessionId"`
		Reason         string `json:"reason"`
		BytesToServer  int64  `json:"bytesToServer"`
		BytesToBrowser int64  `json:"bytesToBrowser"`
	} `json:"closed"`
}

// heartbeat records the ended sessions (the first report of an end stands) and answers which open ones to cut:
// those this instance did not open here, and those whose access no longer holds (the file was changed and
// reloaded, in a service that reloads it).
func (s *Service) heartbeat(w http.ResponseWriter, req *http.Request) {
	var body heartbeatBody
	if !decode(w, req, &body) {
		return
	}
	if body.RelayInstance == "" {
		refuse(w, http.StatusBadRequest, badRequest)
		return
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ended := range body.Closed {
		if known, ok := s.sessions[ended.SessionID]; ok && known.State == stateOpen {
			known.State, known.EndReason, known.LastSeen = stateEnded, ended.Reason, now
			known.BytesToServer, known.BytesToBrowser = ended.BytesToServer, ended.BytesToBrowser
			s.log.Info("session ended", "session", known.SessionID, "reason", ended.Reason, "bytes_to_server", ended.BytesToServer)
		}
	}
	disconnect := []string{}
	for _, id := range body.Open {
		known, ok := s.sessions[id]
		if !ok || known.State != stateOpen || known.RelayInstance != body.RelayInstance {
			disconnect = append(disconnect, id)
			continue
		}
		known.LastSeen = now
		if _, still := s.find(known.person, known.TargetID); !still {
			disconnect = append(disconnect, id)
		}
	}
	s.endSilentLocked(now)
	reply(w, http.StatusOK, map[string]any{"disconnect": disconnect})
}

// endSilentLocked ends the sessions no relay has reported for silenceLimit (the relay has closed them too), and
// forgets the ones that ended more than keepEnded ago.
func (s *Service) endSilentLocked(now time.Time) {
	for id, known := range s.sessions {
		switch {
		case known.State == stateOpen && now.Sub(known.LastSeen) > silenceLimit:
			known.State, known.EndReason, known.LastSeen = stateEnded, "TIMEOUT", now
		case known.State == stateEnded && now.Sub(known.LastSeen) > keepEnded:
			delete(s.sessions, id)
		}
	}
}

// decode reads a JSON body of at most 1 MiB. Fields it does not know are ignored, as the API asks: later relays send
// more of them.
func decode(w http.ResponseWriter, req *http.Request, into any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(into); err != nil {
		// Anything but a 2xx or a refusal code means "could not answer" to the relay: it then allows nothing.
		refuse(w, http.StatusBadRequest, badRequest)
		return false
	}
	return true
}

// badRequest answers a request the relay would never send: the relay reads it as "could not answer".
const badRequest = "BAD_REQUEST"

// reasonNotReachable is the refusal code for a server this person may not open (from where they are).
const reasonNotReachable = "NOT_REACHABLE"

// refuse answers {"error": code}: with 403 or 409 and one of the API's refusal codes it is a refusal about the
// person or the session; with any other status the relay reads it as "could not answer".
func refuse(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
