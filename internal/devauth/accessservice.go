package devauth

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// AccessServiceTarget is a server the fake access service offers.
type AccessServiceTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
	// Port is the port the relay is to dial (since 1.5.0); 0 is left out, which means 22.
	Port int    `json:"port,omitempty"`
	Kind string `json:"kind"`
}

// AccessServiceSession is a session the fake access service has on record.
type AccessServiceSession struct {
	SessionID      string `json:"sessionId"`
	Email          string `json:"email"`
	ClientAddress  string `json:"clientAddress"`
	TargetID       string `json:"targetId"`
	RelayInstance  string `json:"relayInstance"`
	State          string `json:"state"`
	EndReason      string `json:"endReason,omitempty"`
	BytesToServer  int64  `json:"bytesToServer"`
	BytesToBrowser int64  `json:"bytesToBrowser"`
	// CertificateSerial and CertificateFingerprint are what the relay reported about the certificate the session
	// logs in with (the browser's claim); empty when it reported none.
	CertificateSerial      string `json:"certificateSerial,omitempty"`
	CertificateFingerprint string `json:"certificateFingerprint,omitempty"`
	// CertificateVerified is what the relay said since 1.3.0: true when it issued that certificate to this person.
	CertificateVerified bool `json:"certificateVerified,omitempty"`
	// ClientKind is what the relay said since 1.4.0: "cli" or "agent"; empty for a browser (the field was absent).
	ClientKind string `json:"clientKind,omitempty"`
	// Port is what the relay said since 1.5.0: the port it dialled, when not 22; 0 when the field was absent.
	Port int `json:"port,omitempty"`
	cut  bool
}

// AccessService stands in for an access service (docs/access-service.openapi.yaml), with the shapes and status codes a
// real one answers with: only a token of Issuer for Audience carrying an app role (RelayRole, e.g. Ssh.Relay) is let in
// (or, when a test sets StaticToken, exactly that token); one person (Email) on
// any device may reach Targets; sessions are recorded, and a session marked to be cut is listed in every heartbeat's
// answer until the relay reports it closed.
type AccessService struct {
	Issuer   *Issuer
	Audience string
	// StaticToken, when a test sets it, is let in as well: a service that knows the relay by one fixed token. Empty
	// (the default) lets no static token in. Issuer may then be nil: nothing else is let in.
	StaticToken string
	// Email is the one person the fake knows; anyone else is IDENTITY_MISMATCH.
	Email   string
	Targets []AccessServiceTarget
	// RejectUnknownFields, when a test sets it, makes the fake a service written against version 1.1.0 of the API
	// that answers 400 to any field it does not know, the two certificate fields of 1.2.0 included. (The API asks a
	// service to ignore such fields; this one is strict so that a test can prove a field was not sent at all.)
	RejectUnknownFields bool
	// AcceptCertificateClaims, with RejectUnknownFields, makes the fake a service written against version 1.2.0
	// instead: the two certificate fields are known, certificateVerified (1.3.0) is not.
	AcceptCertificateClaims bool

	mu          sync.Mutex
	sessions    map[string]*AccessServiceSession
	order       []string
	revoked     map[string]bool
	unavailable bool
	heartbeats  int
	calls       map[string]int
}

// RelayRole is the app role the access service requires of the relay.
const RelayRole = "Ssh.Relay"

// Handler serves the fake access service, plus /_admin/ controls for the end-to-end suite.
func (f *AccessService) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/web-ssh/targets", f.guarded(f.counted(callsTargets, f.targets)))
	mux.HandleFunc("POST /api/v1/web-ssh/authorize", f.guarded(f.counted(callsAuthorize, f.authorize)))
	mux.HandleFunc("POST /api/v1/web-ssh/sessions", f.guarded(f.counted(callsSessions, f.open)))
	mux.HandleFunc("POST /api/v1/web-ssh/sessions/heartbeat", f.guarded(f.heartbeat))
	mux.HandleFunc("GET /_admin/calls", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, f.Calls()) })
	mux.HandleFunc("POST /_admin/unavailable", func(w http.ResponseWriter, req *http.Request) {
		f.SetUnavailable(req.URL.Query().Get("restore") == "")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /_admin/sessions", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, f.Sessions()) })
	mux.HandleFunc("POST /_admin/cut", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]int{"cut": f.CutAll()})
	})
	mux.HandleFunc("POST /_admin/revoke", func(w http.ResponseWriter, req *http.Request) {
		f.Revoke(req.URL.Query().Get("target"), req.URL.Query().Get("restore") == "")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	return mux
}

// Sessions returns the recorded sessions, oldest first.
func (f *AccessService) Sessions() []AccessServiceSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	sessions := make([]AccessServiceSession, 0, len(f.order))
	for _, id := range f.order {
		sessions = append(sessions, *f.sessions[id])
	}
	return sessions
}

// The endpoints whose requests are counted, as Calls names them.
const (
	callsTargets   = "targets"
	callsAuthorize = "authorize"
	callsSessions  = "sessions"
)

// counted counts the requests the relay made to one endpoint ("targets", "authorize", "sessions").
func (f *AccessService) counted(name string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		f.mu.Lock()
		if f.calls == nil {
			f.calls = map[string]int{}
		}
		f.calls[name]++
		f.mu.Unlock()
		next(w, req)
	}
}

// Calls says how many requests the relay made to "targets", "authorize" and "sessions" so far: what a test compares
// before and after something that must not ask the access service.
func (f *AccessService) Calls() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := map[string]int{callsTargets: 0, callsAuthorize: 0, callsSessions: 0}
	for name, count := range f.calls {
		calls[name] = count
	}
	return calls
}

// Heartbeats says how many heartbeats arrived.
func (f *AccessService) Heartbeats() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heartbeats
}

// CutAll marks every open session to be cut (an administrator's disconnect) and says how many.
func (f *AccessService) CutAll() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, session := range f.sessions {
		if session.State == stateOpen {
			session.cut = true
			count++
		}
	}
	return count
}

// Revoke takes a target away from the person (or gives it back): new sessions are refused NOT_REACHABLE and open
// ones are cut at the next heartbeat.
func (f *AccessService) Revoke(targetID string, revoked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked == nil {
		f.revoked = map[string]bool{}
	}
	f.revoked[targetID] = revoked
}

// SetUnavailable makes every question answer UNAVAILABLE, as while NetBird cannot be asked.
func (f *AccessService) SetUnavailable(unavailable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unavailable = unavailable
}

const (
	stateOpen       = "OPEN"
	invalidRequest  = "INVALID_REQUEST"
	codeUnavailable = "UNAVAILABLE"
	invalidToken    = "Invalid token"
)

func accessServiceError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// guarded lets in only the relay: a token of the issuer, for the access service, with the app role, or the static token when
// one is set.
func (f *AccessService) guarded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if status, message := f.turnsAway(req.Header.Get("Authorization")); status != 0 {
			accessServiceError(w, status, message)
			return
		}
		next(w, req)
	}
}

// turnsAway says with which status and sentence a caller presenting header is refused; status 0 lets it in.
func (f *AccessService) turnsAway(header string) (int, string) {
	const prefix = "Bearer "
	if len(header) <= len(prefix) {
		return http.StatusForbidden, "Access denied"
	}
	presented := header[len(prefix):]
	if f.StaticToken != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(f.StaticToken)) == 1 {
		return 0, ""
	}
	if f.Issuer == nil {
		return http.StatusUnauthorized, invalidToken
	}
	claims, ok := f.Issuer.Verify(presented)
	if !ok || claims["aud"] != f.Audience {
		return http.StatusUnauthorized, invalidToken
	}
	if !hasRole(claims, RelayRole) {
		return http.StatusForbidden, "The calling application needs one of these app roles: " + RelayRole
	}
	return 0, ""
}

func hasRole(claims map[string]any, role string) bool {
	roles, _ := claims["roles"].([]any)
	for _, have := range roles {
		if have == role {
			return true
		}
	}
	return false
}

var clientAddressShape = regexp.MustCompile(`^[0-9a-fA-F:.]{1,45}$`)

// question is the body the first three endpoints share.
type question struct {
	SessionID     string `json:"sessionId"`
	Email         string `json:"email"`
	ClientAddress string `json:"clientAddress"`
	TargetID      string `json:"targetId"`
	RelayInstance string `json:"relayInstance"`
	// The two optional fields of POST /sessions since 1.2.0; nil when the request has none.
	CertificateSerial      *string `json:"certificateSerial"`
	CertificateFingerprint *string `json:"certificateFingerprint"`
	// The optional field of POST /sessions since 1.3.0.
	CertificateVerified bool `json:"certificateVerified"`
	// The optional field of POST /sessions since 1.4.0.
	ClientKind string `json:"clientKind"`
	// The optional field of POST /sessions since 1.5.0.
	Port int `json:"port"`
}

// The fields each endpoint knew in version 1.1.0, which is all that RejectUnknownFields lets through.
const (
	fieldEmail         = "email"
	fieldClientAddress = "clientAddress"
	fieldTargetID      = "targetId"
	fieldSessionID     = "sessionId"
	fieldRelayInstance = "relayInstance"
)

var (
	targetsFields   = []string{fieldEmail, fieldClientAddress}
	authorizeFields = []string{fieldEmail, fieldClientAddress, fieldTargetID}
	sessionsFields  = []string{fieldEmail, fieldClientAddress, fieldTargetID, fieldSessionID, fieldRelayInstance}
	heartbeatFields = []string{fieldRelayInstance, "open", "closed"}
)

// onlyKnown reports whether payload is a JSON object with no field outside known.
func onlyKnown(payload []byte, known []string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &fields) != nil {
		return false
	}
	for _, name := range known {
		delete(fields, name)
	}
	return len(fields) == 0
}

// decode reads a request's JSON body into out. With RejectUnknownFields a body with a field outside known is not
// accepted. False means the body cannot be used; the caller answers 400.
func (f *AccessService) decode(req *http.Request, known []string, out any) bool {
	payload, err := io.ReadAll(io.LimitReader(req.Body, 4<<20))
	if err != nil || (f.RejectUnknownFields && !onlyKnown(payload, known)) {
		return false
	}
	return json.Unmarshal(payload, out) == nil
}

// read decodes a question and applies the DTOs' validation; false means it answered 400.
func (f *AccessService) read(w http.ResponseWriter, req *http.Request, known []string) (question, bool) {
	var body question
	if !f.decode(req, known, &body) || body.Email == "" || !clientAddressShape.MatchString(body.ClientAddress) {
		accessServiceError(w, http.StatusBadRequest, invalidRequest)
		return body, false
	}
	return body, true
}

var (
	certificateSerialShape      = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
	certificateFingerprintShape = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

// certificate returns the two certificate fields of a session report ("" for one that is absent); false when one
// is present in another shape than the API describes: a serial in canonical decimal ("0", or up to 20 digits without
// a leading zero) that fits 64 bits, a fingerprint of "SHA256:" and 43 base64 characters. These are the rules the
// relay applies (internal/http/certificate.go) and the API states.
func (q question) certificate() (serial, fingerprint string, ok bool) {
	if q.CertificateSerial != nil {
		serial = *q.CertificateSerial
		if _, err := strconv.ParseUint(serial, 10, 64); err != nil || !certificateSerialShape.MatchString(serial) {
			return "", "", false
		}
	}
	if q.CertificateFingerprint != nil {
		fingerprint = *q.CertificateFingerprint
		if !certificateFingerprintShape.MatchString(fingerprint) {
			return "", "", false
		}
	}
	return serial, fingerprint, true
}

// refusal is the reason the person may not reach the target ("" when they may). An empty targetID asks only about
// the person.
func (f *AccessService) refusal(email, targetID string) (AccessServiceTarget, string) {
	switch {
	case f.unavailable:
		return AccessServiceTarget{}, codeUnavailable
	case email != f.Email:
		return AccessServiceTarget{}, "IDENTITY_MISMATCH"
	case targetID == "":
		return AccessServiceTarget{}, ""
	case f.revoked[targetID]:
		return AccessServiceTarget{}, "NOT_REACHABLE"
	}
	for _, target := range f.Targets {
		if target.ID == targetID {
			return target, ""
		}
	}
	return AccessServiceTarget{}, "NOT_A_SERVER"
}

// portOfAnotherLocked reports whether port (the port dialled; 0 is 22) on target's host is another server's: a port the
// person chose (API 1.6.0) that is not target's own and is where another server of the list is.
func (f *AccessService) portOfAnotherLocked(target AccessServiceTarget, port int) bool {
	dialled := orPort22(port)
	if dialled == orPort22(target.Port) {
		return false
	}
	for _, other := range f.Targets {
		if other.ID != target.ID && hostKey(other.Host) == hostKey(target.Host) && orPort22(other.Port) == dialled {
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

func refusalStatus(reason string) int {
	if reason == codeUnavailable {
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

func (f *AccessService) targets(w http.ResponseWriter, req *http.Request) {
	body, ok := f.read(w, req, targetsFields)
	if !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, reason := f.refusal(body.Email, ""); reason != "" {
		accessServiceError(w, refusalStatus(reason), reason)
		return
	}
	listed := []AccessServiceTarget{}
	for _, target := range f.Targets {
		if !f.revoked[target.ID] {
			listed = append(listed, target)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": listed, "truncated": false})
}

func (f *AccessService) authorize(w http.ResponseWriter, req *http.Request) {
	body, ok := f.read(w, req, authorizeFields)
	if !ok || body.TargetID == "" {
		if ok {
			accessServiceError(w, http.StatusBadRequest, invalidRequest)
		}
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	target, reason := f.refusal(body.Email, body.TargetID)
	if reason != "" {
		writeJSON(w, http.StatusOK, map[string]any{"allowed": false, "reason": reason, "host": nil, "name": nil})
		return
	}
	answer := map[string]any{"allowed": true, "reason": nil, "host": target.Host, "name": target.Name}
	if target.Port != 0 {
		answer["port"] = target.Port
	}
	writeJSON(w, http.StatusOK, answer)
}

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var instanceShape = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// sessionsKnown are the fields of POST /sessions the fake knows when it is strict.
func (f *AccessService) sessionsKnown() []string {
	if f.AcceptCertificateClaims {
		return append(append([]string{}, sessionsFields...), "certificateSerial", "certificateFingerprint")
	}
	return sessionsFields
}

func (f *AccessService) open(w http.ResponseWriter, req *http.Request) {
	body, ok := f.read(w, req, f.sessionsKnown())
	if !ok {
		return
	}
	serial, fingerprint, shaped := body.certificate()
	if !shaped || !uuidShape.MatchString(body.SessionID) || !instanceShape.MatchString(body.RelayInstance) || body.TargetID == "" {
		accessServiceError(w, http.StatusBadRequest, invalidRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	target, reason := f.refusal(body.Email, body.TargetID)
	if reason == "" && f.portOfAnotherLocked(target, body.Port) {
		// As a service following API 1.6.0 does: a port the person chose that is another server's is not this one.
		reason = "NOT_REACHABLE"
	}
	if reason != "" {
		accessServiceError(w, refusalStatus(reason), reason)
		return
	}
	if f.sessions == nil {
		f.sessions = map[string]*AccessServiceSession{}
	}
	session, known := f.sessions[body.SessionID]
	if known && (session.Email != body.Email || session.TargetID != body.TargetID || session.ClientAddress != body.ClientAddress) {
		accessServiceError(w, http.StatusConflict, "SESSION_CONFLICT")
		return
	}
	if !known {
		session = &AccessServiceSession{
			SessionID: body.SessionID, Email: body.Email, ClientAddress: body.ClientAddress, TargetID: body.TargetID,
			RelayInstance: body.RelayInstance, State: stateOpen,
			CertificateSerial: serial, CertificateFingerprint: fingerprint, CertificateVerified: body.CertificateVerified,
			ClientKind: body.ClientKind, Port: body.Port,
		}
		f.sessions[body.SessionID] = session
		f.order = append(f.order, body.SessionID)
	}
	answer := map[string]any{
		fieldSessionID: session.SessionID, "state": session.State, "startedAt": "2026-01-01T00:00:00Z", "host": target.Host, "name": target.Name,
	}
	if target.Port != 0 {
		answer["port"] = target.Port
	}
	writeJSON(w, http.StatusCreated, answer)
}

// closedReport is one ended session in a heartbeat.
type closedReport struct {
	SessionID      string `json:"sessionId"`
	Reason         string `json:"reason"`
	BytesToServer  *int64 `json:"bytesToServer"`
	BytesToBrowser *int64 `json:"bytesToBrowser"`
}

var relayEndReasons = map[string]bool{"CLIENT_CLOSED": true, "SERVER_CLOSED": true, "DISCONNECTED": true, "TIMEOUT": true, "RELAY_SHUTDOWN": true, "ERROR": true}

func (c closedReport) valid() bool {
	return uuidShape.MatchString(c.SessionID) && relayEndReasons[c.Reason] && c.BytesToServer != nil && c.BytesToBrowser != nil &&
		*c.BytesToServer >= 0 && *c.BytesToBrowser >= 0
}

func (f *AccessService) heartbeat(w http.ResponseWriter, req *http.Request) {
	var body struct {
		RelayInstance string         `json:"relayInstance"`
		Open          *[]string      `json:"open"`
		Closed        []closedReport `json:"closed"`
	}
	if !f.decode(req, heartbeatFields, &body) || !instanceShape.MatchString(body.RelayInstance) || body.Open == nil || body.Closed == nil ||
		len(*body.Open) > 500 || len(body.Closed) > 500 {
		accessServiceError(w, http.StatusBadRequest, invalidRequest)
		return
	}
	for _, ended := range body.Closed {
		if !ended.valid() {
			accessServiceError(w, http.StatusBadRequest, invalidRequest)
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heartbeats++
	for _, ended := range body.Closed {
		f.close(ended)
	}
	disconnect := []string{}
	for _, id := range *body.Open {
		if f.mustCut(id, body.RelayInstance) {
			disconnect = append(disconnect, id)
		}
	}
	writeJSON(w, http.StatusOK, map[string][]string{"disconnect": disconnect})
}

// close records the first report of a session's end.
func (f *AccessService) close(ended closedReport) {
	session, ok := f.sessions[ended.SessionID]
	if !ok || session.State != stateOpen {
		return
	}
	session.State, session.EndReason = "ENDED", ended.Reason
	session.BytesToServer, session.BytesToBrowser = *ended.BytesToServer, *ended.BytesToBrowser
}

// mustCut says whether a session the relay reports open has to end: one the access service does not hold open for that relay,
// one an administrator cut, or one whose target the person may no longer reach.
func (f *AccessService) mustCut(id, instance string) bool {
	session, ok := f.sessions[id]
	if !ok || session.State != stateOpen || session.RelayInstance != instance {
		return true
	}
	return session.cut || f.revoked[session.TargetID]
}
