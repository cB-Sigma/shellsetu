package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	testToken = "test-token-0123456789abcdef0123456789abcdef"
	ada       = "ada@example.com"
	linus     = "linus@example.com"
	office    = "192.0.2.7"
	elsewhere = "198.51.100.1"
	instance  = "relay-1"
	sessionID = "0f8c2a6e-3b1d-4c5e-9a7b-112233445566"
	unknownID = "11111111-2222-4333-8444-555555555555"
	// The servers of access.example.yaml, by ID, and web-1's address.
	web1Address = "10.20.0.14"
	web1        = "srv-0042"
	db1         = "srv-0043"
	build1      = "build-1"
	// The operations.
	opTargets   = "targets"
	opAuthorize = "authorize"
	opSessions  = "sessions"
	opHeartbeat = "sessions/heartbeat"
	// Fields of the answers.
	fieldError     = "error"
	fieldHost      = "host"
	fieldSessionID = "sessionId"
	fieldInstance  = "relayInstance"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	config, err := loadConfig("access.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(New(config, testToken, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
	t.Cleanup(server.Close)
	return server
}

// call posts body to an operation with the relay's token and decodes the answer.
func call(t *testing.T, server *httptest.Server, operation, token string, body any) (int, map[string]any) {
	t.Helper()
	encoded, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/web-ssh/"+operation, strings.NewReader(string(encoded)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer map[string]any
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

func who(email, address string) map[string]any {
	return map[string]any{"email": email, "clientAddress": address}
}

func with(base map[string]any, more map[string]any) map[string]any {
	for key, value := range more {
		base[key] = value
	}
	return base
}

func TestOnlyTheRelaysTokenIsLetIn(t *testing.T) {
	server := newTestServer(t)
	for _, token := range []string{"", "wrong", testToken + "x"} {
		if status, answer := call(t, server, opTargets, token, who(ada, office)); status != http.StatusUnauthorized || answer[fieldError] != "UNAUTHORIZED" {
			t.Errorf("token %q: %d %v", token, status, answer)
		}
	}
}

func TestTargetsFollowTheRules(t *testing.T) {
	server := newTestServer(t)
	everything := []string{web1, db1, build1}
	cases := []struct {
		email, address string
		want           []string
	}{
		{ada, office, everything},
		{ada, elsewhere, nil},
		{ada, "2001:db8:5:1::9", everything},
		{linus, elsewhere, []string{build1}},
		{"margaret@example.com", elsewhere, []string{db1}},
		{"mallory@example.com", office, nil},
	}
	for _, c := range cases {
		status, answer := call(t, server, opTargets, testToken, who(c.email, c.address))
		if status != http.StatusOK || strings.Join(ids(answer), ",") != strings.Join(c.want, ",") {
			t.Errorf("%s from %s: %d %v, want %v", c.email, c.address, status, answer, c.want)
		}
	}
}

// ids reads the IDs of a targets answer, checking each has the shape the relay reads (id, name, host).
func ids(answer map[string]any) []string {
	list, _ := answer[opTargets].([]any)
	var found []string
	for _, entry := range list {
		target, _ := entry.(map[string]any)
		if target["name"] == "" || target[fieldHost] == "" {
			return []string{"malformed"}
		}
		found = append(found, target["id"].(string))
	}
	return found
}

func TestAuthorizeSaysYesWithTheAddressOrNoWithAReason(t *testing.T) {
	server := newTestServer(t)
	status, answer := call(t, server, opAuthorize, testToken, with(who(ada, office), targetField(web1)))
	if status != http.StatusOK || answer["allowed"] != true || answer[fieldHost] != web1Address || answer["name"] != "web-1" {
		t.Errorf("allowed: %d %v", status, answer)
	}
	status, answer = call(t, server, opAuthorize, testToken, with(who(linus, office), targetField(web1)))
	if status != http.StatusOK || answer["allowed"] != false || answer["reason"] != reasonNotReachable || answer[fieldHost] != nil {
		t.Errorf("refused: %d %v", status, answer)
	}
}

// targetField is the targetId field of a request.
func targetField(id string) map[string]any {
	return map[string]any{"targetId": id}
}

func openSessionBody(email, targetID string) map[string]any {
	return with(with(who(email, office), targetField(targetID)), map[string]any{
		fieldSessionID: sessionID, fieldInstance: instance,
		"certificateSerial": "4242", "certificateVerified": true, "aFieldOfALaterVersion": 1,
	})
}

func TestASessionIsRecordedOnceAndAConflictIsRefused(t *testing.T) {
	server := newTestServer(t)
	for range 2 {
		status, answer := call(t, server, opSessions, testToken, openSessionBody(ada, web1))
		if status != http.StatusCreated || answer["state"] != stateOpen || answer[fieldHost] != web1Address || answer[fieldSessionID] != sessionID || answer["startedAt"] == nil {
			t.Errorf("open: %d %v", status, answer)
		}
	}
	if status, answer := call(t, server, opSessions, testToken, openSessionBody(ada, db1)); status != http.StatusConflict || answer[fieldError] != "SESSION_CONFLICT" {
		t.Errorf("the same ID for another server: %d %v", status, answer)
	}
	if status, answer := call(t, server, opSessions, testToken, openSessionBody(linus, web1)); status != http.StatusForbidden || answer[fieldError] != reasonNotReachable {
		t.Errorf("a session the rules do not allow: %d %v", status, answer)
	}
}

// beat sends a heartbeat of relay instance from and returns what it is told to cut.
func beat(t *testing.T, server *httptest.Server, from string, open []string, closed ...any) any {
	t.Helper()
	status, answer := call(t, server, opHeartbeat, testToken, map[string]any{fieldInstance: from, "open": open, "closed": append([]any{}, closed...)})
	if status != http.StatusOK {
		t.Errorf("heartbeat: %d %v", status, answer)
	}
	return answer["disconnect"]
}

func TestAHeartbeatRecordsEndsAndCutsWhatItDoesNotHold(t *testing.T) {
	server := newTestServer(t)
	call(t, server, opSessions, testToken, openSessionBody(ada, web1))
	if cut := beat(t, server, instance, []string{sessionID, unknownID}); !sameList(cut, unknownID) {
		t.Errorf("a session the service does not hold is not cut: %v", cut)
	}
	// Another instance reporting the session as its own is told to cut it.
	if cut := beat(t, server, "relay-2", []string{sessionID}); !sameList(cut, sessionID) {
		t.Errorf("another instance: %v", cut)
	}
	ended := map[string]any{fieldSessionID: sessionID, "reason": "CLIENT_CLOSED", "bytesToServer": 10, "bytesToBrowser": 20}
	for range 2 {
		if cut := beat(t, server, instance, []string{}, ended); !sameList(cut) {
			t.Errorf("close: %v", cut)
		}
	}
	// An ended session reported open again is cut.
	if cut := beat(t, server, instance, []string{sessionID}); !sameList(cut, sessionID) {
		t.Errorf("an ended session: %v", cut)
	}
}

func sameList(value any, want ...string) bool {
	list, ok := value.([]any)
	if !ok || len(list) != len(want) {
		return false
	}
	for i, entry := range list {
		if entry != want[i] {
			return false
		}
	}
	return true
}

func TestABodyThatIsNotJSONIsNotAnAnswer(t *testing.T) {
	server := newTestServer(t)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/web-ssh/"+opTargets, strings.NewReader("{"))
	req.Header.Set("Authorization", "Bearer "+testToken)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d", response.StatusCode)
	}
}

func TestAnEmptySessionIDOrRelayInstanceIsABadRequest(t *testing.T) {
	server := newTestServer(t)
	for _, field := range []string{fieldSessionID, fieldInstance} {
		body := openSessionBody(ada, web1)
		body[field] = ""
		if status, answer := call(t, server, opSessions, testToken, body); status != http.StatusBadRequest || answer[fieldError] != badRequest {
			t.Errorf("empty %s: %d %v", field, status, answer)
		}
	}
	if status, _ := call(t, server, opHeartbeat, testToken, map[string]any{fieldInstance: "", "open": []string{}, "closed": []any{}}); status != http.StatusBadRequest {
		t.Errorf("a heartbeat without an instance: %d", status)
	}
}

// A server given a port is offered, allowed and recorded with it; one on port 22 is answered without one, as before
// API 1.5.0.
func TestAPortIsAnsweredWhereItIsGiven(t *testing.T) {
	config, err := loadConfig("access.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	config.Servers[0].Port = 2222
	server := httptest.NewServer(New(config, testToken, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
	t.Cleanup(server.Close)
	_, listed := call(t, server, opTargets, testToken, who(ada, office))
	ports := map[string]any{}
	for _, entry := range listed[opTargets].([]any) {
		target := entry.(map[string]any)
		ports[target["id"].(string)] = target["port"]
	}
	if ports[web1] != float64(2222) || len(ports) < 2 {
		t.Errorf("listed ports %v", ports)
	}
	for id, port := range ports {
		if id != web1 && port != nil {
			t.Errorf("%s is on port 22 and was listed with port %v", id, port)
		}
	}
	if _, answer := call(t, server, opAuthorize, testToken, with(who(ada, office), targetField(web1))); answer["port"] != float64(2222) {
		t.Errorf("authorize: %v", answer)
	}
}

func TestAPortOutOfRangeIsRefused(t *testing.T) {
	for _, port := range []string{"-1", "65536"} {
		if err := loadText(t, "servers:\n  - {name: web-1, host: 10.0.0.1, port: "+port+"}\n"); err == nil || !strings.Contains(err.Error(), "port") {
			t.Errorf("port %s: %v", port, err)
		}
	}
}

// API 1.6.0: a session on a port the person chose is recorded, unless that port on its host is another server's.
func TestAChosenPortThatIsAnotherServerIsRefused(t *testing.T) {
	config, err := loadConfig("access.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The same host however it is written: an IPv4-mapped address, a name with a trailing dot in another case.
	for _, hosts := range [][2]string{{"10.20.0.14", "::ffff:10.20.0.14"}, {"web.example", "WEB.example."}} {
		config.Servers[0].Host = hosts[0]
		config.Servers[1].Host, config.Servers[1].Port = hosts[1], 2202
		server := httptest.NewServer(New(config, testToken, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
		t.Cleanup(server.Close)
		if status, answer := call(t, server, opSessions, testToken, with(openSessionBody(ada, web1), map[string]any{"port": 2202})); status != http.StatusForbidden || answer[fieldError] != reasonNotReachable {
			t.Errorf("web-1 (%s) on db-1's port (%s): %d %v", hosts[0], hosts[1], status, answer)
		}
	}
	server := httptest.NewServer(New(config, testToken, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
	t.Cleanup(server.Close)
	if status, answer := call(t, server, opSessions, testToken, with(openSessionBody(ada, web1), map[string]any{"port": 2201})); status != http.StatusCreated {
		t.Errorf("web-1 on a port of nobody's: %d %v", status, answer)
	}
}
