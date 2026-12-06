package devauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	standInToken  = "stand-in-token"
	standInUser   = "ada@example.test"
	fingerprintOK = "SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE"
	keySerial     = "certificateSerial"
	keyPrint      = "certificateFingerprint"
	sessionsRoute = "/api/v1/web-ssh/sessions"
	sessionOne    = "11111111-1111-4111-8111-111111111111"
	sessionTwo    = "22222222-2222-4222-8222-222222222222"
	targetsRoute  = "/api/v1/web-ssh/targets"
	allowRoute    = "/api/v1/web-ssh/authorize"
	beatRoute     = "/api/v1/web-ssh/sessions/heartbeat"
	device        = "127.0.0.1"
	onePeer       = "peer-1"
	oneRelay      = "relay-test"
)

// standIn is the fake access service behind a static token, with one server.
func standIn(t *testing.T) (*AccessService, string) {
	t.Helper()
	service := &AccessService{StaticToken: standInToken, Email: standInUser, Targets: []AccessServiceTarget{{ID: onePeer, Name: "stage-1", Host: "100.64.0.10"}}}
	server := httptest.NewServer(service.Handler())
	t.Cleanup(server.Close)
	return service, server.URL
}

// post sends body to route as the relay and returns the status.
func post(t *testing.T, base, route string, body map[string]any) int {
	t.Helper()
	encoded, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, base+route, strings.NewReader(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+standInToken)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

// sessionReport is a valid POST /sessions body for id, plus the extra fields given as name, value pairs.
func sessionReport(id string, fields ...any) map[string]any {
	body := map[string]any{fieldSessionID: id, fieldEmail: standInUser, fieldClientAddress: device, fieldTargetID: onePeer, fieldRelayInstance: oneRelay}
	for i := 0; i+1 < len(fields); i += 2 {
		body[fields[i].(string)] = fields[i+1]
	}
	return body
}

func TestTheStandInKeepsTheCertificateOfASession(t *testing.T) {
	service, base := standIn(t)
	if status := post(t, base, sessionsRoute, sessionReport(sessionOne, keySerial, "0", keyPrint, fingerprintOK)); status != http.StatusCreated {
		t.Fatalf("a serial of 0 with a fingerprint: %d, want 201", status)
	}
	if status := post(t, base, sessionsRoute, sessionReport(sessionTwo)); status != http.StatusCreated {
		t.Fatalf("no certificate: %d, want 201", status)
	}
	got := service.Sessions()
	if len(got) != 2 || got[0].CertificateSerial != "0" || got[0].CertificateFingerprint != fingerprintOK {
		t.Errorf("of two sessions, recorded %+v", got)
	}
	if got[1].CertificateSerial != "" || got[1].CertificateFingerprint != "" {
		t.Errorf("recorded a certificate nobody reported: %+v", got[1])
	}
	listed, _ := json.Marshal(got)
	if strings.Count(string(listed), keySerial) != 1 || strings.Count(string(listed), keyPrint) != 1 {
		t.Errorf("the record of a session without a certificate names one: %s", listed)
	}
}

func TestTheStandInRefusesCertificateFieldsOfAnotherShape(t *testing.T) {
	service, base := standIn(t)
	bad := [][]any{
		{keySerial, ""}, {keySerial, "-1"}, {keySerial, "1.5"}, {keySerial, "18446744073709551616"}, {keySerial, "007"}, {keySerial, "00"}, {keySerial, strings.Repeat("1", 21)}, {keySerial, 5},
		{keyPrint, ""}, {keyPrint, "SHA256:short"}, {keyPrint, fingerprintOK + "="}, {keyPrint, fingerprintOK + "A"}, {keyPrint, "MD5:00"}, {keyPrint, 5},
		{keySerial, "7", keyPrint, "x"}, {keySerial, "x", keyPrint, fingerprintOK},
	}
	for _, fields := range bad {
		if status := post(t, base, sessionsRoute, sessionReport(sessionOne, fields...)); status != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", fields, status)
		}
	}
	if sessions := service.Sessions(); len(sessions) != 0 {
		t.Errorf("recorded %+v", sessions)
	}
	if status := post(t, base, sessionsRoute, sessionReport(sessionOne, keySerial, "18446744073709551615")); status != http.StatusCreated {
		t.Errorf("the largest serial: %d, want 201", status)
	}
}

// TestTheStrictStandInRefusesWhatItDoesNotKnow: with RejectUnknownFields every operation answers 400 to a field
// outside version 1.1.0, the certificate fields included, and still takes the requests of that version.
func TestTheStrictStandInRefusesWhatItDoesNotKnow(t *testing.T) {
	service, base := standIn(t)
	service.RejectUnknownFields = true
	person := map[string]any{fieldEmail: standInUser, fieldClientAddress: device}
	cases := []struct {
		name, route string
		body        map[string]any
		want        int
	}{
		{"targets", targetsRoute, person, http.StatusOK},
		{"targets with more", targetsRoute, map[string]any{fieldEmail: standInUser, fieldClientAddress: device, "more": 1}, http.StatusBadRequest},
		{"authorize", allowRoute, map[string]any{fieldEmail: standInUser, fieldClientAddress: device, fieldTargetID: onePeer}, http.StatusOK},
		{"authorize with a certificate", allowRoute, map[string]any{fieldEmail: standInUser, fieldClientAddress: device, fieldTargetID: onePeer, keySerial: "7"}, http.StatusBadRequest},
		{"sessions", sessionsRoute, sessionReport(sessionOne), http.StatusCreated},
		{"sessions with a serial", sessionsRoute, sessionReport(sessionTwo, keySerial, "7"), http.StatusBadRequest},
		{"sessions with a fingerprint", sessionsRoute, sessionReport(sessionTwo, keyPrint, fingerprintOK), http.StatusBadRequest},
		{"sessions with a null serial", sessionsRoute, sessionReport(sessionTwo, keySerial, nil), http.StatusBadRequest},
		{"heartbeat", beatRoute, map[string]any{fieldRelayInstance: oneRelay, "open": []string{sessionOne}, "closed": []any{}}, http.StatusOK},
		{"heartbeat with more", beatRoute, map[string]any{fieldRelayInstance: oneRelay, "open": []string{}, "closed": []any{}, "more": 1}, http.StatusBadRequest},
	}
	for _, c := range cases {
		if status := post(t, base, c.route, c.body); status != c.want {
			t.Errorf("%s: %d, want %d", c.name, status, c.want)
		}
	}
	if sessions := service.Sessions(); len(sessions) != 1 || sessions[0].CertificateSerial != "" {
		t.Errorf("recorded %+v", sessions)
	}
}
