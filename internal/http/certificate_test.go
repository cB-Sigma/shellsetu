package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// What a page says about the certificate it logs in with, and what another page might say instead.
const (
	claimedSerial      = "4242"
	claimedFingerprint = "SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE"
	otherSerial        = "7"
	otherFingerprint   = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	largestSerial      = "18446744073709551615"
	fieldSerial        = "certificateSerial"
	fieldFingerprint   = "certificateFingerprint"
	openedLine         = `msg="relay opened"`
	scheme             = "SHA256:"
	listedOne          = "peer-1"
	listedTwo          = "peer-2"
	configured         = "box"
	callAuthorize      = "authorize"
	callSessions       = "sessions"
	stateIsOpen        = "OPEN"
)

// ticketRequest is the body of a ticket request for target with those extra fields, given as name, value pairs.
func ticketRequest(target string, fields ...any) string {
	body := map[string]any{"target": target}
	for i := 0; i+1 < len(fields); i += 2 {
		body[fields[i].(string)] = fields[i+1]
	}
	encoded, _ := json.Marshal(body)
	return string(encoded)
}

// claimedTicket gets a ticket for target whose request carries the certificate fields given.
func (s *signedIn) claimedTicket(target string, fields ...any) string {
	s.t.Helper()
	status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(target, fields...))
	value, _ := body["ticket"].(string)
	if status != http.StatusOK || value == "" {
		s.t.Fatalf("ticket for %s with %v: status %d, body %v", target, fields, status, body)
	}
	return value
}

// carried opens a session with ticket and reads the server's greeting through it. query is appended to the
// WebSocket's address as it is.
func (s *signedIn) carried(target, ticket, query string) *websocket.Conn {
	s.t.Helper()
	socket, _, err := s.dial(target, ticket+query)
	if err != nil {
		s.t.Fatalf("open %s: %v", target, err)
	}
	s.t.Cleanup(func() { _ = socket.CloseNow() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		s.t.Fatalf("greeting = %q, %v", greeting, err)
	}
	return socket
}

// openedLineFor waits for the relay's "relay opened" line about target and returns it.
func openedLineFor(t *testing.T, logs *lockedBuffer, target string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, openedLine) && strings.Contains(line, "target="+target+" ") {
				return line
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no opened line for %s:\n%s", target, logs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// namesTheClaim checks that an opened line carries exactly the claim made: both fields, or neither.
func namesTheClaim(t *testing.T, line string, claimed bool) {
	t.Helper()
	serial := strings.Contains(line, "cert_serial="+claimedSerial+" ")
	fingerprint := strings.HasSuffix(line, "cert_fingerprint="+claimedFingerprint)
	if claimed && (!serial || !fingerprint) {
		t.Errorf("the line does not name the certificate: %s", line)
	}
	if !claimed && strings.Contains(line, "cert_") {
		t.Errorf("the line names a certificate nobody claimed: %s", line)
	}
}

func oneSession(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 }

func TestCertificateFieldsOfATicketRequestAreValidated(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	const serialInvalid, fingerprintInvalid = "certificate_serial_invalid", "certificate_fingerprint_invalid"
	hash := strings.TrimPrefix(claimedFingerprint, scheme)
	cases := []struct {
		name, field string
		value       any
		code        string
	}{
		{"an empty serial", fieldSerial, "", serialInvalid},
		{"a negative serial", fieldSerial, "-1", serialInvalid},
		{"a signed serial", fieldSerial, "+1", serialInvalid},
		{"a serial with a fraction", fieldSerial, "1.5", serialInvalid},
		{"a hexadecimal serial", fieldSerial, "0x2a", serialInvalid},
		{"a serial with a space", fieldSerial, " 42", serialInvalid},
		{"a serial with a line break", fieldSerial, "42\n", serialInvalid},
		{"a serial in other digits", fieldSerial, "４２", serialInvalid},
		{"a serial one above the largest", fieldSerial, "18446744073709551616", serialInvalid},
		{"a serial of 20 nines", fieldSerial, strings.Repeat("9", 20), serialInvalid},
		{"a serial of 21 digits", fieldSerial, strings.Repeat("1", 21), serialInvalid},
		{"a serial with leading zeros", fieldSerial, "007", serialInvalid},
		{"a serial of two zeros", fieldSerial, "00", serialInvalid},
		{"the largest serial with a leading zero", fieldSerial, "0" + largestSerial, serialInvalid},
		{"a serial that is a number", fieldSerial, 42, serialInvalid},
		{"a serial that is a list", fieldSerial, []string{"42"}, serialInvalid},
		{"an empty fingerprint", fieldFingerprint, "", fingerprintInvalid},
		{"a fingerprint without its scheme", fieldFingerprint, hash, fingerprintInvalid},
		{"a fingerprint in lower-case scheme", fieldFingerprint, "sha256:" + hash, fingerprintInvalid},
		{"an MD5 fingerprint", fieldFingerprint, "MD5:6f:1c:2a:9b:11:22:33:44:55:66:77:88:99:aa:bb:cc", fingerprintInvalid},
		{"a fingerprint of 42 characters", fieldFingerprint, scheme + hash[:42], fingerprintInvalid},
		{"a fingerprint of 44 characters", fieldFingerprint, scheme + hash + "A", fingerprintInvalid},
		{"a padded fingerprint", fieldFingerprint, scheme + hash + "=", fingerprintInvalid},
		{"a fingerprint in the URL alphabet", fieldFingerprint, scheme + strings.Repeat("-_", 21) + "A", fingerprintInvalid},
		{"a fingerprint with a line break", fieldFingerprint, claimedFingerprint + "\n", fingerprintInvalid},
		{"a fingerprint that is a number", fieldFingerprint, 7, fingerprintInvalid},
		{"a whole certificate", fieldFingerprint, "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t", fingerprintInvalid},
	}
	for _, c := range cases {
		status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(listedOne, c.field, c.value))
		message, _ := body["message"].(string)
		if status != http.StatusBadRequest || body["code"] != c.code || !strings.Contains(message, c.field) || body["ticket"] != nil {
			t.Errorf("%s: %d %v, want 400 %s and no ticket", c.name, status, body, c.code)
		}
	}
	// A good serial does not carry a bad fingerprint through, nor the other way round.
	for _, pair := range [][2]string{{"x", claimedFingerprint}, {claimedSerial, "x"}} {
		if status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(listedOne, fieldSerial, pair[0], fieldFingerprint, pair[1])); status != http.StatusBadRequest {
			t.Errorf("serial %q with fingerprint %q: %d %v, want 400", pair[0], pair[1], status, body)
		}
	}
	// Refused before anybody was asked: no ticket waits, and the access service never heard of these requests.
	if calls := s.accessService.Calls(); calls[callAuthorize] != 0 || calls[callSessions] != 0 || len(s.access.tickets.waiting) != 0 {
		t.Errorf("calls %v, %d tickets waiting; want nothing asked and nothing issued", calls, len(s.access.tickets.waiting))
	}
}

func TestCertificateFieldsOfTheDescribedShapeAreAccepted(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	cases := [][]any{
		nil,
		{fieldSerial, nil, fieldFingerprint, nil},
		{fieldSerial, "0", fieldFingerprint, claimedFingerprint},
		{fieldSerial, largestSerial, fieldFingerprint, otherFingerprint},
		{fieldSerial, "0"},
		{fieldSerial, "7"},
		{fieldSerial, strings.Repeat("9", 19)},
		{fieldFingerprint, claimedFingerprint},
	}
	for _, fields := range cases {
		s.claimedTicket(listedOne, fields...)
	}
}

// TestTheCertificateReportedIsTheOneTheTicketHolds: the claim is made once, with the person's token, when the ticket
// is asked for. The WebSocket request has no field for it, and one that pretends to have is not listened to.
func TestTheCertificateReportedIsTheOneTheTicketHolds(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	forged := "&" + fieldSerial + "=" + otherSerial + "&" + fieldFingerprint + "=" + url.QueryEscape(otherFingerprint) +
		"&cert_serial=" + otherSerial + "&serial=" + otherSerial

	ticket := s.claimedTicket(listedOne, fieldSerial, claimedSerial, fieldFingerprint, claimedFingerprint)
	s.carried(listedOne, ticket, forged)
	first := s.recorded(oneSession)[0]
	if first.CertificateSerial != claimedSerial || first.CertificateFingerprint != claimedFingerprint {
		t.Errorf("recorded %+v, want the certificate the ticket was issued with", first)
	}

	// A ticket issued without a certificate reports none, whatever its WebSocket request says.
	s.carried(listedTwo, s.claimedTicket(listedTwo), forged)
	second := s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 2 })[1]
	if second.CertificateSerial != "" || second.CertificateFingerprint != "" {
		t.Errorf("recorded %+v, want no certificate", second)
	}

	// And a ticket is still for one session: it cannot be used again to report another certificate.
	if socket, response, err := s.dial(listedOne, ticket); err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		if socket != nil {
			_ = socket.CloseNow()
		}
		t.Errorf("the same ticket again: %v, want 401", err)
	}
}

func TestTheCertificateIsReportedToTheAccessServiceAndNotLogged(t *testing.T) {
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 30 * time.Millisecond})
	socket := s.carried(listedOne, s.claimedTicket(listedOne, fieldSerial, largestSerial, fieldFingerprint, claimedFingerprint), "")
	open := s.recorded(oneSession)[0]
	if open.State != stateIsOpen || open.CertificateSerial != largestSerial || open.CertificateFingerprint != claimedFingerprint {
		t.Errorf("recorded = %+v", open)
	}
	if open.Email != testUser || open.TargetID != listedOne || open.ClientAddress != "127.0.0.1" || open.RelayInstance != "relay-test" {
		t.Errorf("the rest of the record changed: %+v", open)
	}
	// The access service holds it, so the relay's own line names the session and leaves the certificate to it.
	line := openedLineFor(t, s.logs, "stage-1")
	if !strings.Contains(line, "session="+open.SessionID) {
		t.Errorf("the line does not name the session: %s", line)
	}
	namesTheClaim(t, line, false)
	_ = socket.Close(websocket.StatusNormalClosure, "")
	if closed := s.recorded(ended)[0]; closed.EndReason != "CLIENT_CLOSED" || closed.CertificateSerial != largestSerial {
		t.Errorf("closed = %+v", closed)
	}
}

// TestASessionWithoutACertificateSendsNoCertificateFields: against a service that answers 400 to any field it does
// not know, a session without a certificate is listed, authorized, recorded, kept open through heartbeats and
// reported ended, exactly as before the fields existed.
func TestASessionWithoutACertificateSendsNoCertificateFields(t *testing.T) {
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 20 * time.Millisecond})
	s.accessService.RejectUnknownFields = true
	if status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), ""); status != http.StatusOK {
		t.Fatalf("targets: %d %v", status, body)
	}
	socket := s.open(listedOne)
	open := s.recorded(oneSession)[0]
	if open.State != stateIsOpen || open.CertificateSerial != "" || open.CertificateFingerprint != "" {
		t.Errorf("recorded = %+v", open)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.accessService.Heartbeats() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.accessService.Heartbeats() < 2 || s.accessService.Sessions()[0].State != stateIsOpen {
		t.Fatalf("after %d heartbeats the session is %+v", s.accessService.Heartbeats(), s.accessService.Sessions()[0])
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
	s.recorded(ended)

	// The same service does answer 400 to the fields: that is what makes the above a proof. The relay sends them
	// when a certificate was claimed, the service cannot answer, and the session is not carried.
	refused, _, err := s.dial(listedTwo, s.claimedTicket(listedTwo, fieldSerial, claimedSerial, fieldFingerprint, claimedFingerprint))
	if err != nil {
		t.Fatal(err)
	}
	defer refused.CloseNow()
	if code := closeCode(t, refused); code != closeAccessUnknown {
		t.Errorf("close code %d, want %d", code, closeAccessUnknown)
	}
	if sessions := s.accessService.Sessions(); len(sessions) != 1 {
		t.Errorf("the strict service recorded %+v", sessions)
	}
}

// TestAPersonalConnectionLogsTheCertificate: the access service is told nothing of a personal connection, so the
// relay's own line is where the claim goes.
func TestAPersonalConnectionLogsTheCertificate(t *testing.T) {
	s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
	before := s.accessService.Calls()
	socket := s.carried("addr:192.0.2.10", s.claimedTicket("addr:192.0.2.10", fieldSerial, claimedSerial, fieldFingerprint, claimedFingerprint), "")
	line := openedLineFor(t, s.logs, "192.0.2.10")
	namesTheClaim(t, line, true)
	signedInLineNamesThePersonAndTheSession(t, line)
	if after := s.accessService.Calls(); after[callSessions] != before[callSessions] || after[callAuthorize] != before[callAuthorize] || len(s.accessService.Sessions()) != 0 {
		t.Errorf("calls %v → %v, sessions %+v: the access service was told of a personal connection", before, after, s.accessService.Sessions())
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")

	// Without a claim the line is what it always was.
	s.carried("addr:192.0.2.11", s.claimedTicket("addr:192.0.2.11"), "")
	namesTheClaim(t, openedLineFor(t, s.logs, "192.0.2.11"), false)
}

// TestWithoutAnAccessServiceTheLogHoldsTheCertificate: sign-in, servers from the configuration, nobody to report to.
func TestWithoutAnAccessServiceTheLogHoldsTheCertificate(t *testing.T) {
	s := newSignedIn(t, signedInOptions{withoutDirectory: true, infoOnly: true})
	socket := s.carried(configured, s.claimedTicket(configured, fieldSerial, claimedSerial, fieldFingerprint, claimedFingerprint), "")
	line := openedLineFor(t, s.logs, configured)
	namesTheClaim(t, line, true)
	if !strings.Contains(line, "user="+testUser) || !strings.Contains(line, "client=127.0.0.1") {
		t.Errorf("the line does not name the person: %s", line)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForClosedLine(t, s.logs, `msg="relay closed" target=box`)

	plain := newSignedIn(t, signedInOptions{withoutDirectory: true, infoOnly: true})
	plain.carried(configured, plain.claimedTicket(configured), "")
	namesTheClaim(t, openedLineFor(t, plain.logs, configured), false)
}
