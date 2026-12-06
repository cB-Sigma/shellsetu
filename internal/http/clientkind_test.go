package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	fieldClientKind = "clientKind"
	kindCLI         = "cli"
	kindAgent       = "agent"
	foreignOrigin   = "https://elsewhere.example"
)

// kindTicket gets a ticket for target whose request says it comes from that kind of client.
func (s *signedIn) kindTicket(target string, kind any) string {
	s.t.Helper()
	return s.claimedTicket(target, fieldClientKind, kind)
}

// sessionsWith waits until the access service holds n sessions and returns them.
func (s *signedIn) sessionsWith(n int) []devauth.AccessServiceSession {
	s.t.Helper()
	return s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == n })
}

// allowAgents turns agent access on for every listed server, with limits no test reaches; an access service that
// states no agent policy is not required to.
func (s *signedIn) allowAgents() *AgentPolicy {
	s.access.Agents = &AgentPolicy{
		Targets: []string{"*"}, MaxSession: time.Hour, MaxPerPerson: 8, MaxSessions: 8, TicketsPerMinute: 60, CertificatesPerMinute: 60,
	}
	return s.access.Agents
}

func TestTheClientKindIsBoundToTheTicketAndReported(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.allowAgents()
	s.carried(listedOne, s.kindTicket(listedOne, kindCLI), "")
	s.carried(listedOne, s.kindTicket(listedOne, kindAgent), "")
	sessions := s.sessionsWith(2)
	if sessions[0].ClientKind != kindCLI || sessions[1].ClientKind != kindAgent {
		t.Errorf("reported kinds: %q, %q", sessions[0].ClientKind, sessions[1].ClientKind)
	}
	// The WebSocket request cannot say anything else: the ticket holds the kind.
	s.carried(listedOne, s.kindTicket(listedOne, kindCLI), "&clientKind=browser")
	if got := s.sessionsWith(3)[2].ClientKind; got != kindCLI {
		t.Errorf("a query parameter changed the kind to %q", got)
	}
}

// A browser's session is reported exactly as before the field existed: to a service that refuses any field it does
// not know (one written against 1.3.0), it still records.
func TestABrowsersSessionIsReportedWithoutAClientKind(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	s.accessService.RejectUnknownFields, s.accessService.AcceptCertificateClaims = true, true
	s.carried(listedOne, s.ticket(listedOne), "")
	s.carried(listedOne, s.kindTicket(listedOne, "browser"), "")
	for _, session := range s.sessionsWith(2) {
		if session.ClientKind != "" || session.State != stateIsOpen {
			t.Errorf("session: %+v", session)
		}
	}
	// The same strict service does not know the field, so a cli session is refused by it: proof that the field is
	// sent only when there is something to say.
	socket, _, err := s.dial(listedOne, s.kindTicket(listedOne, kindCLI))
	if err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, socket); code != closeAccessUnknown {
		t.Errorf("a cli session to a 1.3.0 service: close code %d", code)
	}
}

func TestAClientKindIsValidated(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	vault := s.withVault(testRole)
	for _, kind := range []any{"", "robot", "CLI", " cli", 7, true, []string{kindCLI}} {
		status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(listedOne, fieldClientKind, kind))
		if status != http.StatusBadRequest || body[fieldCode] != codeClientKindInvalid {
			t.Errorf("clientKind %#v: %d %v", kind, status, body)
		}
		status, body = s.request(http.MethodPost, certificatesPath, s.issuer.UserToken(), certificateRequest(t, kind))
		if status != http.StatusBadRequest || body[fieldCode] != codeClientKindInvalid {
			t.Errorf("certificate with clientKind %#v: %d %v", kind, status, body)
		}
	}
	if calls := s.accessService.Calls(); calls[callAuthorize] != 0 || vault.Counts().Logins != 0 {
		t.Errorf("the access service or Vault was asked for a request that was refused: %v, %+v", calls, vault.Counts())
	}
	if status, body := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(listedOne, fieldClientKind, nil)); status != http.StatusOK {
		t.Errorf("clientKind null: %d %v", status, body)
	}
}

// Without an access service the log is the record: "relay opened" names the kind, the browser's too.
func TestTheOpenedLineNamesTheClientKindWithoutADirectory(t *testing.T) {
	s := newSignedIn(t, signedInOptions{withoutDirectory: true})
	s.allowAgents()
	s.carried(configured, s.kindTicket(configured, kindAgent), "")
	if line := nthOpenedLine(t, s.logs, 0); !strings.Contains(line, " client_kind=agent") {
		t.Errorf("line: %s", line)
	}
	s.carried(configured, s.ticket(configured), "")
	if line := nthOpenedLine(t, s.logs, 1); !strings.Contains(line, " client_kind=browser") {
		t.Errorf("line: %s", line)
	}
}

// certificateRequest is a certificate request for a new key, from that kind of client (nil: the field is absent).
func certificateRequest(t *testing.T, kind any) string {
	t.Helper()
	body := map[string]any{fieldPublicKey: authorizedKey(testSigner(t).PublicKey())}
	if kind != nil {
		body[fieldClientKind] = kind
	}
	encoded, _ := json.Marshal(body)
	return string(encoded)
}

// signedAs has a certificate signed for a new key, the request saying it comes from that kind of client.
func (s *signedIn) signedAs(kind any) *ssh.Certificate {
	s.t.Helper()
	status, body := s.request(http.MethodPost, certificatesPath, s.issuer.UserToken(), certificateRequest(s.t, kind))
	if status != http.StatusOK {
		s.t.Fatalf("sign as %v: %d %v\n%s", kind, status, body, s.logs)
	}
	text, _ := body["certificate"].(string)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	certificate, ok := parsed.(*ssh.Certificate)
	if err != nil || !ok {
		s.t.Fatalf("not a certificate: %v", body)
	}
	return certificate
}

// The kind of client changes nothing in a person's certificate: the key ID is the issuer's own, the person's, so
// that sshd's log keeps naming the real person. An agent gets no person's certificate at all: with agent access off
// it is refused as any agent request, and on, there is no agent path to sign it on (agents.go). The kind is written
// in the relay's line.
func TestAnAgentGetsNoPersonsCertificate(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	vault := s.withVault(testRole)
	for _, kind := range []any{nil, "browser", kindCLI} {
		if certificate := s.signedAs(kind); certificate.KeyId != "vault-jwt-"+testUser {
			t.Errorf("%v: key ID %q", kind, certificate.KeyId)
		}
	}
	status, body := s.request(http.MethodPost, certificatesPath, s.issuer.UserToken(), certificateRequest(t, kindAgent))
	if status != http.StatusForbidden || body[fieldCode] != codeAgentAccessOff {
		t.Errorf("an agent's certificate, agents off: %d %v", status, body)
	}
	s.allowAgents()
	status, body = s.request(http.MethodPost, certificatesPath, s.issuer.UserToken(), certificateRequest(t, kindAgent))
	if status != http.StatusForbidden || body[fieldCode] != codeAgentCertificatesOff {
		t.Errorf("an agent's certificate, agents on: %d %v", status, body)
	}
	if counts := vault.Counts(); counts.Logins != 3 || counts.Signed != 3 || counts.Revoked != 3 {
		t.Errorf("counts: %+v", counts)
	}
	if logged := s.logs.String(); !strings.Contains(logged, "client_kind=cli credential_kind=person issuer=vault") || !strings.Contains(logged, "client_kind=browser credential_kind=person issuer=vault") {
		t.Errorf("log:\n%s", logged)
	}
}

// The Origin rule both ways, with sign-in: a client that sends no Origin at all (not a browser) gets a ticket and
// opens the WebSocket with it, held to the ticket as the page is; a foreign Origin is refused even with a good
// ticket, which stays unused.
func TestAClientWithoutAnOriginIsHeldToItsTicketAndAForeignOriginIsRefused(t *testing.T) {
	s := newSignedIn(t, signedInOptions{})
	if status, _ := s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), ticketRequest(listedOne), "Origin", foreignOrigin); status != http.StatusForbidden {
		t.Errorf("a ticket for another site's page: %d", status)
	}
	ticket := s.kindTicket(listedOne, kindCLI)
	if status := s.dialWithOrigin(listedOne, ticket, foreignOrigin); status != http.StatusForbidden {
		t.Errorf("a foreign Origin with a good ticket: %d", status)
	}
	if status := s.dialWithOrigin(listedOne, ticket, "null"); status != http.StatusForbidden {
		t.Errorf("Origin null with a good ticket: %d", status)
	}
	if status := s.dialWithOrigin(listedOne, "", ""); status != http.StatusUnauthorized {
		t.Errorf("no Origin and no ticket: %d", status)
	}
	if status := s.dialWithOrigin(listedTwo, ticket, ""); status != http.StatusUnauthorized {
		t.Errorf("no Origin, a ticket for another server: %d", status)
	}
	// The refusals above did not use the ticket up, except the last, which redeemed it for the wrong server: a ticket
	// is gone once presented. A fresh one opens the session without any Origin.
	s.carried(listedOne, s.kindTicket(listedOne, kindCLI), "")
	if got := s.sessionsWith(1)[0].ClientKind; got != kindCLI {
		t.Errorf("kind %q", got)
	}
}

// dialWithOrigin opens the relay's WebSocket with ticket and that Origin header (none when empty) and returns the
// HTTP status of the answer.
func (s *signedIn) dialWithOrigin(target, ticket, origin string) int {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	options := &websocket.DialOptions{HTTPHeader: http.Header{}}
	if origin != "" {
		options.HTTPHeader.Set("Origin", origin)
	}
	address := "ws" + strings.TrimPrefix(s.server.URL, "http") + relayPath + "?target=" + target + "&ticket=" + ticket
	socket, response, err := dialRelay(ctx, address, options)
	if err == nil {
		_ = socket.CloseNow()
	}
	if response == nil {
		s.t.Fatalf("no answer: %v", err)
	}
	return response.StatusCode
}
