package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/events"
	"github.com/cb-sigma/shellsetu/internal/privacy"
)

// recordedEvents is an EventSink that keeps what it is given.
type recordedEvents struct {
	mu   sync.Mutex
	seen []events.Event
}

func (r *recordedEvents) Emit(event events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, event)
}

// wait returns the events once there are n of them.
func (r *recordedEvents) wait(t *testing.T, n int) []events.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		seen := append([]events.Event{}, r.seen...)
		r.mu.Unlock()
		if len(seen) >= n {
			return seen
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d events, want %d: %+v", len(seen), n, seen)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// slowReceiver takes events through the real webhook sender, answering each after a long pause.
type slowReceiver struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (s *slowReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	time.Sleep(1500 * time.Millisecond)
	s.mu.Lock()
	s.bodies = append(s.bodies, body)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *slowReceiver) received() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte{}, s.bodies...)
}

// TestASlowReceiverDoesNotSlowASession: the receiver takes 1.5 s per event, and the session still opens, carries
// and closes as fast as without one; the events arrive afterwards, in order and complete.
func TestASlowReceiverDoesNotSlowASession(t *testing.T) {
	receiver := &slowReceiver{}
	hookServer := httptest.NewServer(receiver)
	t.Cleanup(hookServer.Close)
	hook := events.New(events.Options{URL: hookServer.URL, Logger: newTestLogger()})
	t.Cleanup(func() { hook.Close(context.Background()) })
	server, relay := relayServerFor(t, echoServer(t).Addr().String(), 4, "")
	relay.events = hook

	started := time.Now()
	for range 2 {
		socket, _, err := dialRelay(context.Background(), relayURL(server, configured), nil)
		if err != nil {
			t.Fatal(err)
		}
		greetsAndEchoes(t, socket)
		_ = socket.Close(websocket.StatusNormalClosure, "")
		waitForSessions(t, relay, 0)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("two sessions took %v with a receiver that answers in 1.5 s", elapsed)
	}

	deadline := time.Now().Add(15 * time.Second)
	for len(receiver.received()) < 4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := receiver.received()
	if len(got) != 4 {
		t.Fatalf("%d events arrived, want 4", len(got))
	}
	checkTrialSessionEvents(t, got[0], got[1])
}

// checkTrialSessionEvents checks the opened and closed events of one session without sign-in.
func checkTrialSessionEvents(t *testing.T, openedBody, closedBody []byte) {
	t.Helper()
	var opened, closed events.Event
	if json.Unmarshal(openedBody, &opened) != nil || json.Unmarshal(closedBody, &closed) != nil {
		t.Fatalf("bodies %s %s", openedBody, closedBody)
	}
	if opened.V != 1 || opened.Type != events.TypeSessionOpened || closed.Type != events.TypeSessionClosed {
		t.Errorf("types %s, %s", openedBody, closedBody)
	}
	session := closed.Session
	if opened.Session == nil || session == nil || session.ID == "" || session.ID != opened.Session.ID {
		t.Fatalf("the two events do not name one session: %s %s", openedBody, closedBody)
	}
	want := events.Target{ID: configured, Name: configured, Host: "100.64.0.10"}
	if session.Target != want || session.Personal || session.User != "" || session.ClientAddress != "" || session.Certificate != nil {
		t.Errorf("closed session %s", closedBody)
	}
	if session.End == nil || session.End.Before(session.Start) || session.EndReason != "CLIENT_CLOSED" || session.CloseCode != int(closeTargetClosed) {
		t.Errorf("closed session's end %s", closedBody)
	}
	if session.BytesToServer == nil || *session.BytesToServer != int64(len(testClientBanner)+6) || session.BytesToBrowser == nil || *session.BytesToBrowser != int64(len(testServerHello)+len("echo:hello\n")) {
		t.Errorf("closed session's counts %s", closedBody)
	}
	if opened.Session.End != nil || opened.Session.BytesToServer != nil {
		t.Errorf("an opened session has an end: %s", openedBody)
	}
}

// TestSessionEventsFollowLogClientAddress: a personal connection with sign-in, under each setting. The events name
// the person and the session the log names, and carry the client address as the setting allows.
func TestSessionEventsFollowLogClientAddress(t *testing.T) {
	cases := map[privacy.ClientAddress]string{privacy.Full: "127.0.0.1", privacy.Truncated: "127.0.0.0/24", privacy.Off: ""}
	for mode, want := range cases {
		t.Run(mode.String(), func(t *testing.T) {
			s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
			sink := &recordedEvents{}
			s.relay.clientLog, s.relay.events = mode, sink
			socket, _, err := s.dial("addr:192.0.2.10", s.ticket("addr:192.0.2.10"))
			if err != nil {
				t.Fatal(err)
			}
			greetsAndEchoes(t, socket)
			_ = socket.Close(websocket.StatusNormalClosure, "")
			seen := sink.wait(t, 2)
			for _, event := range seen {
				session := event.Session
				if session.ClientAddress != want || session.User != testUser || !session.Personal || session.Target.Host != "192.0.2.10" || session.ID != seen[0].Session.ID {
					t.Errorf("%s: %+v", event.Type, session)
				}
			}
		})
	}
}

// TestAnIssuedCertificateIsAnEvent: certificate.issued names the person, the serial, the expiry and the issuer.
func TestAnIssuedCertificateIsAnEvent(t *testing.T) {
	s := newSignedIn(t, signedInOptions{infoOnly: true})
	sink := &recordedEvents{}
	s.relay.events = sink
	s.withVault(testRole)
	_, certificate := s.signed(s.issuer.UserToken())
	issued := sink.wait(t, 1)[0]
	got := issued.Certificate
	if issued.Type != events.TypeCertificateIssued || got == nil || got.User != testUser || got.Serial != certificateSerialText(certificate) || got.Issuer != "vault" {
		t.Fatalf("event %+v %+v", issued, got)
	}
	if !got.ValidBefore.Equal(time.Unix(int64(certificate.ValidBefore), 0)) || got.Fingerprint == "" {
		t.Errorf("valid before %v, want %v; fingerprint %q", got.ValidBefore, certificate.ValidBefore, got.Fingerprint)
	}
}
