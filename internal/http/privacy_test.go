package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/privacy"
)

// TestLogClientAddressLimitsTheLogButNotTheAccessService: with LOG_CLIENT_ADDRESS truncated or off, every relay
// line that names a person carries the network or no client at all, while the access service is still told the
// whole address (its device check needs it).
func TestLogClientAddressLimitsTheLogButNotTheAccessService(t *testing.T) {
	cases := []struct {
		mode privacy.ClientAddress
		want string
	}{
		{privacy.Truncated, "client=127.0.0.0/24"},
		{privacy.Off, ""},
	}
	for _, c := range cases {
		t.Run(c.mode.String(), func(t *testing.T) {
			s, _ := personalSignedIn(t, signedInOptions{}, testNetworks)
			s.relay.clientLog = c.mode
			logs := sessionsAndARefusal(t, s)
			checkClientFields(t, logs, c.want)
			sessions := s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })
			if sessions[0].ClientAddress != "127.0.0.1" {
				t.Errorf("the access service was told %q, want the whole address 127.0.0.1", sessions[0].ClientAddress)
			}
		})
	}
}

// sessionsAndARefusal opens a listed session and a personal one, has an address refused, and returns the log.
func sessionsAndARefusal(t *testing.T, s *signedIn) string {
	t.Helper()
	listed := s.open("peer-1")
	_ = listed.Close(websocket.StatusNormalClosure, "")
	ticket := s.ticket("addr:192.0.2.10")
	personal, _, err := s.dial("addr:192.0.2.10", ticket)
	if err != nil {
		t.Fatal(err)
	}
	greetsAndEchoes(t, personal)
	_ = personal.Close(websocket.StatusNormalClosure, "")
	waitForClosedLine(t, s.logs, `msg="relay closed" target=192.0.2.10`)
	if status, _ := s.ticketAnswer("addr:198.51.100.7"); status != http.StatusForbidden {
		t.Fatalf("an address outside the networks: %d", status)
	}
	return s.logs.String()
}

// checkClientFields checks that each line naming the test user carries exactly want as its client field (none when
// want is empty), and that the whole address is in no relay line.
func checkClientFields(t *testing.T, logs, want string) {
	t.Helper()
	named := 0
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, "user="+testUser) {
			continue
		}
		named++
		if strings.Contains(line, "client=127.0.0.1") || (want == "" && strings.Contains(line, "client=")) || (want != "" && !strings.Contains(line, want)) {
			t.Errorf("line carries the wrong client field (want %q): %s", want, line)
		}
	}
	// The personal session's opened and closed lines, and the refusal.
	if named < 3 {
		t.Errorf("%d lines name the person, want at least 3:\n%s", named, logs)
	}
}
