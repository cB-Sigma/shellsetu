package accessapi_test

import (
	"context"
	"errors"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// TestASessionReportCarriesThePortOnlyWhenItIsNot22: on port 22 the report is, byte for byte, the one a service has
// always been sent; on another port, "port" follows the other fields, and whether the person chose it is never sent.
func TestASessionReportCarriesThePortOnlyWhenItIsNot22(t *testing.T) {
	for port, want := range map[int]string{0: "", 22: "", 2222: `,"port":2222`} {
		w := newStaticWorld(t)
		w.service.Targets[0].Port = port
		session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: onlyPeer, RelayInstance: instance, Port: port, PortChosen: port != 0}
		if err := w.client(t, staticToken).Open(context.Background(), session, onlyHost); err != nil {
			t.Errorf("port %d: %v", port, err)
			continue
		}
		if sent := w.requests.all(); len(sent) != 1 || sent[0] != sessionsPrefix+plainReport+want+"}" {
			t.Errorf("port %d: sent %q", port, sent)
		}
	}
}

// TestASessionOnAnotherPortThanRecordedIsRefused: the service answers where the session may connect; a port that is
// not the one dialled is a conflict, like an address that is not, unless the person chose the port. An answer without
// a port says nothing about it.
func TestASessionOnAnotherPortThanRecordedIsRefused(t *testing.T) {
	cases := []struct {
		recorded, dialled int
		chosen, ok        bool
	}{
		{0, 0, false, true}, {0, 2222, false, true}, {2222, 2222, false, true}, {22, 0, false, true}, {2222, 0, false, false},
		{2222, 2200, false, false},
		// A port the person chose: the service answers its own, and is told the one dialled.
		{2222, 0, true, true}, {2222, 2200, true, true},
	}
	for _, c := range cases {
		w := newStaticWorld(t)
		w.service.Targets[0].Port = c.recorded
		session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: onlyPeer, RelayInstance: instance, Port: c.dialled, PortChosen: c.chosen}
		err := w.client(t, staticToken).Open(context.Background(), session, onlyHost)
		var refused *accessapi.Refused
		if c.ok != (err == nil) || (!c.ok && (!errors.As(err, &refused) || !refused.Recorded)) {
			t.Errorf("recorded on %d, dialled %d: %v", c.recorded, c.dialled, err)
		}
	}
}

// TestAuthorizeReadsThePort: the port the service names is where the relay dials; none is 0 (22); one that is not a
// port is no answer.
func TestAuthorizeReadsThePort(t *testing.T) {
	for port, ok := range map[int]bool{0: true, 22: true, 2222: true, 65535: true, 65536: false, -1: false} {
		w := newStaticWorld(t)
		w.service.Targets[0].Port = port
		target, err := w.client(t, staticToken).Authorize(context.Background(), who, onlyPeer)
		switch {
		case ok && (err != nil || target.Port != port):
			t.Errorf("port %d: %+v %v", port, target, err)
		case !ok && !errors.Is(err, accessapi.ErrUnavailable):
			t.Errorf("port %d: %+v %v; want ErrUnavailable", port, target, err)
		}
	}
}
