package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/mesh"
)

// giveUp asks for a ticket and gives up before the mesh has answered, as a closed tab or an aborted request does.
func giveUp(s *signedIn) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.server.URL+ticketsPath, strings.NewReader(`{"target":"peer-1"}`))
	req.Header.Set("Authorization", "Bearer "+s.issuer.UserToken())
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
}

// assertNoMeshWarning waits for the question given up on to end, then checks that it was not taken for a mesh that
// cannot be asked.
func assertNoMeshWarning(t *testing.T, s *signedIn, wait time.Duration) {
	t.Helper()
	time.Sleep(wait)
	if logs := s.logs.String(); strings.Contains(logs, logMeshUnreachable) {
		t.Errorf("a request given up on was logged as the mesh unreachable:\n%s", logs)
	}
}

// TestAnAbandonedRequestIsNoMeshFailureTailscale: a person who gives up while tailscaled is asked is not a WARN.
func TestAnAbandonedRequestIsNoMeshFailureTailscale(t *testing.T) {
	world := tailnetWorld()
	world.SetDelay(300 * time.Millisecond)
	s := newSignedIn(t, signedInOptions{gate: newTailscaleGate(t, world)})
	giveUp(s)
	assertNoMeshWarning(t, s, 700*time.Millisecond)
}

// TestAnAbandonedRequestIsNoMeshFailureNetBird: the same while NetBird's API is asked.
func TestAnAbandonedRequestIsNoMeshFailureNetBird(t *testing.T) {
	inner := meshWorld().Handler()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		time.Sleep(300 * time.Millisecond)
		inner.ServeHTTP(w, req)
	}))
	t.Cleanup(slow.Close)
	gate, err := mesh.NewNetBird(mesh.NetBirdOptions{
		APIURL: slow.URL, Token: func() string { return meshToken }, ServerGroups: []string{meshGroup}, RatePerMinute: 1000, Logger: newTestLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := newSignedIn(t, signedInOptions{gate: gate})
	giveUp(s)
	assertNoMeshWarning(t, s, 1500*time.Millisecond)
}
