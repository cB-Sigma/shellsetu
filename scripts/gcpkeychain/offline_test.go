package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
)

// loopbackOnly refuses every request that is not to this machine, so that no test can reach Google even when a fake
// does not yet stand in for one of its endpoints.
type loopbackOnly struct{ next http.RoundTripper }

func (l loopbackOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if ip := net.ParseIP(req.URL.Hostname()); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("the tests reach loopback only, not %s", req.URL.Host)
	}
	return l.next.RoundTrip(req)
}

func TestMain(m *testing.M) {
	http.DefaultTransport = loopbackOnly{next: http.DefaultTransport}
	os.Exit(m.Run())
}

func TestTheTestsReachLoopbackOnly(t *testing.T) {
	if _, err := http.DefaultClient.Get("https://iam.googleapis.com/v1/roles"); err == nil {
		t.Fatal("a request to Google was let through")
	}
}
