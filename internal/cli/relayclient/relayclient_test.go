package relayclient

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	secretTicket = "Zm9vYmFyLXNlY3JldC10aWNrZXQtdmFsdWU"
	targetName   = "web-1"
)

// The WebSocket library's error names the address it dialled, ticket and all; what shellsetu says (and the MCP server
// hands a model) must not.
func TestADialErrorDoesNotCarryTheTicket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	server, _ := url.Parse("http://" + address)
	client := &Client{Server: server, HTTP: HTTPClient()}
	_, err = client.Dial(context.Background(), targetName, secretTicket, 0)
	if err == nil || strings.Contains(err.Error(), secretTicket) || strings.Contains(err.Error(), "ticket=") {
		t.Errorf("dial error: %v", err)
	}
	// A relay that answers but refuses: its own words.
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"the relay needs a fresh ticket for this session"}`))
	}))
	defer refusing.Close()
	client.Server, _ = url.Parse(refusing.URL)
	_, err = client.Dial(context.Background(), targetName, secretTicket, 0)
	if err == nil || strings.Contains(err.Error(), secretTicket) || !strings.Contains(err.Error(), "fresh ticket") {
		t.Errorf("refusal: %v", err)
	}
}

// A 401 is asked once more with a token just issued: a clock that differs from the relay's is not a sign-out.
func TestA401IsRetriedOnceWithAFreshToken(t *testing.T) {
	var calls atomic.Int32
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Header.Get("Authorization") != "Bearer fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"your sign-in is not valid any more"}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"targets":[{"id":"peer-1","name":"web-1","host":"10.0.0.1"}]}`))
	}))
	defer relay.Close()
	server, _ := url.Parse(relay.URL)
	freshAsked := 0
	client := &Client{Server: server, HTTP: HTTPClient(), Token: func(_ context.Context, fresh bool) (string, error) {
		if fresh {
			freshAsked++
			return "fresh", nil
		}
		return "stale", nil
	}}
	targets, err := client.Targets(context.Background())
	if err != nil || len(targets) != 1 || calls.Load() != 2 || freshAsked != 1 {
		t.Errorf("targets %v, %v, %d calls, %d fresh", targets, err, calls.Load(), freshAsked)
	}
	client.Token = func(context.Context, bool) (string, error) { return "stale", nil }
	if _, err := client.Targets(context.Background()); err == nil || calls.Load() != 4 {
		t.Errorf("a second 401: %v after %d calls", err, calls.Load())
	}
}
