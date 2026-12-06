package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	testStaticToken = "st4tic-token-value"
	staticPeer      = "peer-1"
)

// newStaticSignedIn is the signed-in relay whose access service knows it by a static token: the relay's client
// presents presented, the stand-in accepts testStaticToken and nothing else (the issuer gives the relay no role, so
// a client-credentials token would not get in either).
func newStaticSignedIn(t *testing.T, presented string, options signedInOptions) *signedIn {
	t.Helper()
	var service atomic.Pointer[http.Handler]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		handler := service.Load()
		if handler == nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		(*handler).ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	options.wrap = func(Directory) Directory {
		return accessapi.New(accessapi.Options{APIURL: server.URL, Token: func() string { return presented }})
	}
	s := newSignedIn(t, options)
	s.issuer.RelayRoles = nil
	s.accessService = &devauth.AccessService{StaticToken: testStaticToken, Email: testUser, Targets: []devauth.AccessServiceTarget{
		{ID: staticPeer, Name: "stage-1", Host: "100.64.0.10", Kind: "PEER"},
	}}
	handler := s.accessService.Handler()
	service.Store(&handler)
	return s
}

func TestASessionOpensWithAStaticToken(t *testing.T) {
	s := newStaticSignedIn(t, testStaticToken, signedInOptions{heartbeatEvery: 30 * time.Millisecond})
	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	if listed, _ := body["targets"].([]any); status != http.StatusOK || len(listed) != 1 {
		t.Fatalf("targets: %d %v", status, body)
	}

	socket := s.open(staticPeer)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := socket.Write(ctx, websocket.MessageBinary, []byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if _, echoed, err := socket.Read(ctx); err != nil || string(echoed) != "echo:hello\n" {
		t.Fatalf("echo = %q, %v", echoed, err)
	}
	open := s.recorded(func(sessions []devauth.AccessServiceSession) bool { return len(sessions) == 1 })
	if open[0].State != "OPEN" || open[0].Email != testUser || open[0].TargetID != staticPeer {
		t.Errorf("recorded = %+v", open)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
	s.recorded(ended)
	if s.accessService.Heartbeats() == 0 {
		t.Error("no heartbeat arrived")
	}
	if got := s.issuer.Count("client_credentials"); got != 0 {
		t.Errorf("the relay asked a token endpoint %d times with a static token", got)
	}
	if strings.Contains(s.logs.String(), testStaticToken) {
		t.Errorf("the static token is in the log\n%s", s.logs)
	}
}

func TestARefusedStaticTokenOpensNothingAndIsLogged(t *testing.T) {
	const wrong = "wr0ng-token-value"
	s := newStaticSignedIn(t, wrong, signedInOptions{})
	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	if status != http.StatusServiceUnavailable || body["code"] != "access_unavailable" {
		t.Errorf("targets: %d %v; want the access service unavailable", status, body)
	}
	status, body = s.request(http.MethodPost, ticketsPath, s.issuer.UserToken(), `{"target":"`+staticPeer+`"}`)
	if status != http.StatusServiceUnavailable || body["ticket"] != nil {
		t.Errorf("a ticket: %d %v; want none", status, body)
	}
	logs := s.logs.String()
	if !strings.Contains(logs, "refused the relay's token") || strings.Contains(logs, wrong) || strings.Contains(logs, testStaticToken) {
		t.Errorf("the log must say the token was refused, without a token\n%s", logs)
	}
	if got := s.issuer.Count("client_credentials"); got != 0 {
		t.Errorf("the relay asked a token endpoint %d times after a 401", got)
	}
	if len(s.accessService.Sessions()) != 0 {
		t.Error("something was recorded")
	}
}
