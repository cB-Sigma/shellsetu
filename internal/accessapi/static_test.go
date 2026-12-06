package accessapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	staticToken = "st4tic-token-value"
	wrongToken  = "an0ther-token-value"
	onlyPeer    = "peer-1"
	onlyHost    = "100.64.0.10"
)

// seen records every request that reached a server: path, Authorization header and body.
type seen struct {
	mu       sync.Mutex
	requests []string
}

func (s *seen) record(req *http.Request) {
	raw, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(raw))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, req.URL.Path+" "+req.Header.Get("Authorization")+" "+string(raw))
}

func (s *seen) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.requests...)
}

// staticWorld is an access service that knows the relay by a static token, and a token endpoint nobody may ask.
type staticWorld struct {
	service  *devauth.AccessService
	requests *seen
	tokens   *seen
	url      string
}

func newStaticWorld(t *testing.T) *staticWorld {
	t.Helper()
	w := &staticWorld{requests: &seen{}, tokens: &seen{}}
	w.service = &devauth.AccessService{StaticToken: staticToken, Email: ada, Targets: []devauth.AccessServiceTarget{
		{ID: onlyPeer, Name: "stage-1", Host: onlyHost, Kind: "PEER"},
	}}
	handler := w.service.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		w.requests.record(req)
		handler.ServeHTTP(rw, req)
	}))
	t.Cleanup(server.Close)
	w.url = server.URL
	return w
}

// client presents token. Its token endpoint is recorded: with a static token it must never be asked.
func (w *staticWorld) client(t *testing.T, token string) *accessapi.Client {
	t.Helper()
	endpoint := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		w.tokens.record(req)
		_, _ = rw.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	}))
	t.Cleanup(endpoint.Close)
	return accessapi.New(accessapi.Options{
		APIURL: w.url, Token: func() string { return token },
		TokenURL: func(context.Context) (string, error) {
			w.tokens.record(httptest.NewRequest(http.MethodGet, "/token-url-asked", http.NoBody))
			return endpoint.URL, nil
		},
		ClientID: "relay-client", Scope: "x/.default", Credential: func() string { return relayPassword },
	})
}

func TestTheStaticTokenIsSentAndNoTokenEndpointIsAsked(t *testing.T) {
	w := newStaticWorld(t)
	client := w.client(t, staticToken)
	ctx := context.Background()

	targets, err := client.Targets(ctx, who)
	if err != nil || len(targets) != 1 || targets[0].ID != onlyPeer {
		t.Fatalf("targets = %+v, %v", targets, err)
	}
	target, err := client.Authorize(ctx, who, onlyPeer)
	if err != nil {
		t.Fatal(err)
	}
	session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: onlyPeer, RelayInstance: instance}
	if err := client.Open(ctx, session, target.Host); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Heartbeat(ctx, instance, []string{sessionA}, nil); err != nil {
		t.Fatal(err)
	}

	requests := w.requests.all()
	if len(requests) != 4 {
		t.Fatalf("requests = %q, want the four calls", requests)
	}
	for _, request := range requests {
		if !strings.Contains(request, " Bearer "+staticToken+" ") {
			t.Errorf("a request without the static token: %s", request)
		}
	}
	if asked := w.tokens.all(); len(asked) != 0 {
		t.Errorf("a token endpoint was asked with a static token: %q", asked)
	}
}

func TestARefusedStaticTokenIsUnavailableWithoutASecondAttempt(t *testing.T) {
	w := newStaticWorld(t)
	client := w.client(t, wrongToken)
	session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: onlyPeer, RelayInstance: instance}
	calls := map[string]func() error{
		"targets":   func() error { _, err := client.Targets(context.Background(), who); return err },
		"authorize": func() error { _, err := client.Authorize(context.Background(), who, onlyPeer); return err },
		"sessions":  func() error { return client.Open(context.Background(), session, onlyHost) },
		"heartbeat": func() error { _, err := client.Heartbeat(context.Background(), instance, nil, nil); return err },
	}
	for name, call := range calls {
		before := len(w.requests.all())
		err := call()
		var refused *accessapi.Refused
		if !errors.Is(err, accessapi.ErrUnavailable) || errors.As(err, &refused) {
			t.Errorf("%s: err = %v; want unavailable, a refused relay is no answer about a person", name, err)
			continue
		}
		if !strings.Contains(err.Error(), "refused the relay's token") || strings.Contains(err.Error(), wrongToken) {
			t.Errorf("%s: err = %v; want it to say the token was refused, without the token", name, err)
		}
		if got := len(w.requests.all()) - before; got != 1 {
			t.Errorf("%s: the service was asked %d times, want once: there is no other token to try", name, got)
		}
	}
	if asked := w.tokens.all(); len(asked) != 0 {
		t.Errorf("a token endpoint was asked after a 401: %q", asked)
	}
	if len(w.service.Sessions()) != 0 {
		t.Error("something was recorded")
	}
}

// failing is a client with a static token whose every request ends the way the server at url makes it end.
func failing(url string) *accessapi.Client {
	return accessapi.New(accessapi.Options{APIURL: url, Token: func() string { return staticToken }})
}

func TestTheStaticTokenIsInNoError(t *testing.T) {
	answers := map[string]http.HandlerFunc{
		"401": func(rw http.ResponseWriter, _ *http.Request) { http.Error(rw, staticToken, http.StatusUnauthorized) },
		"403": func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, `{"error":"`+staticToken+`"}`, http.StatusForbidden)
		},
		"500": func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, staticToken, http.StatusInternalServerError)
		},
		"not JSON": func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(staticToken)) },
	}
	for name, answer := range answers {
		server := httptest.NewServer(answer)
		_, err := failing(server.URL).Targets(context.Background(), who)
		server.Close()
		if !errors.Is(err, accessapi.ErrUnavailable) || strings.Contains(err.Error(), staticToken) {
			t.Errorf("%s: err = %v; want unavailable, without the token", name, err)
		}
	}
	// Nothing listens there: the error names the address, never the header.
	_, err := failing("http://127.0.0.1:1").Targets(context.Background(), who)
	if !errors.Is(err, accessapi.ErrUnavailable) || strings.Contains(err.Error(), staticToken) {
		t.Errorf("unreachable: err = %v; want unavailable, without the token", err)
	}
}

func TestTheStaticTokenDoesNotFollowARedirect(t *testing.T) {
	elsewhere := &seen{}
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		elsewhere.record(req)
		_, _ = rw.Write([]byte(`{"targets":[]}`))
	}))
	defer other.Close()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		redirecting := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			http.Redirect(rw, req, other.URL+req.URL.Path, status)
		}))
		_, err := failing(redirecting.URL).Targets(context.Background(), who)
		redirecting.Close()
		if !errors.Is(err, accessapi.ErrUnavailable) {
			t.Errorf("%d: err = %v, want unavailable", status, err)
		}
	}
	if reached := elsewhere.all(); len(reached) != 0 {
		t.Errorf("requests followed a redirect to another origin: %q", reached)
	}
}

// An Options.Token that returns nothing (which the configuration never produces) asks nobody and falls back to
// nothing: no request leaves without a token, and no token endpoint is tried instead.
func TestAnEmptyStaticTokenAsksNobody(t *testing.T) {
	w := newStaticWorld(t)
	_, err := w.client(t, "").Targets(context.Background(), who)
	if !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("err = %v, want unavailable", err)
	}
	if len(w.requests.all()) != 0 || len(w.tokens.all()) != 0 {
		t.Errorf("requests = %q, token requests = %q; want none", w.requests.all(), w.tokens.all())
	}
}
