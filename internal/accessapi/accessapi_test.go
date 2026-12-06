package accessapi_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	accessServiceAudience = "access-app"
	relayPassword         = "relay-credential-value"
	ada                   = "ada@example.test"
	device                = "100.64.0.7"
	instance              = "relay-test-1"
	sessionA              = "11111111-1111-4111-8111-111111111111"
	sessionB              = "22222222-2222-4222-8222-222222222222"
)

type world struct {
	issuer        *devauth.Issuer
	accessService *devauth.AccessService
	client        *accessapi.Client
	// requests counts what reached the access service; seen keeps every request body sent anywhere.
	requests atomic.Int64
	now      atomic.Int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.RelayID, issuer.RelayCredential, issuer.RelayRoles = "relay-client", relayPassword, []string{devauth.RelayRole}
	issuerServer := httptest.NewServer(issuer.Handler())
	t.Cleanup(issuerServer.Close)
	issuer.URL = issuerServer.URL

	w := &world{issuer: issuer}
	w.accessService = &devauth.AccessService{Issuer: issuer, Audience: accessServiceAudience, Email: ada, Targets: []devauth.AccessServiceTarget{
		{ID: "peer-1", Name: "stage-1", Host: "100.64.0.10", Kind: "PEER"},
		{ID: "peer-2", Name: "db-1", Host: "100.64.0.11", Kind: "PEER"},
	}}
	handler := w.accessService.Handler()
	accessServiceServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		w.requests.Add(1)
		handler.ServeHTTP(rw, req)
	}))
	t.Cleanup(accessServiceServer.Close)
	w.now.Store(time.Now().Unix())
	w.client = accessapi.New(accessapi.Options{
		APIURL:     accessServiceServer.URL + "/",
		TokenURL:   func(context.Context) (string, error) { return issuer.URL + "/token", nil },
		ClientID:   "relay-client",
		Scope:      accessServiceAudience + "/.default",
		Credential: func() string { return relayPassword },
		Now:        func() time.Time { return time.Unix(w.now.Load(), 0) },
	})
	return w
}

var who = accessapi.Person{Email: ada, ClientAddress: device}

func TestTargetsAuthorizeOpenHeartbeat(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	targets, err := w.client.Targets(ctx, who)
	if err != nil || len(targets) != 2 || targets[0] != (accessapi.Target{ID: "peer-1", Name: "stage-1", Host: "100.64.0.10"}) {
		t.Fatalf("targets = %+v, %v", targets, err)
	}
	target, err := w.client.Authorize(ctx, who, "peer-2")
	if err != nil || target != (accessapi.Target{ID: "peer-2", Name: "db-1", Host: "100.64.0.11"}) {
		t.Fatalf("authorize = %+v, %v", target, err)
	}
	session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: "peer-2", RelayInstance: instance}
	if err := w.client.Open(ctx, session, target.Host); err != nil {
		t.Fatal(err)
	}
	if err := w.client.Open(ctx, session, target.Host); err != nil {
		t.Errorf("reporting the same session again must change nothing: %v", err)
	}
	cut, err := w.client.Heartbeat(ctx, instance, []string{sessionA}, nil)
	if err != nil || len(cut) != 0 {
		t.Fatalf("heartbeat = %v, %v; want nothing to cut", cut, err)
	}
	w.accessService.CutAll()
	if cut, err = w.client.Heartbeat(ctx, instance, []string{sessionA, sessionB}, nil); err != nil || len(cut) != 2 {
		t.Fatalf("heartbeat = %v, %v; want the cut session and the one the access service does not hold", cut, err)
	}
	closed := []accessapi.Closed{{SessionID: sessionA, Reason: accessapi.EndDisconnected, BytesToServer: 12, BytesToBrowser: 3400}}
	if cut, err = w.client.Heartbeat(ctx, instance, nil, closed); err != nil || len(cut) != 0 {
		t.Fatalf("heartbeat = %v, %v", cut, err)
	}
	recorded := w.accessService.Sessions()
	if len(recorded) != 1 || recorded[0].State != "ENDED" || recorded[0].EndReason != "DISCONNECTED" || recorded[0].BytesToBrowser != 3400 ||
		recorded[0].Email != ada || recorded[0].ClientAddress != device || recorded[0].RelayInstance != instance {
		t.Errorf("recorded = %+v", recorded)
	}
	if got := w.issuer.Count("client_credentials"); got != 1 {
		t.Errorf("the relay asked for a token %d times, want once for all of this", got)
	}
}

func TestRefusalsCarryTheAccessServicesReason(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	stranger := accessapi.Person{Email: "eve@example.test", ClientAddress: device}
	var refused *accessapi.Refused

	if _, err := w.client.Targets(ctx, stranger); !errors.As(err, &refused) || refused.Reason != "IDENTITY_MISMATCH" {
		t.Errorf("targets for a stranger: %v", err)
	}
	if _, err := w.client.Authorize(ctx, who, "laptop-9"); !errors.As(err, &refused) || refused.Reason != "NOT_A_SERVER" {
		t.Errorf("authorize for what is no server: %v", err)
	}
	w.accessService.Revoke("peer-1", true)
	if _, err := w.client.Authorize(ctx, who, "peer-1"); !errors.As(err, &refused) || refused.Reason != "NOT_REACHABLE" {
		t.Errorf("authorize after the access was taken away: %v", err)
	}
	session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: "peer-1", RelayInstance: instance}
	if err := w.client.Open(ctx, session, "100.64.0.10"); !errors.As(err, &refused) || refused.Reason != "NOT_REACHABLE" {
		t.Errorf("open after the access was taken away: %v", err)
	}
	w.accessService.Revoke("peer-1", false)
	if err := w.client.Open(ctx, session, "100.64.0.99"); !errors.As(err, &refused) || !refused.Recorded {
		t.Errorf("a session recorded for another address than the one dialled must count as refused, and as recorded: %v", err)
	}
	other := accessapi.Session{SessionID: sessionA, Person: who, TargetID: "peer-2", RelayInstance: instance}
	if err := w.client.Open(ctx, other, "100.64.0.11"); !errors.As(err, &refused) || refused.Reason != "SESSION_CONFLICT" || refused.Recorded {
		t.Errorf("the same session ID for another target: %v", err)
	}
}

func TestUnavailableIsNeverAnAnswer(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.accessService.SetUnavailable(true)
	if _, err := w.client.Targets(ctx, who); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("targets: %v", err)
	}
	if _, err := w.client.Authorize(ctx, who, "peer-1"); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("authorize: %v", err)
	}
	session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: "peer-1", RelayInstance: instance}
	if err := w.client.Open(ctx, session, "100.64.0.10"); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("open: %v", err)
	}
}

func TestARelayWithoutTheRoleLearnsNothing(t *testing.T) {
	w := newWorld(t)
	w.issuer.RelayRoles = []string{"Servers.Read"}
	_, err := w.client.Targets(context.Background(), who)
	var refused *accessapi.Refused
	if !errors.Is(err, accessapi.ErrUnavailable) || errors.As(err, &refused) {
		t.Errorf("err = %v; the access service refusing the relay itself is not an answer about a person", err)
	}
}

func TestTheTokenIsRenewedBeforeItExpiresAndAfterA401(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ask := func() {
		t.Helper()
		if _, err := w.client.Targets(ctx, who); err != nil {
			t.Fatal(err)
		}
	}
	ask()
	w.now.Add(58 * 60)
	ask()
	if got := w.issuer.Count("client_credentials"); got != 1 {
		t.Errorf("token requests = %d after 58 minutes of a one-hour token, want 1", got)
	}
	w.now.Add(90)
	ask()
	if got := w.issuer.Count("client_credentials"); got != 2 {
		t.Errorf("token requests = %d, want a new token a minute before expiry", got)
	}
	// The access service stops accepting the token it was given (its audience changed): one new token, one retry, then give up.
	w.accessService.Audience = "another-audience"
	before := w.requests.Load()
	if _, err := w.client.Targets(ctx, who); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("err = %v, want unavailable", err)
	}
	if got := w.requests.Load() - before; got != 2 {
		t.Errorf("the access service was asked %d times, want the request and one retry with a new token", got)
	}
}

func TestTheCredentialGoesOnlyToTheTokenEndpointAndIntoNoError(t *testing.T) {
	var bodies []string
	record := func(rw http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		bodies = append(bodies, req.URL.Path+" "+req.Header.Get("Authorization")+" "+string(raw))
		http.Error(rw, `{"error":"invalid_client"}`, http.StatusUnauthorized)
	}
	server := httptest.NewServer(http.HandlerFunc(record))
	defer server.Close()
	client := accessapi.New(accessapi.Options{
		APIURL: server.URL, TokenURL: func(context.Context) (string, error) { return server.URL + "/token", nil },
		ClientID: "relay-client", Scope: "x/.default", Credential: func() string { return relayPassword },
	})
	_, err := client.Targets(context.Background(), who)
	if !errors.Is(err, accessapi.ErrUnavailable) || strings.Contains(err.Error(), relayPassword) {
		t.Errorf("err = %v; want unavailable, without the credential", err)
	}
	if len(bodies) != 1 || !strings.HasPrefix(bodies[0], "/token ") || !strings.Contains(bodies[0], "client_secret="+relayPassword) {
		t.Errorf("requests = %q; want exactly the token request", bodies)
	}

	failing := accessapi.New(accessapi.Options{
		APIURL: server.URL, TokenURL: func(context.Context) (string, error) { return "", errors.New("no discovery") },
		ClientID: "relay-client", Scope: "x/.default", Credential: func() string { return relayPassword },
	})
	if _, err := failing.Targets(context.Background(), who); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("err = %v, want unavailable without a token endpoint", err)
	}
}

// answering is an access service that takes any token and answers every question with status and body.
func answering(t *testing.T, status int, body string) *accessapi.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/token" {
			_, _ = rw.Write([]byte(`{"access_token":"t","expires_in":3600}`))
			return
		}
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return accessapi.New(accessapi.Options{
		APIURL: server.URL, TokenURL: func(context.Context) (string, error) { return server.URL + "/token", nil },
		ClientID: "relay-client", Scope: "x/.default", Credential: func() string { return relayPassword },
	})
}

func TestOnlyTheAccessServicesOwnRefusalsAreRefusals(t *testing.T) {
	session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: "peer-1", RelayInstance: instance}
	var refused *accessapi.Refused
	for _, code := range []string{"CONCURRENT_MODIFICATION", "SESSION_ENDED", "UNAVAILABLE", "SOMETHING_NEW", "Access denied", ""} {
		for _, status := range []int{http.StatusConflict, http.StatusForbidden} {
			err := answering(t, status, `{"error":"`+code+`"}`).Open(context.Background(), session, "100.64.0.10")
			if !errors.Is(err, accessapi.ErrUnavailable) || errors.As(err, &refused) {
				t.Errorf("%d %q: %v; want unavailable, it says nothing about the person", status, code, err)
			}
		}
	}
	for _, code := range []string{"DEVICE_UNKNOWN", "IDENTITY_MISMATCH", "NOT_REACHABLE", "NOT_A_SERVER", "SESSION_CONFLICT"} {
		err := answering(t, http.StatusForbidden, `{"error":"`+code+`"}`).Open(context.Background(), session, "100.64.0.10")
		if !errors.As(err, &refused) || refused.Reason != code {
			t.Errorf("%q: %v; want a refusal", code, err)
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		reached.Add(1)
		_, _ = rw.Write([]byte(`{"access_token":"t","expires_in":3600,"targets":[]}`))
	}))
	defer elsewhere.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		http.Redirect(rw, req, elsewhere.URL+req.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()
	// The token endpoint redirects: the credential must not follow.
	client := accessapi.New(accessapi.Options{
		APIURL: elsewhere.URL, TokenURL: func(context.Context) (string, error) { return redirecting.URL + "/token", nil },
		ClientID: "relay-client", Scope: "x/.default", Credential: func() string { return relayPassword },
	})
	if _, err := client.Targets(context.Background(), who); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("err = %v, want unavailable", err)
	}
	// The access service redirects: the relay's token must not follow.
	client = accessapi.New(accessapi.Options{
		APIURL: redirecting.URL, TokenURL: func(context.Context) (string, error) { return elsewhere.URL + "/token", nil },
		ClientID: "relay-client", Scope: "x/.default", Credential: func() string { return relayPassword },
	})
	before := reached.Load()
	if _, err := client.Targets(context.Background(), who); !errors.Is(err, accessapi.ErrUnavailable) {
		t.Errorf("err = %v, want unavailable", err)
	}
	if got := reached.Load() - before; got != 1 || before != 0 {
		t.Errorf("requests that followed a redirect: %d before, %d after; want only the one token request", before, got-1)
	}
}
