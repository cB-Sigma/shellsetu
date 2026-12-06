package signin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	testServer = "https://ssh.example.test"
	testScopes = "openid profile offline_access"
	userClaim  = "preferred_username"
)

// issuerFlow is a flow against the development issuer, with a browser that does what browse says.
func issuerFlow(t *testing.T, browse func(address string) error) (*Flow, *devauth.Issuer) {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(issuer.Handler())
	t.Cleanup(server.Close)
	issuer.URL = server.URL
	issuer.CLIClientID = bindingClient
	endpoints, err := Discover(context.Background(), server.Client(), issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &Flow{
		Server: testServer, HTTP: server.Client(), Endpoints: endpoints, OpenBrowser: browse, Timeout: 10 * time.Second,
		Settings: bindingSettings(issuer.URL),
	}, issuer
}

// follow is a browser at the sign-in page: it follows the issuer's redirect back to the loopback address.
func follow(address string) error {
	go func() {
		if response, err := http.Get(address); err == nil {
			_ = response.Body.Close()
		}
	}()
	return nil
}

func TestTheChallengeIsS256(t *testing.T) {
	// RFC 7636, appendix B.
	if got := Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("challenge %q", got)
	}
	verifier := NewVerifier()
	if len(verifier) < 43 || len(verifier) > 128 || strings.Trim(verifier, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~") != "" {
		t.Errorf("verifier %q", verifier)
	}
	if NewVerifier() == verifier {
		t.Error("two verifiers are the same")
	}
}

func TestTheLoopbackFlowSignsIn(t *testing.T) {
	var asked *url.URL
	flow, issuer := issuerFlow(t, func(address string) error {
		asked, _ = url.Parse(address)
		return follow(address)
	})
	session, err := flow.Loopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if session.User != issuer.User || session.Bearer() == "" || session.RefreshToken == "" || session.Server != testServer || time.Until(session.Expiry) < 50*time.Minute {
		t.Errorf("session: user %q, expiry %s", session.User, session.Expiry)
	}
	query := asked.Query()
	redirect, _ := url.Parse(query.Get("redirect_uri"))
	if redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.Port() == "" || redirect.Path != callbackPath {
		t.Errorf("redirect_uri %q", query.Get("redirect_uri"))
	}
	if query.Get("code_challenge_method") != "S256" || len(query.Get("state")) < 32 || query.Get("nonce") == "" || query.Get("scope") != testScopes {
		t.Errorf("authorization request %v", query)
	}
	// The listener is gone with the sign-in.
	if response, err := http.Get(redirect.String()); err == nil {
		_ = response.Body.Close()
		t.Error("the loopback listener still answers")
	}
}

// An answer with another state is not taken: the sign-in goes on waiting for its own.
func TestTheLoopbackIgnoresAnAnswerWithAnotherState(t *testing.T) {
	var forged int
	flow, _ := issuerFlow(t, func(address string) error {
		parsed, _ := url.Parse(address)
		redirect := parsed.Query().Get("redirect_uri")
		response, err := http.Get(redirect + "?code=stolen&state=other")
		if err == nil {
			forged = response.StatusCode
			_ = response.Body.Close()
		}
		return follow(address)
	})
	var said []string
	flow.Say = func(text string) { said = append(said, text) }
	if _, err := flow.Loopback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if forged != http.StatusBadRequest || !strings.Contains(strings.Join(said, "\n"), "state differs") {
		t.Errorf("forged answer: %d, said %v", forged, said)
	}
}

func TestTheLoopbackReportsTheIssuersRefusalAndTimesOut(t *testing.T) {
	flow, _ := issuerFlow(t, func(address string) error {
		parsed, _ := url.Parse(address)
		query := parsed.Query()
		back := query.Get("redirect_uri") + "?" + url.Values{"state": {query.Get("state")}, "error": {"access_denied"}, "error_description": {"The person said no."}}.Encode()
		return follow(back)
	})
	var refused *OAuthError
	if _, err := flow.Loopback(context.Background()); !errors.As(err, &refused) || refused.Code != "access_denied" {
		t.Errorf("refusal: %v", err)
	}
	flow.OpenBrowser = func(string) error { return errors.New("no browser here") }
	flow.Timeout = 200 * time.Millisecond
	if _, err := flow.Loopback(context.Background()); err == nil || !strings.Contains(err.Error(), "no answer from the sign-in page") {
		t.Errorf("timeout: %v", err)
	}
}

func TestANonceFromAnotherSignInIsRefused(t *testing.T) {
	flow, issuer := issuerFlow(t, nil)
	answer := tokenAnswer{IDToken: issuer.Sign(map[string]any{"nonce": "other", userClaim: "x", "exp": float64(time.Now().Add(time.Hour).Unix())})}
	if _, err := newSession(testServer, flow.Settings, flow.Endpoints, answer, "mine", time.Now()); err == nil {
		t.Error("an ID token with another nonce was taken")
	}
}

func TestTheDeviceFlowPollsUntilApproved(t *testing.T) {
	flow, issuer := issuerFlow(t, nil)
	var mu sync.Mutex
	var told string
	flow.Say = func(text string) {
		mu.Lock()
		defer mu.Unlock()
		told = text
		// The person enters the code on another device, a moment later.
		code := text[strings.Index(text, "enter the code ")+len("enter the code ") : strings.Index(text, ".\n")]
		time.AfterFunc(1500*time.Millisecond, func() { issuer.ApproveDevice(code, true) })
	}
	session, err := flow.Device(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if session.User != issuer.User || session.Bearer() == "" || session.RefreshToken == "" {
		t.Errorf("session for %q", session.User)
	}
	if polls := issuer.Count("device_poll"); polls < 2 {
		t.Errorf("polled %d times; the first answers must have been pending", polls)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(told, issuer.URL+"/device") {
		t.Errorf("told %q", told)
	}
}

func TestTheDeviceFlowStopsWhenDeclined(t *testing.T) {
	flow, issuer := issuerFlow(t, nil)
	flow.Say = func(text string) {
		code := text[strings.Index(text, "enter the code ")+len("enter the code ") : strings.Index(text, ".\n")]
		issuer.ApproveDevice(code, false)
	}
	if _, err := flow.Device(context.Background()); err == nil || !strings.Contains(err.Error(), "declined") {
		t.Errorf("declined: %v", err)
	}
}

func TestDevicePollOutcomes(t *testing.T) {
	second := time.Second
	cases := []struct {
		code string
		next time.Duration
		done bool
	}{
		{"authorization_pending", second, false},
		{"slow_down", second + slowDownStep, false},
		{"access_denied", second, true},
		{"expired_token", second, true},
		{"invalid_grant", second, true},
	}
	for _, c := range cases {
		next, done, failure := devicePollOutcome(&OAuthError{Code: c.code}, second)
		if next != c.next || done != c.done || done != (failure != nil) {
			t.Errorf("%s: next %s, done %t, %v", c.code, next, done, failure)
		}
	}
	if _, done, failure := devicePollOutcome(nil, second); !done || failure != nil {
		t.Error("tokens: not done")
	}
}

func TestARefreshRenewsTheTokensAndARefusalSignsOut(t *testing.T) {
	flow, issuer := issuerFlow(t, follow)
	session, err := flow.Loopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before, refresh := session.Bearer(), session.RefreshToken
	if err := session.Refresh(context.Background(), flow.HTTP, time.Now()); err != nil {
		t.Fatal(err)
	}
	if session.Bearer() == before || session.RefreshToken == refresh || session.User != issuer.User || issuer.Count("refresh") != 1 {
		t.Error("the tokens were not renewed")
	}
	// The issuer's refresh tokens work once: the old one is refused, and that ends the sign-in.
	session.RefreshToken = refresh
	if err := session.Refresh(context.Background(), flow.HTTP, time.Now()); !errors.Is(err, ErrSignedOut) {
		t.Errorf("a refused refresh: %v", err)
	}
	session.RefreshToken = ""
	if err := session.Refresh(context.Background(), flow.HTTP, time.Now()); !errors.Is(err, ErrSignedOut) {
		t.Errorf("no refresh token: %v", err)
	}
}

func TestUsableLeavesAMarginBeforeExpiry(t *testing.T) {
	now := time.Now()
	session := &Session{TokenUse: UseIDToken, IDToken: "x", Expiry: now.Add(renewMargin + time.Second)}
	if !session.Usable(now) || session.Usable(now.Add(2*time.Second)) {
		t.Error("margin")
	}
	session.TokenUse = UseAccessToken
	if session.Usable(now) {
		t.Error("an access token that is not there is usable")
	}
}

func TestDiscoveryChecksTheIssuer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"https://elsewhere.example","token_endpoint":"https://elsewhere.example/token"}`))
	}))
	defer server.Close()
	if _, err := Discover(context.Background(), server.Client(), server.URL); err == nil || !strings.Contains(err.Error(), "another issuer") {
		t.Errorf("another issuer: %v", err)
	}
}
