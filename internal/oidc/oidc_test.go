package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

const audience = "web-ssh-page"

// world is a fake issuer, its server (which can be switched off), and a provider that trusts it on a test clock.
type world struct {
	issuer   *devauth.Issuer
	provider *oidc.Provider
	down     atomic.Bool
	now      atomic.Int64
	// hang, when set, answers every request in place of the issuer.
	hang atomic.Pointer[http.HandlerFunc]
}

func newWorld(t *testing.T) *world {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	w := &world{issuer: issuer}
	handler := issuer.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if w.down.Load() {
			http.Error(rw, "down", http.StatusBadGateway)
			return
		}
		if hang := w.hang.Load(); hang != nil {
			(*hang)(rw, req)
			return
		}
		handler.ServeHTTP(rw, req)
	}))
	t.Cleanup(server.Close)
	issuer.URL = server.URL
	w.now.Store(time.Now().Unix())
	w.provider = oidc.New(oidc.Options{
		Issuer: server.URL, Audience: audience, UserClaim: "preferred_username",
		Now: func() time.Time { return time.Unix(w.now.Load(), 0) },
	})
	return w
}

func (w *world) advance(d time.Duration) { w.now.Add(int64(d.Seconds())) }

func (w *world) claims() map[string]any {
	return w.issuer.Claims("ada@example.test", audience, time.Hour)
}

func TestVerifyAcceptsTheIssuersToken(t *testing.T) {
	w := newWorld(t)
	claims, err := w.provider.Verify(context.Background(), w.issuer.Sign(w.claims()))
	if err != nil {
		t.Fatal(err)
	}
	if claims.User != "ada@example.test" || claims.Subject != "sub-ada@example.test" || time.Until(claims.Expires) < 50*time.Minute {
		t.Errorf("claims = %+v", claims)
	}
	multi := w.claims()
	multi["aud"] = []string{"something-else", audience}
	if _, err := w.provider.Verify(context.Background(), w.issuer.Sign(multi)); err != nil {
		t.Errorf("a token whose audiences include ours was refused: %v", err)
	}
}

func TestVerifyRefusesWhatIsNotOurs(t *testing.T) {
	w := newWorld(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	change := func(edit func(map[string]any)) string {
		claims := w.claims()
		edit(claims)
		return w.issuer.Sign(claims)
	}
	good := w.issuer.Sign(w.claims())
	parts := strings.Split(good, ".")
	forgedBody := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + w.issuer.URL + `","aud":"` + audience + `","exp":99999999999,"preferred_username":"eve@example.test"}`))
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	hmac := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"`+w.issuer.KeyID()+`"}`)) + "." + parts[1] + "." + parts[2]
	cases := map[string]string{
		"another issuer":          change(func(c map[string]any) { c["iss"] = "https://evil.example" }),
		"another audience":        change(func(c map[string]any) { c["aud"] = "another-app" }),
		"no audience":             change(func(c map[string]any) { delete(c, "aud") }),
		"expired":                 change(func(c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }),
		"no expiry":               change(func(c map[string]any) { delete(c, "exp") }),
		"not valid yet":           change(func(c map[string]any) { c["nbf"] = time.Now().Add(5 * time.Minute).Unix() }),
		"nbf that is no number":   change(func(c map[string]any) { c["nbf"] = "tomorrow" }),
		"nbf that is null":        change(func(c map[string]any) { c["nbf"] = nil }),
		"no user claim":           change(func(c map[string]any) { delete(c, "preferred_username") }),
		"signed by another key":   devauth.SignWith(other, w.issuer.KeyID(), w.claims()),
		"a key ID nobody lists":   devauth.SignWith(other, "unknown-key", w.claims()),
		"claims swapped":          parts[0] + "." + forgedBody + "." + parts[2],
		"alg none":                unsigned,
		"alg HS256":               hmac,
		"not a token":             "hello",
		"empty":                   "",
		"far too long":            strings.Repeat("a", 20_000),
		"signature not base64url": parts[0] + "." + parts[1] + ".***",
	}
	for name, token := range cases {
		if _, err := w.provider.Verify(context.Background(), token); !errors.Is(err, oidc.ErrInvalidToken) {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
	if _, err := w.provider.Verify(context.Background(), good); err != nil {
		t.Errorf("the good token stopped verifying: %v", err)
	}
}

func TestClockSkewIsOneMinute(t *testing.T) {
	w := newWorld(t)
	claims := w.claims()
	claims["exp"] = time.Now().Add(-30 * time.Second).Unix()
	if _, err := w.provider.Verify(context.Background(), w.issuer.Sign(claims)); err != nil {
		t.Errorf("30 s past expiry is inside the allowed skew: %v", err)
	}
}

func TestKeysAreCachedAndRefreshesAreLimited(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	good := w.issuer.Sign(w.claims())
	for range 5 {
		if _, err := w.provider.Verify(ctx, good); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.issuer.Count("keys"); got != 1 {
		t.Errorf("keys fetched %d times for 5 tokens, want once", got)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := devauth.SignWith(other, "made-up", w.claims())
	// The first fetch was moments ago, so forged key IDs cause none until the gap has passed, and then one.
	for range 20 {
		_, _ = w.provider.Verify(ctx, forged)
	}
	if got := w.issuer.Count("keys"); got != 1 {
		t.Errorf("keys fetched %d times after 20 tokens with an unknown key ID, want still once", got)
	}
	w.advance(31 * time.Second)
	for range 20 {
		_, _ = w.provider.Verify(ctx, forged)
	}
	if got := w.issuer.Count("keys"); got != 2 {
		t.Errorf("keys fetched %d times, want one more after the gap", got)
	}
	w.advance(6 * time.Minute)
	if _, err := w.provider.Verify(ctx, w.issuer.Sign(w.claimsAt())); err != nil {
		t.Fatal(err)
	}
	// The routine refresh runs in the background: the token above was verified with the keys already held.
	for deadline := time.Now().Add(5 * time.Second); w.issuer.Count("keys") != 3 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := w.issuer.Count("keys"); got != 3 {
		t.Errorf("keys fetched %d times, want a routine refresh after five minutes", got)
	}
}

// claimsAt are claims valid on the test clock, which may have moved away from the real one.
func (w *world) claimsAt() map[string]any {
	claims := w.claims()
	now := w.now.Load()
	claims["nbf"], claims["exp"] = now, now+3600
	return claims
}

func TestAnIssuerOutageIsTolerated(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if _, err := w.provider.Verify(ctx, w.issuer.Sign(w.claims())); err != nil {
		t.Fatal(err)
	}
	w.down.Store(true)
	w.advance(2 * time.Hour)
	if _, err := w.provider.Verify(ctx, w.issuer.Sign(w.claimsAt())); err != nil {
		t.Errorf("the last keys must keep verifying during an outage: %v", err)
	}
	if _, err := w.provider.Metadata(ctx); err != nil {
		t.Errorf("the last discovery document must keep being used during an outage: %v", err)
	}
	w.advance(5 * time.Hour)
	if _, err := w.provider.Verify(ctx, w.issuer.Sign(w.claimsAt())); !errors.Is(err, oidc.ErrUnavailable) {
		t.Errorf("after six hours without the issuer: err = %v, want ErrUnavailable", err)
	}
	w.down.Store(false)
	w.advance(time.Minute)
	if _, err := w.provider.Verify(ctx, w.issuer.Sign(w.claimsAt())); err != nil {
		t.Errorf("the issuer is back: %v", err)
	}
}

func TestNothingIsKnownWhileTheIssuerHasNeverAnswered(t *testing.T) {
	w := newWorld(t)
	w.down.Store(true)
	if _, ok := w.provider.Known(); ok {
		t.Error("Known reported a document before any was read")
	}
	if _, err := w.provider.Verify(context.Background(), w.issuer.Sign(w.claims())); !errors.Is(err, oidc.ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable (never ErrInvalidToken: the token may be good)", err)
	}
	if _, err := w.provider.Metadata(context.Background()); !errors.Is(err, oidc.ErrUnavailable) {
		t.Errorf("Metadata err = %v, want ErrUnavailable", err)
	}
	w.down.Store(false)
	if _, err := w.provider.Metadata(context.Background()); !errors.Is(err, oidc.ErrUnavailable) {
		t.Errorf("a failed read is not repeated within seconds: err = %v", err)
	}
	w.advance(6 * time.Second)
	metadata, err := w.provider.Metadata(context.Background())
	if err != nil || metadata.TokenEndpoint != w.issuer.URL+"/token" || metadata.AuthorizationEndpoint != w.issuer.URL+"/authorize" {
		t.Errorf("metadata = %+v, %v", metadata, err)
	}
	if known, ok := w.provider.Known(); !ok || known != metadata {
		t.Errorf("Known = %+v, %v", known, ok)
	}
}

func TestADiscoveryDocumentForAnotherIssuerIsRefused(t *testing.T) {
	for name, document := range map[string]string{
		"another issuer":      `{"issuer":"https://evil.example","authorization_endpoint":"https://evil.example/a","token_endpoint":"https://evil.example/t","jwks_uri":"https://evil.example/k"}`,
		"plain http endpoint": `{"issuer":"ISSUER","authorization_endpoint":"http://evil.example/a","token_endpoint":"ISSUER/t","jwks_uri":"ISSUER/k"}`,
		"no token endpoint":   `{"issuer":"ISSUER","authorization_endpoint":"ISSUER/a","jwks_uri":"ISSUER/k"}`,
		"javascript sign-out": `{"issuer":"ISSUER","authorization_endpoint":"ISSUER/a","token_endpoint":"ISSUER/t","jwks_uri":"ISSUER/k","end_session_endpoint":"javascript:alert(1)"}`,
	} {
		var address string
		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte(strings.ReplaceAll(document, "ISSUER", address)))
		}))
		address = server.URL
		provider := oidc.New(oidc.Options{Issuer: server.URL, Audience: audience, UserClaim: "sub"})
		if _, err := provider.Metadata(context.Background()); !errors.Is(err, oidc.ErrUnavailable) {
			t.Errorf("%s: err = %v, want the document refused", name, err)
		}
		server.Close()
	}
}

// TestAHangingIssuerHoldsNobodyUp: an issuer that accepts connections and never answers (a black hole, not a
// refusal) must not make verifications wait while the last keys are usable, however many arrive, and must not be
// asked again by each of them.
func TestAHangingIssuerHoldsNobodyUp(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if _, err := w.provider.Verify(ctx, w.issuer.Sign(w.claims())); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var hanging atomic.Int64
	hang := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hanging.Add(1)
		<-release
	})
	w.hang.Store(&hang)
	defer close(release)

	// Keys and discovery document both past their time: every verification would want fresh ones.
	w.advance(90 * time.Minute)
	good := w.issuer.Sign(w.claimsAt())
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := devauth.SignWith(other, w.issuer.KeyID(), w.claimsAt())
	started := time.Now()
	for range 50 {
		if _, err := w.provider.Verify(ctx, good); err != nil {
			t.Fatalf("a good token was not verified with the keys held: %v", err)
		}
		if _, err := w.provider.Verify(ctx, forged); !errors.Is(err, oidc.ErrInvalidToken) {
			t.Fatalf("a forged token with a known key ID: %v", err)
		}
		if _, err := w.provider.Metadata(ctx); err != nil {
			t.Fatalf("the discovery document held was not returned: %v", err)
		}
	}
	if waited := time.Since(started); waited > 2*time.Second {
		t.Errorf("150 calls took %v while the issuer hangs; none may wait for it", waited)
	}
	for deadline := time.Now().Add(2 * time.Second); hanging.Load() < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := hanging.Load(); got > 2 {
		t.Errorf("the hanging issuer was asked %d times, want once per document", got)
	}

	// A token naming a key nobody holds waits for the one fetch under way, but only as long as its own request.
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	unknown := devauth.SignWith(other, "made-up", w.claimsAt())
	started = time.Now()
	if _, err := w.provider.Verify(short, unknown); !errors.Is(err, oidc.ErrInvalidToken) {
		t.Errorf("an unknown key ID while the issuer hangs: %v", err)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Errorf("the request waited %v, past its own deadline", waited)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var followed atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		followed.Store(true)
		_, _ = rw.Write([]byte(`{"issuer":"x"}`))
	}))
	defer elsewhere.Close()
	issuer := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusFound))
	defer issuer.Close()
	provider := oidc.New(oidc.Options{Issuer: issuer.URL, Audience: audience, UserClaim: "sub"})
	if _, err := provider.Metadata(context.Background()); !errors.Is(err, oidc.ErrUnavailable) || followed.Load() {
		t.Errorf("err = %v, followed = %v; a redirect must be an error, not followed", err, followed.Load())
	}
}

// TestTheMeshIdentity: the identity claim is read only when configured, and an address the issuer says it has not
// verified identifies nobody, whichever claim holds it; the token itself stays valid.
func TestTheMeshIdentity(t *testing.T) {
	w := newWorld(t)
	if claims, err := w.provider.Verify(context.Background(), w.issuer.Sign(w.claims())); err != nil || claims.Identity != "" {
		t.Errorf("without an identity claim: %+v %v", claims, err)
	}
	provider := oidc.New(oidc.Options{Issuer: w.issuer.URL, Audience: audience, UserClaim: "preferred_username", IdentityClaim: "email"})
	cases := []struct {
		name     string
		extra    map[string]any
		identity string
	}{
		{"verified", map[string]any{"email": "Ada@Example.test", "email_verified": true}, "Ada@Example.test"},
		{"untrimmed", map[string]any{"email": " ada@example.test ", "email_verified": true}, " ada@example.test "},
		{"verified as a string", map[string]any{"email": "ada@example.test", "email_verified": "true"}, ""},
		{"nothing said about verification", map[string]any{"email": "ada@example.test"}, "ada@example.test"},
		{"not verified", map[string]any{"email": "ada@example.test", "email_verified": false}, ""},
		{"not verified, as a string", map[string]any{"email": "ada@example.test", "email_verified": "false"}, ""},
		{"verification unreadable", map[string]any{"email": "ada@example.test", "email_verified": 1}, ""},
		{"verification null", map[string]any{"email": "ada@example.test", "email_verified": nil}, ""},
		{"no email", map[string]any{}, ""},
		{"an email that is no string", map[string]any{"email": []string{"ada@example.test"}}, ""},
	}
	for _, c := range cases {
		claims := w.claims()
		for name, value := range c.extra {
			claims[name] = value
		}
		got, err := provider.Verify(context.Background(), w.issuer.Sign(claims))
		if err != nil || got.Identity != c.identity || got.User != "ada@example.test" {
			t.Errorf("%s: %+v %v; want identity %q", c.name, got, err, c.identity)
		}
	}
}

// TestEmailVerifiedIsReadOnlyAsABoolean: only the JSON boolean true verifies an address; the string "true", a number,
// false and no claim at all do not (the local CA refuses a user principal from an unverified address).
func TestEmailVerifiedIsReadOnlyAsABoolean(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		name  string
		value any
		want  bool
	}{
		{"true", true, true}, {"false", false, false}, {"the string true", "true", false}, {"one", 1, false},
		{"null", nil, false}, {"a list", []bool{true}, false}, {"absent", "absent", false},
	}
	for _, c := range cases {
		claims := w.claims()
		if c.value != "absent" {
			claims["email_verified"] = c.value
		}
		verified, err := w.provider.Verify(context.Background(), w.issuer.Sign(claims))
		if err != nil || verified.EmailVerified != c.want {
			t.Errorf("%s: %v %v, want %v", c.name, verified.EmailVerified, err, c.want)
		}
	}
}

// TestARequiredVerificationMustBeStated: with RequireEmailVerified, a token that says nothing about verification has
// no identity either; one that says true still has.
func TestARequiredVerificationMustBeStated(t *testing.T) {
	w := newWorld(t)
	provider := oidc.New(oidc.Options{Issuer: w.issuer.URL, Audience: audience, UserClaim: "preferred_username", IdentityClaim: "email", RequireEmailVerified: true})
	for _, c := range []struct {
		name     string
		extra    map[string]any
		identity string
	}{
		{"verified", map[string]any{"email": "ada@example.test", "email_verified": true}, "ada@example.test"},
		{"nothing said about verification", map[string]any{"email": "ada@example.test"}, ""},
		{"not verified", map[string]any{"email": "ada@example.test", "email_verified": false}, ""},
	} {
		claims := w.claims()
		for name, value := range c.extra {
			claims[name] = value
		}
		got, err := provider.Verify(context.Background(), w.issuer.Sign(claims))
		if err != nil || got.Identity != c.identity {
			t.Errorf("%s: %+v %v; want identity %q", c.name, got, err, c.identity)
		}
	}
}

// TestOnlyKeptClaimsAreMatched: Has answers for the claims named in KeepClaims only, a string claim by equality and an
// array of strings by membership; anything else never matches.
func TestOnlyKeptClaimsAreMatched(t *testing.T) {
	w := newWorld(t)
	provider := oidc.New(oidc.Options{Issuer: w.issuer.URL, Audience: audience, UserClaim: "preferred_username", KeepClaims: []string{"groups", "tier"},
		Now: func() time.Time { return time.Unix(w.now.Load(), 0) }})
	verify := func(extra map[string]any) oidc.Claims {
		claims := w.claims()
		for name, value := range extra {
			claims[name] = value
		}
		verified, err := provider.Verify(context.Background(), w.issuer.Sign(claims))
		if err != nil {
			t.Fatal(err)
		}
		return verified
	}
	member := verify(map[string]any{"groups": []string{"staff", "ssh-admins"}, "tier": "gold", "dept": "ops"})
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"groups", "ssh-admins", true}, {"groups", "staff", true}, {"groups", "ssh", false}, {"groups", "SSH-ADMINS", false},
		{"tier", "gold", true}, {"tier", "Gold", false}, {"tier", "", false},
		{"dept", "ops", false}, // not kept
	} {
		if member.Has(c.name, c.value) != c.want {
			t.Errorf("%s=%s: %v, want %v", c.name, c.value, !c.want, c.want)
		}
	}
	odd := verify(map[string]any{"groups": []any{"ssh-admins", 1}, "tier": true})
	if odd.Has("groups", "ssh-admins") || odd.Has("tier", "true") {
		t.Error("a mixed array or a boolean matched")
	}
	if verify(nil).Has("groups", "ssh-admins") {
		t.Error("a token without the claim matched")
	}
}
