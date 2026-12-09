package agentauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

func TestTheGatewaysHeadersAndClaimsAreChecked(t *testing.T) {
	w := newGatewayWorld(t, true, nil)
	agent := func(header, changes map[string]any) string {
		token, err := w.gateway.AgentToken("agents", "wimse://agent-1", map[string]any{"agent_id": "agent-1"},
			devauth.GatewayToken{Audience: testResource, Header: header, Changes: changes})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for name, token := range map[string]string{
		"typ JWT":        agent(map[string]any{"typ": "JWT"}, nil),
		"a crit header":  agent(map[string]any{"crit": []string{"exp"}, "exp": 1}, nil),
		"another issuer": agent(nil, map[string]any{"iss": "https://other.example.test"}),
	} {
		if _, err := w.authority.VerifyAgent(context.Background(), token); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	person, _ := w.gateway.PersonToken("ada-gw", "app-2", "corp", devauth.GatewayToken{Audience: testResource,
		Changes: map[string]any{"client_id": "app-2", "act": map[string]string{"sub": "app-2"}, "idjag": map[string]any{"identity_provider": "corp",
			"iss": "https://idp.example.test", "sub": "u-ada", "user": "ada-gw", "client_id": "app-1", "policy": "people"}}})
	if _, err := w.authority.VerifyPerson(context.Background(), person); err == nil {
		t.Error("a person's token whose idjag names another client was taken")
	}
	if _, err := w.authority.Exchange(context.Background(), agent(nil, nil), testResource, nil); err == nil {
		t.Error("gateway mode exchanged the gateway's own token")
	}
}

// keySetServer serves set (changeable) and counts the fetches; failing answers 500.
type keySetServer struct {
	*httptest.Server
	mu      sync.Mutex
	set     []byte
	fetches atomic.Int32
	failing atomic.Bool
}

func newKeySetServer(t *testing.T, set []byte) *keySetServer {
	t.Helper()
	k := &keySetServer{set: set}
	k.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		k.fetches.Add(1)
		if k.failing.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		_, _ = w.Write(k.set)
	}))
	t.Cleanup(k.Close)
	return k
}

func TestAKeyWithAnotherAlgorithmThanItsTokenIsRefused(t *testing.T) {
	stand, _ := devauth.NewGateway("https://gateway.example.test", true)
	var set map[string][]map[string]any
	_ = json.Unmarshal(stand.JWKS(), &set)
	set["keys"][0]["alg"] = "ES256"
	raw, _ := json.Marshal(set)
	server := newKeySetServer(t, raw)
	g := &gateway{issuer: stand.Issuer, audiences: []string{testResource}, logger: slog.Default(), now: time.Now,
		keys: newGatewayKeys(server.URL, server.Client(), time.Now, slog.Default(), nil)}
	token, _ := stand.AgentToken("agents", "a", nil, devauth.GatewayToken{Audience: testResource})
	if _, err := g.verified(context.Background(), token); err == nil {
		t.Error("an EdDSA token was taken under a key labelled ES256")
	}
}

func TestOnlyPublicES256AndEdDSAKeysAreHeld(t *testing.T) {
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: private, KeyID: "private", Algorithm: "ES256"},
		{Key: &rsaKey.PublicKey, KeyID: "rsa", Algorithm: "RS256"},
		{Key: &private.PublicKey, KeyID: "public", Algorithm: "ES256"},
	}})
	server := newKeySetServer(t, set)
	keys := newGatewayKeys(server.URL, server.Client(), time.Now, slog.Default(), nil)
	for kid, want := range map[string]bool{"public": true, "private": false, "rsa": false} {
		if _, err := keys.key(context.Background(), kid); (err == nil) != want {
			t.Errorf("%s: %v", kid, err)
		}
	}
}

// clock is a test's time.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(by time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(by)
	c.mu.Unlock()
}

func TestTheGatewaysKeysAreFetchedSoOftenAndNeverUsedStale(t *testing.T) {
	gateway, _ := devauth.NewGateway("https://gateway.example.test", true)
	server := newKeySetServer(t, gateway.JWKS())
	c := &clock{now: time.Now()}
	keys := newGatewayKeys(server.URL, server.Client(), c.Now, slog.Default(), nil)
	kid := gateway.KeyID()
	use := func(name, id string, wantErr error, fetches int32) {
		t.Helper()
		_, err := keys.key(context.Background(), id)
		if (wantErr == nil) != (err == nil) || (wantErr != nil && !errors.Is(err, wantErr)) || server.fetches.Load() != fetches {
			t.Errorf("%s: %v, %d fetches", name, err, server.fetches.Load())
		}
	}
	use("the first token", kid, nil, 1)
	use("an unknown key at once", "other", ErrNotAnAccessToken, 1)
	c.advance(gatewayRefreshEvery + time.Second)
	use("an unknown key after the refresh interval", "other", ErrNotAnAccessToken, 2)
	server.failing.Store(true)
	c.advance(gatewayKeyMaxAge)
	use("old keys, and the gateway down", kid, ErrKeysUnavailable, 3)
	use("within the backoff: no fetch, and still not the stale key", kid, ErrKeysUnavailable, 3)
	c.advance(gatewayFailureBackoff + time.Second)
	server.failing.Store(false)
	use("after the backoff, the gateway back", kid, nil, 4)
}

func TestTheLoginKeyClashesByItsPublicKeyAndIsCheckedAtEverySigning(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGatewayWithKey(server.URL, key)
	gateway.SetKeyID("another-kid")
	server.Config.Handler = gateway.Handler()
	w := startGatewayWorld(t, gateway, server, func(cfg *config.WAGGateway) {
		cfg.LoginKey = config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}
	})
	w.authority.gateway.keys.prefetch()
	if w.authority.Ready() {
		t.Error("the login key under another key ID did not clash")
	}
	// At signing: a key that came into the set held since is seen before anything is signed.
	own, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fine := newGatewayWorld(t, true, func(cfg *config.WAGGateway) {
		cfg.LoginKey = config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(own)}
	})
	fine.authority.gateway.keys.prefetch()
	fine.authority.gateway.keys.mu.Lock()
	fine.authority.gateway.keys.keys["late"] = jose.JSONWebKey{Key: &own.PublicKey, KeyID: "late", Algorithm: "ES256"}
	fine.authority.gateway.keys.mu.Unlock()
	if _, err := fine.authority.IssuerToken(context.Background(), Agent{Name: "deploy"}, "aud"); err == nil {
		t.Error("a login token was signed with a key the gateway holds")
	}
}

func TestTheGatewaysKeysFollowNoRedirect(t *testing.T) {
	gateway, _ := devauth.NewGateway("https://gateway.example.test", true)
	target := newKeySetServer(t, gateway.JWKS())
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL, http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	logs := &bytes.Buffer{}
	keys := newGatewayKeys(redirecting.URL, redirecting.Client(), time.Now, slog.New(slog.NewTextHandler(logs, nil)), nil)
	if _, err := keys.key(context.Background(), gateway.KeyID()); !errors.Is(err, ErrKeysUnavailable) || target.fetches.Load() != 0 {
		t.Errorf("a redirect: %v, %d fetches of the target", err, target.fetches.Load())
	}
}
