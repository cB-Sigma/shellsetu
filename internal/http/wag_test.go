package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs/kms"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	// testTokensPerMinute is the token requests a test relay takes from one network in a minute.
	testTokensPerMinute = 20
	testRelayIssuer     = "https://relay.example.test"
	testResource        = "https://relay.example.test/mcp"
	testWIP             = "https://wip.example.test"
)

// syncBuffer is a log buffer the server's goroutines may write to while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// wagWorld is a relay with WAG on, a stand-in issuer it trusts, and its log.
type wagWorld struct {
	issuer *devauth.WAGIssuer
	server *httptest.Server
	logs   *syncBuffer
}

// wagSettings is config.WAG for one registration of issuer (tenant-1, workspace wrkspc_1, testResource), signed with
// a key in memory unless signingKey says otherwise.
func wagSettings(t *testing.T, issuer *devauth.WAGIssuer, signingKey config.RelaySigningKey) *config.WAG {
	t.Helper()
	registration, _ := json.Marshal(map[string]any{
		"id": "agents", "issuer": testWIP, "jwks": issuer.JWKS(),
		"tenant": map[string]string{"claim": "tenant", "value": "tenant-1"},
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{testResource},
			"scopes": []string{"ssh"}},
	})
	if signingKey.Source == "" {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		signingKey = config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)}
	}
	return &config.WAG{Issuer: testRelayIssuer, TokenEndpoint: testRelayIssuer + config.WAGTokenPath, TokenLifetime: 5 * time.Minute, TokenRequestsPerMinute: testTokensPerMinute,
		Registrations: []json.RawMessage{registration}, RegistrationNames: []string{"agents"}, SigningKey: signingKey, RelayResources: []string{testResource},
		Agents: []config.WAGAgent{{Name: "deploy", Registration: "agents", AgentID: "agent-1", Principal: "agent-deploy", Targets: []string{"web-*"}}}}
}

func newWAGWorld(t *testing.T) *wagWorld {
	t.Helper()
	issuer, err := devauth.NewWAGIssuer(testWIP, testRelayIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return startWAGWorld(t, issuer, wagSettings(t, issuer, config.RelaySigningKey{}), nil)
}

func startWAGWorld(t *testing.T, issuer *devauth.WAGIssuer, settings *config.WAG, backend kms.Backend) *wagWorld {
	t.Helper()
	logs := &syncBuffer{}
	authority, err := agentauth.New(settings, agentauth.Options{Logger: newLogger(logs), KeyBackend: backend})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	authority.Start(ctx)
	server := httptest.NewServer(NewRouter(Deps{Logger: newLogger(logs), WAG: authority}))
	t.Cleanup(server.Close)
	return &wagWorld{issuer: issuer, server: server, logs: logs}
}

// exchange posts form to the token endpoint and answers the status and the decoded body.
func (w *wagWorld) exchange(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	response, err := http.PostForm(w.server.URL+config.WAGTokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&body)
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", response.Header.Get("Cache-Control"))
	}
	return response.StatusCode, body
}

// wagForm is a well-formed token request for assertion.
func wagForm(assertion string) url.Values {
	return url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}, "assertion": {assertion}, "resource": {testResource}}
}

// getJSON fetches path and decodes it.
func (w *wagWorld) getJSON(t *testing.T, path string) (int, map[string]any) {
	t.Helper()
	response, err := http.Get(w.server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&body)
	return response.StatusCode, body
}

func TestAGrantIsExchangedForAnAccessToken(t *testing.T) {
	w := newWAGWorld(t)
	assertion := w.issuer.Mint(devauth.Grant{Claims: map[string]any{"scope": "ssh"}})
	status, body := w.exchange(t, wagForm(assertion))
	if status != http.StatusOK || body["token_type"] != "Bearer" || body["expires_in"] != float64(300) || body["scope"] != "ssh" || body["refresh_token"] != nil {
		t.Fatalf("%d %v", status, body)
	}
	token, _ := body["access_token"].(string)
	header, claims := verifiedToken(t, w, token)
	if header["typ"] != "at+jwt" || header["alg"] != "ES256" {
		t.Errorf("header %v", header)
	}
	checkAccessClaims(t, claims)
	logged := w.logs.String()
	if !strings.Contains(logged, `msg="WAG accepted"`) || !strings.Contains(logged, "agent_id=agent-1") || strings.Contains(logged, assertion) || strings.Contains(logged, token) {
		t.Errorf("log: %s", logged)
	}
}

// checkAccessClaims checks what an access token for the default grant says.
func checkAccessClaims(t *testing.T, claims map[string]any) {
	t.Helper()
	wag, _ := claims["wag"].(map[string]any)
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	if claims["iss"] != testRelayIssuer || claims["aud"] != testResource || claims["client_id"] != "agents" || claims["scope"] != "ssh" ||
		claims["sub"] != "wag:deploy" || claims["agent"] != "deploy" || exp-iat != 300 || claims["jti"] == "" {
		t.Errorf("claims %v", claims)
	}
	if wag["registration"] != "agents" || wag["tenant"] != "tenant-1" || wag["workspace"] != "wrkspc_1" || wag["agent_id"] != "agent-1" ||
		wag["platform"] != "managed_agents" || wag["nickname"] != nil {
		t.Errorf("wag claims %v", wag)
	}
}

// verifiedToken checks token's ES256 signature against the relay's key set and answers its header and claims.
func verifiedToken(t *testing.T, w *wagWorld, token string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	header, claims := decodedPart(t, parts[0]), decodedPart(t, parts[1])
	key, kid := relayKey(t, w)
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if header["kid"] != kid || len(signature) != 64 || !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatalf("the access token does not verify with the key set (kid %v, want %s)", header["kid"], kid)
	}
	return header, claims
}

func decodedPart(t *testing.T, part string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(part)
	decoded := map[string]any{}
	if err != nil || json.Unmarshal(raw, &decoded) != nil {
		t.Fatalf("part %q", part)
	}
	return decoded
}

// relayKey is the one key of the relay's key set.
func relayKey(t *testing.T, w *wagWorld) (*ecdsa.PublicKey, string) {
	t.Helper()
	status, body := w.getJSON(t, agentauth.JWKSPath)
	keys, _ := body["keys"].([]any)
	if status != http.StatusOK || len(keys) != 1 {
		t.Fatalf("key set %d %v", status, body)
	}
	jwk := keys[0].(map[string]any)
	x, _ := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	y, _ := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk["alg"] != "ES256" || jwk["d"] != nil {
		t.Fatalf("jwk %v", jwk)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, jwk["kid"].(string)
}

func TestGrantsThatMustBeRefused(t *testing.T) {
	w := newWAGWorld(t)
	past := func() time.Time { return time.Now().Add(-10 * time.Minute) }
	cases := map[string]devauth.Grant{
		"wrong typ":           {Header: map[string]any{"typ": "JWT"}},
		"no typ":              {Header: map[string]any{"typ": nil}},
		"alg none":            {Alg: "none"},
		"HMAC with the key":   {Alg: "HS256"},
		"unknown kid":         {Header: map[string]any{"kid": "other"}},
		"unknown issuer":      {Claims: map[string]any{"iss": "https://elsewhere.example.test"}},
		"another tenant":      {Claims: map[string]any{"tenant": "tenant-2"}},
		"no tenant":           {Claims: map[string]any{"tenant": nil}},
		"another workspace":   {Claims: map[string]any{"workspace": "wrkspc_2"}},
		"another audience":    {Claims: map[string]any{"aud": []string{"https://other.example.test"}}},
		"too long a lifetime": {Lifetime: 10 * time.Minute},
		"no jti":              {Claims: map[string]any{"jti": nil}},
	}
	for name, grant := range cases {
		checkRefused(t, w, name, wagForm(w.issuer.Mint(grant)), http.StatusBadRequest, "invalid_grant")
	}
	w.issuer.Now = past
	checkRefused(t, w, "expired", wagForm(w.issuer.Mint(devauth.Grant{})), http.StatusBadRequest, "invalid_grant")
	w.issuer.Now = nil
	checkRefusalsAreLogged(t, w)
}

// checkRefused posts form and expects status and the OAuth error code.
func checkRefused(t *testing.T, w *wagWorld, name string, form url.Values, status int, code string) {
	t.Helper()
	got, body := w.exchange(t, form)
	if got != status || body["error"] != code || body["access_token"] != nil {
		t.Errorf("%s: %d %v, want %d %s", name, got, body, status, code)
	}
}

// checkRefusalsAreLogged: each refusal is logged with its reason, never the grant.
func checkRefusalsAreLogged(t *testing.T, w *wagWorld) {
	t.Helper()
	logged := w.logs.String()
	for _, reason := range []string{"typ_invalid", "alg_not_allowed", "issuer_unknown", "tenant_unknown", "expired"} {
		if !strings.Contains(logged, "reason="+reason) {
			t.Errorf("no refusal logged with reason %s: %s", reason, logged)
		}
	}
	if strings.Contains(logged, "eyJ") {
		t.Errorf("a JWT was logged: %s", logged)
	}
}

func TestAGrantIsUsedOnce(t *testing.T) {
	w := newWAGWorld(t)
	assertion := w.issuer.Mint(devauth.Grant{})
	if status, body := w.exchange(t, wagForm(assertion)); status != http.StatusOK {
		t.Fatalf("first use: %d %v", status, body)
	}
	checkRefused(t, w, "second use", wagForm(assertion), http.StatusBadRequest, "invalid_grant")
	if !strings.Contains(w.logs.String(), "reason=replay") {
		t.Errorf("log: %s", w.logs.String())
	}
}

func TestTheResourceIsRequiredAndChecked(t *testing.T) {
	w := newWAGWorld(t)
	form := wagForm(w.issuer.Mint(devauth.Grant{}))
	form.Del("resource")
	checkRefused(t, w, "no resource", form, http.StatusBadRequest, "invalid_target")
	form = wagForm(w.issuer.Mint(devauth.Grant{}))
	form.Set("resource", "https://relay.example.test/other")
	checkRefused(t, w, "another resource", form, http.StatusBadRequest, "invalid_target")
	form = wagForm(w.issuer.Mint(devauth.Grant{}))
	form.Set("scope", "admin")
	checkRefused(t, w, "a scope the policy does not grant", form, http.StatusBadRequest, "invalid_scope")
}

func TestMalformedTokenRequests(t *testing.T) {
	w := newWAGWorld(t)
	good := w.issuer.Mint(devauth.Grant{})
	form := wagForm(good)
	form.Set("grant_type", "client_credentials")
	checkRefused(t, w, "another grant type", form, http.StatusBadRequest, "unsupported_grant_type")
	form = wagForm(good)
	form.Del("assertion")
	checkRefused(t, w, "no assertion", form, http.StatusBadRequest, "invalid_request")
	form = wagForm(strings.Repeat("a", 17<<10))
	checkRefused(t, w, "an oversized assertion", form, http.StatusBadRequest, "invalid_request")
	form = wagForm(good)
	form.Add("scope", "ssh")
	form.Add("scope", "ssh")
	checkRefused(t, w, "a repeated parameter", form, http.StatusBadRequest, "invalid_request")
	form = wagForm(good)
	form.Add("resource", testResource)
	checkRefused(t, w, "a repeated resource", form, http.StatusBadRequest, "invalid_target")
	form = wagForm(good)
	form.Del("grant_type")
	checkRefused(t, w, "no grant type", form, http.StatusBadRequest, "invalid_request")
	form.Set("grant_type", "")
	checkRefused(t, w, "an empty grant type", form, http.StatusBadRequest, "invalid_request")
	checkNotAForm(t, w, good)
	if logged := w.logs.String(); !strings.Contains(logged, "reason=request_invalid") || strings.Contains(logged, good) {
		t.Errorf("malformed requests are not logged, or the grant is: %s", logged)
	}
}

func TestTheResourceMustBeAnHTTPSURI(t *testing.T) {
	w := newWAGWorld(t)
	for _, resource := range []string{"http://relay.example.test/mcp", "relay.example.test/mcp", "/mcp", "https://relay.example.test/mcp#x",
		"https://user@relay.example.test/mcp", "urn:example:mcp"} {
		form := wagForm(w.issuer.Mint(devauth.Grant{}))
		form.Set("resource", resource)
		checkRefused(t, w, resource, form, http.StatusBadRequest, "invalid_target")
	}
}

func TestAWAGRefusalsStatusFollowsItsCode(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{errors.New("unexpected"), http.StatusInternalServerError, "server_error"},
		{&wag.Error{Code: wag.CodeServerError, Reason: wag.ReasonInternal}, http.StatusInternalServerError, "server_error"},
		{&wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: wag.ReasonKeysUnavailable}, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{&wag.Error{Code: wag.CodeTemporarilyUnavailable, Reason: agentauth.ReasonClientAuthBusy, HTTPStatus: http.StatusServiceUnavailable},
			http.StatusServiceUnavailable, "temporarily_unavailable"},
		{&wag.Error{Code: "invalid_grant", Reason: wag.ReasonExpired}, http.StatusBadRequest, "invalid_grant"},
	} {
		recorder := httptest.NewRecorder()
		writeWAGRefusal(recorder, c.err, "")
		body := map[string]any{}
		_ = json.Unmarshal(recorder.Body.Bytes(), &body)
		if recorder.Code != c.status || body["error"] != c.code {
			t.Errorf("%v: %d %v, want %d %s", c.err, recorder.Code, body, c.status, c.code)
		}
		// A 503 says to try again in a second; nothing else carries Retry-After.
		if retry := recorder.Header().Get("Retry-After"); (c.status == http.StatusServiceUnavailable) != (retry == "1") {
			t.Errorf("%v: Retry-After %q", c.err, retry)
		}
	}
}

func TestOneIPv6NetworkSharesItsTokenLimit(t *testing.T) {
	if limitKey("2001:db8:1:2::1") != limitKey("2001:db8:1:2:ffff::9") || limitKey("2001:db8:1:2::1") == limitKey("2001:db8:1:3::1") {
		t.Fatal("IPv6 addresses are not counted per /64")
	}
	if limitKey("192.0.2.1") == limitKey("192.0.2.2") || limitKey("::ffff:192.0.2.1") != limitKey("192.0.2.1") {
		t.Fatal("IPv4 addresses are not counted one by one")
	}
	limiter := tokenLimiter{per: 2}
	now := time.Now()
	if !limiter.allow(limitKey("2001:db8::1"), now) || !limiter.allow(limitKey("2001:db8::2"), now) || limiter.allow(limitKey("2001:db8::3"), now) {
		t.Error("two addresses of one /64 do not share a bucket")
	}
	if !limiter.allow(limitKey("2001:db8:0:1::1"), now) {
		t.Error("another /64 is refused")
	}
}

func TestANewNetworkIsNeverRefusedForRoom(t *testing.T) {
	limiter := tokenLimiter{per: 1}
	now := time.Now()
	for i := 0; i < maxTokenNetworks; i++ {
		limiter.allow(fmt.Sprintf("2001:db8:%x::/64", i), now)
	}
	if !limiter.allow("192.0.2.1", now) || limiter.order.Len() > maxTokenNetworks || len(limiter.entries) != limiter.order.Len() {
		t.Errorf("a newcomer was refused when the limiter was full (%d networks)", limiter.order.Len())
	}
}

func TestAFullLimiterForgetsTheLeastRecentlyUsedNetwork(t *testing.T) {
	limiter := tokenLimiter{per: 1}
	now := time.Now()
	key := func(i int) string { return fmt.Sprintf("2001:db8:%x::/64", i) }
	for i := 0; i < maxTokenNetworks; i++ {
		limiter.allow(key(i), now)
	}
	// The first network asks again (refused: its minute is used up), so the second is now the least recently used.
	if limiter.allow(key(0), now) {
		t.Fatal("the first network got a second request in its minute")
	}
	if !limiter.allow("192.0.2.1", now) {
		t.Fatal("a newcomer was refused")
	}
	if _, kept := limiter.entries[key(0)]; !kept {
		t.Error("the most recently used network was forgotten")
	}
	if _, kept := limiter.entries[key(1)]; kept {
		t.Error("the least recently used network was kept")
	}
	if limiter.allow(key(0), now) {
		t.Error("the kept network's count was lost")
	}
}

func TestTheTokenLimitSlides(t *testing.T) {
	limiter := tokenLimiter{per: 4}
	start := time.Now()
	for i := 0; i < 4; i++ {
		if !limiter.allow("192.0.2.1", start) {
			t.Fatalf("request %d refused", i)
		}
	}
	checks := []struct {
		after time.Duration
		ok    bool
	}{
		{30 * time.Second, false}, // still this minute: 4 counted
		{61 * time.Second, true},  // the last minute's 4, 59/60 still covered: 3.93, room for 1
		{90 * time.Second, true},  // half of the last minute's 4, plus the 1: 3, room for 1 more
		{90 * time.Second, false}, // 2 + 2
		{3 * time.Minute, true},   // everything forgotten
	}
	for i, check := range checks {
		if got := limiter.allow("192.0.2.1", start.Add(check.after)); got != check.ok {
			t.Errorf("check %d at +%s: %v, want %v", i, check.after, got, check.ok)
		}
	}
}

// BenchmarkAFullLimiterAdmitsNewcomers measures a newcomer's cost once the limiter is full: constant, whatever
// maxTokenNetworks is (go test -run x -bench FullLimiter ./internal/http/).
func BenchmarkAFullLimiterAdmitsNewcomers(b *testing.B) {
	limiter := tokenLimiter{per: 120}
	now := time.Now()
	for i := 0; i < maxTokenNetworks; i++ {
		limiter.allow(fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), now)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		limiter.allow(fmt.Sprintf("2001:db8:%x::/64", i), now)
	}
}

// checkNotAForm: a JSON body, or a query string, is not a token request.
func checkNotAForm(t *testing.T, w *wagWorld, assertion string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"grant_type": agentauth.GrantTypeJWTBearer, "assertion": assertion, "resource": testResource})
	response, err := http.Post(w.server.URL+config.WAGTokenPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("JSON body: %d", response.StatusCode)
	}
	query := wagForm(assertion).Encode()
	response, err = http.Post(w.server.URL+config.WAGTokenPath+"?"+query, "application/x-www-form-urlencoded", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("grant in the query string: %d", response.StatusCode)
	}
}

func TestTokenRequestsAreRateLimited(t *testing.T) {
	w := newWAGWorld(t)
	form := url.Values{"grant_type": {"nothing"}}
	for i := 0; i < testTokensPerMinute; i++ {
		if status, _ := w.exchange(t, form); status != http.StatusBadRequest {
			t.Fatalf("request %d: %d", i, status)
		}
	}
	checkRefused(t, w, "over the limit", form, http.StatusTooManyRequests, "temporarily_unavailable")
}

func TestTheMetadataAdvertisesTheWAGProfile(t *testing.T) {
	w := newWAGWorld(t)
	status, body := w.getJSON(t, agentauth.MetadataPath)
	if types, ok := body["response_types_supported"].([]any); !ok || len(types) != 0 {
		t.Errorf("response_types_supported = %v", body["response_types_supported"])
	}
	if status != http.StatusOK || body["issuer"] != testRelayIssuer || body["token_endpoint"] != testRelayIssuer+config.WAGTokenPath ||
		body["jwks_uri"] != testRelayIssuer+agentauth.JWKSPath {
		t.Fatalf("%d %v", status, body)
	}
	for field, want := range map[string]string{"grant_types_supported": agentauth.GrantTypeJWTBearer,
		"authorization_grant_profiles_supported": agentauth.GrantProfileWAG, "token_endpoint_auth_methods_supported": "none"} {
		if values, _ := body[field].([]any); len(values) != 1 || values[0] != want {
			t.Errorf("%s = %v", field, body[field])
		}
	}
}

func TestWithoutWAGItsRoutesDoNotExist(t *testing.T) {
	server := httptest.NewServer(NewRouter(Deps{}))
	defer server.Close()
	response, err := http.PostForm(server.URL+config.WAGTokenPath, url.Values{"grant_type": {agentauth.GrantTypeJWTBearer}})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Errorf("token endpoint: %d", response.StatusCode)
	}
	for _, path := range []string{agentauth.MetadataPath, agentauth.JWKSPath} {
		response, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body := new(bytes.Buffer)
		_, _ = body.ReadFrom(response.Body)
		response.Body.Close()
		if response.StatusCode == http.StatusOK && (strings.Contains(body.String(), "token_endpoint") || strings.Contains(body.String(), `"keys"`)) {
			t.Errorf("%s answers without WAG: %d %s", path, response.StatusCode, body)
		}
	}
}

func TestWithoutWAGTheWellKnownPathsReachTheWebAppAsBefore(t *testing.T) {
	web := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>app</title>")}}
	router := NewRouter(Deps{Web: web})
	for _, path := range []string{agentauth.MetadataPath, agentauth.JWKSPath} {
		routed, direct := httptest.NewRecorder(), httptest.NewRecorder()
		router.ServeHTTP(routed, httptest.NewRequest(http.MethodGet, path, nil))
		spa(web).ServeHTTP(direct, httptest.NewRequest(http.MethodGet, path, nil))
		if routed.Code != direct.Code || routed.Body.String() != direct.Body.String() {
			t.Errorf("%s: %d %q through the router, %d %q from the web app", path, routed.Code, routed.Body, direct.Code, direct.Body)
		}
	}
}

// fakeKeyService is a P-256 key in a stand-in key service whose public key can be withheld.
type fakeKeyService struct {
	key      *ecdsa.PrivateKey
	ready    chan struct{}
	failSign bool
}

func (f *fakeKeyService) Name() string      { return config.KeySourceAWS }
func (f *fakeKeyService) Reference() string { return "arn:aws:kms:eu-west-1:123456789012:key/test" }

func (f *fakeKeyService) PublicKey(context.Context) (kms.Key, error) {
	select {
	case <-f.ready:
		return kms.Key{Public: &f.key.PublicKey, Scheme: kms.SchemeECDSAP256}, nil
	default:
		return kms.Key{}, errors.New("the key service does not answer")
	}
}

func (f *fakeKeyService) Sign(_ context.Context, _ kms.Scheme, digest []byte) ([]byte, error) {
	if f.failSign {
		return nil, errors.New("the key service refused to sign")
	}
	return ecdsa.SignASN1(rand.Reader, f.key, digest)
}

func TestAGrantUsedForATokenThatCouldNotBeSignedSaysToGetANewOne(t *testing.T) {
	issuer, _ := devauth.NewWAGIssuer(testWIP, testRelayIssuer)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	service := &fakeKeyService{key: key, ready: make(chan struct{}), failSign: true}
	close(service.ready)
	w := startWAGWorld(t, issuer, wagSettings(t, issuer, config.RelaySigningKey{Source: config.KeySourceAWS, Ref: service.Reference()}), service)
	deadline := time.Now().Add(5 * time.Second)
	for status := 0; status != http.StatusOK && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		status, _ = w.getJSON(t, agentauth.JWKSPath)
	}
	status, body := w.exchange(t, wagForm(issuer.Mint(devauth.Grant{})))
	if status != http.StatusServiceUnavailable || body["error"] != "temporarily_unavailable" || !strings.Contains(body["error_description"].(string), "present a new one") {
		t.Errorf("%d %v", status, body)
	}
}

func TestTheTokensTenantIsThePinnedOne(t *testing.T) {
	issuer, _ := devauth.NewWAGIssuer(testWIP, testRelayIssuer)
	settings := wagSettings(t, issuer, config.RelaySigningKey{})
	var registration map[string]any
	_ = json.Unmarshal(settings.Registrations[0], &registration)
	delete(registration, "tenant")
	settings.Registrations[0], _ = json.Marshal(registration)
	w := startWAGWorld(t, issuer, settings, nil)
	status, body := w.exchange(t, wagForm(issuer.Mint(devauth.Grant{Claims: map[string]any{"tenant": "chosen-by-the-agent"}})))
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	_, claims := verifiedToken(t, w, body["access_token"].(string))
	if wag, _ := claims["wag"].(map[string]any); wag["tenant"] != "" {
		t.Errorf("an unpinned tenant claim reached the token: %v", wag)
	}
}

func TestAKeyServiceKeyIsWaitedFor(t *testing.T) {
	issuer, _ := devauth.NewWAGIssuer(testWIP, testRelayIssuer)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	service := &fakeKeyService{key: key, ready: make(chan struct{})}
	settings := wagSettings(t, issuer, config.RelaySigningKey{Source: config.KeySourceAWS, Ref: service.Reference()})
	w := startWAGWorld(t, issuer, settings, service)
	checkRefused(t, w, "before the key is read", wagForm(issuer.Mint(devauth.Grant{})), http.StatusServiceUnavailable, "temporarily_unavailable")
	if status, _ := w.getJSON(t, agentauth.JWKSPath); status != http.StatusServiceUnavailable {
		t.Errorf("key set before the key is read: %d", status)
	}
	if response, err := http.Get(w.server.URL + agentauth.JWKSPath); err != nil || response.Header.Get("Retry-After") != "1" {
		t.Errorf("key set before the key is read: Retry-After %v", err)
	} else {
		response.Body.Close()
	}
	close(service.ready)
	// The signer retries every 30 s; a second relay start reads it at once.
	w = startWAGWorld(t, issuer, settings, service)
	deadline := time.Now().Add(5 * time.Second)
	for status := 0; status != http.StatusOK && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		status, _ = w.getJSON(t, agentauth.JWKSPath)
	}
	status, body := w.exchange(t, wagForm(issuer.Mint(devauth.Grant{})))
	if status != http.StatusOK {
		t.Fatalf("after the key is read: %d %v", status, body)
	}
	verifiedToken(t, w, body["access_token"].(string))
}
