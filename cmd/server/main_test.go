package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/web"
)

// syncBuffer is a bytes.Buffer safe to write from the server's goroutines while the test reads it.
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

// TestStartsWithoutEnvironment starts the service the way a brand-new deployment does, with no settings at all (only
// PORT=0 for a free port), and checks /health and the web app answer, the service stays up, and it shuts down cleanly. A new application is deployed before anyone sets its environment, so this must hold.
func TestStartsWithoutEnvironment(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	environ := []string{"PORT=0"}
	logs := &syncBuffer{}
	addr := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, environ, logs, func(a net.Addr) { addr <- a }) }()

	var base string
	select {
	case a := <-addr:
		base = fmt.Sprintf("http://127.0.0.1:%d", a.(*net.TCPAddr).Port)
	case err := <-done:
		t.Fatalf("run exited while starting: %v\n%s", err, logs)
	case <-time.After(30 * time.Second):
		t.Fatalf("not listening within 30s\n%s", logs)
	}

	expect := func(path string, status int) {
		t.Helper()
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v\n%s", path, err, logs)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("GET %s = %d, want %d\n%s", path, resp.StatusCode, status, logs)
		}
	}
	// The web app answers 200 once built (CI and the Docker build run `npm run build` first), 503 before.
	webStatus := http.StatusServiceUnavailable
	if _, err := fs.Stat(web.Dist(), "index.html"); err == nil {
		webStatus = http.StatusOK
	}
	checkHealth := func() {
		t.Helper()
		expect("/health", http.StatusOK)
		expect("/", webStatus)
		expect("/about", webStatus)
		expect("/__import_meta_env__.js", http.StatusOK)
	}
	checkHealth()

	select {
	case err := <-done:
		t.Fatalf("run exited after starting: %v\n%s", err, logs)
	case <-time.After(2 * time.Second):
	}
	checkHealth()

	output := logs.String()
	if want := "SSH_TARGETS is not set"; !strings.Contains(output, want) {
		t.Errorf("logs don't warn %q\n%s", want, output)
	}
	if got := strings.Count(output, "PUBLIC_HOST is not set"); got != 1 {
		t.Errorf("logs warn about PUBLIC_HOST %d times, want once\n%s", got, output)
	}
	if strings.Contains(output, `"level":"ERROR"`) || strings.Contains(output, "panic") {
		t.Errorf("logs contain errors\n%s", output)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not shut down within 15s")
	}
}

// start runs the service with environ and returns its address, its log, and a function that stops it.
func start(t *testing.T, environ []string) (string, *syncBuffer, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	addr := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, environ, logs, func(a net.Addr) { addr <- a }) }()
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("shutdown: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("did not shut down within 15s")
		}
	}
	select {
	case a := <-addr:
		return fmt.Sprintf("http://127.0.0.1:%d", a.(*net.TCPAddr).Port), logs, stop
	case err := <-done:
		t.Fatalf("run exited while starting: %v\n%s", err, logs)
	case <-time.After(30 * time.Second):
		t.Fatalf("not listening within 30s\n%s", logs)
	}
	return "", nil, nil
}

func body(t *testing.T, response *http.Response, err error) (int, string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(text)
}

// TestHalfSetSignInStartsAndFailsClosed: a sign-in configured incompletely must not stop the process (a deployment
// gets its settings one at a time) and must not fall back to the trial's open relay either.
func TestHalfSetSignInStartsAndFailsClosed(t *testing.T) {
	const credential = "do-not-print-this-credential"
	base, logs, stop := start(t, []string{
		"PORT=0", "SSH_TARGETS=box=10.0.0.1", "OIDC_CLIENT_ID=page", "ACCESS_API_URL=https://access.example", "ACCESS_API_CLIENT_SECRET=" + credential,
	})
	defer stop()

	get := func(path string) (int, string) {
		t.Helper()
		response, err := http.Get(base + path)
		return body(t, response, err)
	}
	if status, _ := get("/health"); status != http.StatusOK {
		t.Errorf("/health = %d: the process must keep serving", status)
	}
	if status, text := get("/api/v1/config"); status != http.StatusOK || !strings.Contains(text, `"state":"misconfigured"`) {
		t.Errorf("/api/v1/config = %d %s", status, text)
	}
	for _, path := range []string{"/api/v1/targets", "/api/v1/relay?target=box"} {
		if status, text := get(path); status != http.StatusServiceUnavailable || !strings.Contains(text, "misconfigured") {
			t.Errorf("%s = %d %s; want 503: no session while the settings are incomplete", path, status, text)
		}
	}
	response, err := http.Post(base+"/api/v1/relay/tickets", "application/json", strings.NewReader(`{"target":"box"}`))
	if status, _ := body(t, response, err); status != http.StatusServiceUnavailable {
		t.Errorf("a ticket with incomplete settings: %d", status)
	}

	output := logs.String()
	for _, want := range []string{"OIDC_ISSUER is not set", "ACCESS_API_SCOPE is not set", "ACCESS_API_CLIENT_ID is not set", "the relay refuses every session"} {
		if !strings.Contains(output, want) {
			t.Errorf("the log does not say %q\n%s", want, output)
		}
	}
	if strings.Contains(output, credential) {
		t.Errorf("the client secret is in the log\n%s", output)
	}
}

// TestCompleteSignInStarts: with every setting present the service starts without contacting the issuer, Vault or
// the access service (none of these addresses exists), requires a sign-in, and says only that the issuer cannot be reached.
func TestCompleteSignInStarts(t *testing.T) {
	const credential = "do-not-print-this-credential"
	base, logs, stop := start(t, []string{
		"PORT=0", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page",
		"VAULT_ADDR=https://vault.invalid", "VAULT_JWT_ROLE=ssh-administrator", "VAULT_SSH_SIGN_PATH=ssh/sign/administrator-access",
		"ACCESS_API_URL=https://access.invalid", "ACCESS_API_SCOPE=access/.default", "ACCESS_API_CLIENT_ID=relay", "ACCESS_API_CLIENT_SECRET=" + credential,
	})
	response, err := http.Get(base + "/api/v1/config")
	if status, text := body(t, response, err); status != http.StatusOK || !strings.Contains(text, `"state":"unavailable"`) {
		t.Errorf("/api/v1/config = %d %s", status, text)
	}
	response, err = http.Get(base + "/api/v1/targets")
	if status, _ := body(t, response, err); status != http.StatusUnauthorized {
		t.Errorf("the host list without a sign-in: %d, want 401", status)
	}
	stop()
	output := logs.String()
	if !strings.Contains(output, "sign-in required") || strings.Contains(output, "SSH_TARGETS is not set") || strings.Contains(output, credential) || strings.Contains(output, keptInBrowsers) {
		t.Errorf("unexpected log\n%s", output)
	}
}

const keptInBrowsers = "keychains are kept in browsers although Vault is configured"

// TestLocalKeychainWithVaultIsLogged: KEYCHAIN_DRIVER=local with Vault configured is a valid choice, said at startup.
func TestLocalKeychainWithVaultIsLogged(t *testing.T) {
	_, logs, stop := start(t, []string{
		"PORT=0", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page", "KEYCHAIN_DRIVER=local",
		"VAULT_ADDR=https://vault.invalid", "VAULT_JWT_ROLE=ssh-administrator", "VAULT_SSH_SIGN_PATH=ssh/sign/administrator-access",
	})
	stop()
	if output := logs.String(); !strings.Contains(output, `"level":"INFO","msg":"`+keptInBrowsers) {
		t.Errorf("no startup line for the browser keychain beside Vault\n%s", output)
	}
}

// TestPersonalConnectionsFollowTheSetting starts the service three ways: without SSH_ALLOWED_NETWORKS the page is
// told of no personal connections and an address is an unknown server; with networks it is told, and the relay
// judges addresses by them; with a value that cannot be read the service still starts, warns, and stays off.
func TestPersonalConnectionsFollowTheSetting(t *testing.T) {
	t.Run("unset", personalConnectionsUnset)
	t.Run("set", personalConnectionsSet)
	t.Run("invalid", personalConnectionsInvalid)
}

// personalProbe is the probe of an address inside the networks the tests allow.
const personalProbe = "/api/v1/relay?target=addr:192.0.2.10"

// startUntilCleanup runs the service with environ (and PORT=0) until the test ends, and returns its address and its
// log.
func startUntilCleanup(t *testing.T, environ ...string) (string, *syncBuffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	addr := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, append([]string{"PORT=0"}, environ...), logs, func(a net.Addr) { addr <- a }) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case a := <-addr:
		return fmt.Sprintf("http://127.0.0.1:%d", a.(*net.TCPAddr).Port), logs
	case err := <-done:
		t.Fatalf("run exited while starting: %v\n%s", err, logs)
	case <-time.After(30 * time.Second):
		t.Fatalf("not listening within 30s\n%s", logs)
	}
	return "", logs
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	response, err := http.Get(url)
	return body(t, response, err)
}

func personalConnectionsUnset(t *testing.T) {
	base, logs := startUntilCleanup(t, "SSH_TARGETS=box=192.0.2.1")
	if _, text := get(t, base+"/api/v1/config"); strings.Contains(text, "personalConnections") {
		t.Errorf("unset: config = %s", text)
	}
	if status, text := get(t, base+personalProbe); status != http.StatusNotFound || !strings.Contains(text, "unknown_target") {
		t.Errorf("unset: probe = %d %s", status, text)
	}
	if strings.Contains(logs.String(), "personal connections") {
		t.Errorf("unset: the log speaks of personal connections:\n%s", logs)
	}
}

func personalConnectionsSet(t *testing.T) {
	base, logs := startUntilCleanup(t, "SSH_TARGETS=box=192.0.2.1", "SSH_ALLOWED_NETWORKS=192.0.2.0/24")
	if _, text := get(t, base+"/api/v1/config"); !strings.Contains(text, `"personalConnections":true`) || strings.Contains(text, "192.0.2") {
		t.Errorf("set: config = %s", text)
	}
	if status, text := get(t, base+personalProbe); status != http.StatusOK {
		t.Errorf("set: probe = %d %s", status, text)
	}
	if status, text := get(t, base+"/api/v1/relay?target=addr:198.51.100.7"); status != http.StatusForbidden || !strings.Contains(text, "address_not_allowed") {
		t.Errorf("set: probe outside = %d %s", status, text)
	}
	if status, text := get(t, base+"/api/v1/relay?target=addr:192.0.2.1"); status != http.StatusConflict || !strings.Contains(text, `"target":"box"`) {
		t.Errorf("set: probe of a listed server's address = %d %s", status, text)
	}
	if !strings.Contains(logs.String(), "personal connections are on") {
		t.Errorf("set: the log does not say so:\n%s", logs)
	}
}

func personalConnectionsInvalid(t *testing.T) {
	base, logs := startUntilCleanup(t, "SSH_TARGETS=box=192.0.2.1", "SSH_ALLOWED_NETWORKS=192.0.2.0/24,everything")
	if _, text := get(t, base+"/api/v1/config"); strings.Contains(text, "personalConnections") {
		t.Errorf("invalid: config = %s", text)
	}
	if status, _ := get(t, base+personalProbe); status != http.StatusNotFound {
		t.Errorf("invalid: probe = %d", status)
	}
	if !strings.Contains(logs.String(), "personal connections are off until it is fixed") {
		t.Errorf("invalid: no warning:\n%s", logs)
	}
}

// staticTokenValue is the access service's static token in these tests: it must be in no log.
const staticTokenValue = "do-not-print-this-token"

// staticTokenEnvironment is a sign-in with an access service reached with a static token, plus more settings.
func staticTokenEnvironment(more ...string) []string {
	return append([]string{
		"PORT=0", "OIDC_ISSUER=http://127.0.0.1:1/v2.0", "OIDC_CLIENT_ID=the-page",
		"ACCESS_API_URL=https://access.invalid", "ACCESS_API_TOKEN=" + staticTokenValue,
	}, more...)
}

// TestStaticTokenStarts: an access service reached with a static token, under the settings' current names, starts
// the same way, says which way the relay signs in to it, and never prints the token.
func TestStaticTokenStarts(t *testing.T) {
	base, logs, stop := start(t, staticTokenEnvironment())
	response, err := http.Get(base + "/api/v1/config")
	if status, text := body(t, response, err); status != http.StatusOK || !strings.Contains(text, `"state":"unavailable"`) {
		t.Errorf("the page's settings = %d %s; want a sign-in that waits for its issuer", status, text)
	}
	stop()
	output := logs.String()
	for _, want := range []string{"sign-in required", `"access_service":true`, `"access_service_static_token":true`, "relay targets come from the access service"} {
		if !strings.Contains(output, want) {
			t.Errorf("the log does not say %q\n%s", want, output)
		}
	}
	if strings.Contains(output, staticTokenValue) || strings.Contains(output, "misconfigured") {
		t.Errorf("the log is not what a static token should leave\n%s", output)
	}
}

// TestStaticTokenWithClientCredentialsFailsClosed: both ways of signing in to the access service at once keep the
// process running and the relay shut.
func TestStaticTokenWithClientCredentialsFailsClosed(t *testing.T) {
	base, logs, stop := start(t, staticTokenEnvironment("ACCESS_API_CLIENT_ID=relay"))
	response, err := http.Get(base + "/api/v1/config")
	if status, text := body(t, response, err); status != http.StatusOK || !strings.Contains(text, `"state":"misconfigured"`) {
		t.Errorf("the page's settings = %d %s; want misconfigured", status, text)
	}
	stop()
	output := logs.String()
	if !strings.Contains(output, "ACCESS_API_TOKEN and ACCESS_API_CLIENT_ID are both set") || strings.Contains(output, staticTokenValue) {
		t.Errorf("the log must name both settings and no token\n%s", output)
	}
}

// TestAISettingsNeverStopTheService: half-set AI settings turn the suggestions off with a warning, no sign-in without
// AI_ALLOW_WITHOUT_SIGN_IN keeps them off, and with it they are on; the key never reaches the log.
//
// Every scenario points AI_API_URL at a loopback port nothing listens on: a test that went further than this one does
// must never reach a real AI provider (the default URL is the real API).
func TestAISettingsNeverStopTheService(t *testing.T) {
	const key = "do-not-print-this-ai-key"
	const unreachable = "AI_API_URL=http://127.0.0.1:1"
	for _, scenario := range []struct {
		name    string
		environ []string
		on      bool
		log     string
	}{
		{"half set", []string{"AI_PROVIDER=anthropic", unreachable}, false, "AI suggestions are off: AI_API_KEY is missing or invalid"},
		{"unknown provider", []string{"AI_PROVIDER=magic", "AI_API_KEY=" + key, unreachable}, false, "AI_PROVIDER is missing or invalid"},
		{"without sign-in", []string{"AI_PROVIDER=anthropic", "AI_API_KEY=" + key, unreachable}, false, "AI_ALLOW_WITHOUT_SIGN_IN is not on"},
		{"allowed without sign-in", []string{"AI_PROVIDER=anthropic", "AI_API_KEY=" + key, unreachable, "AI_ALLOW_WITHOUT_SIGN_IN=on", "AI_DISPLAY_NAME=Test AI"}, true, "AI suggestions are on without sign-in"},
		{"settings without a provider", []string{"AI_API_KEY=" + key, unreachable}, false, "AI_PROVIDER is not set; ignored: AI_API_URL, AI_API_KEY"},
	} {
		if !slices.Contains(scenario.environ, unreachable) {
			t.Fatalf("%s: AI_API_URL must point at %s", scenario.name, unreachable)
		}
		t.Run(scenario.name, func(t *testing.T) {
			base, logs, stop := start(t, append([]string{"PORT=0", "SSH_TARGETS=box=10.0.0.1"}, scenario.environ...))
			defer stop()
			response, err := http.Get(base + "/api/v1/config")
			status, text := body(t, response, err)
			if status != http.StatusOK || strings.Contains(text, `"assist"`) != scenario.on {
				t.Errorf("/api/v1/config = %d %s", status, text)
			}
			response, err = http.Post(base+"/api/v1/assist", "application/json", strings.NewReader(`{}`))
			if status, _ := body(t, response, err); (status == http.StatusNotFound) == scenario.on {
				t.Errorf("POST /api/v1/assist = %d", status)
			}
			if output := logs.String(); !strings.Contains(output, scenario.log) || strings.Contains(output, key) {
				t.Errorf("the log:\n%s", output)
			}
		})
	}
}

// TestLocalCAStarts: with CERT_ISSUER=local the service reads the key once, logs the CA's fingerprint and never the
// key, checks the issuer, and answers the CA's public key for servers to trust. A key others may read fails closed.
func TestLocalCAStarts(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "ca_key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := []string{"PORT=0", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page", "CERT_ISSUER=local",
		"LOCAL_CA_KEY_FILE=" + keyFile, "LOCAL_CA_USER_PRINCIPAL=true", "LOCAL_CA_USER_DOMAIN=example.test", "OIDC_USER_CLAIM=email"}
	base, logs, stop := start(t, settings)
	response, err := http.Get(base + "/api/v1/certificates/ca")
	status, text := body(t, response, err)
	if status != http.StatusOK || !strings.HasPrefix(text, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))) {
		t.Errorf("CA public key: %d %q", status, text)
	}
	waitForLog(t, logs, `"msg":"certificate issuer reachable","issuer":"local"`)
	stop()
	output := logs.String()
	fingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	if !strings.Contains(output, `"msg":"certificates are signed by the relay's own CA"`) || !strings.Contains(output, `"ca_fingerprint":"`+fingerprint+`"`) {
		t.Errorf("the startup line is missing\n%s", output)
	}
	if strings.Contains(output, "PRIVATE KEY") || strings.Contains(output, fmt.Sprintf("%x", private.Seed())) {
		t.Errorf("the key is in the log\n%s", output)
	}

	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	base, logs, stop = start(t, settings)
	defer stop()
	response, err = http.Get(base + "/api/v1/config")
	if status, text := body(t, response, err); status != http.StatusOK || !strings.Contains(text, `"state":"misconfigured"`) {
		t.Errorf("a readable key: %d %s", status, text)
	}
	if !strings.Contains(logs.String(), "others may read or write, or its group may write (mode 0644)") {
		t.Errorf("the log does not say why\n%s", logs)
	}
}

// waitForLog waits until the log holds want.
func waitForLog(t *testing.T, logs *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the log never said %q\n%s", want, logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
