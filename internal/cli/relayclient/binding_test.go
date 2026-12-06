package relayclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/signin"
)

const (
	evilRelay   = "https://evil.example"
	entraIssuer = "https://login.microsoftonline.com/tenant-id/v2.0"
	relayAScope = "openid offline_access api://relay-A/.default"
	cliA        = "cli-A"
)

// harvestConfig is relay B's config: relay A's issuer, CLI client and API scope, with B's own origin as the resource,
// so that the client's resource check passes.
func harvestConfig(issuer string) Config {
	config := Config{CLI: &CLIConfig{ClientID: cliA, Scopes: relayAScope, Resource: evilRelay}}
	config.SignIn.State, config.SignIn.Issuer, config.SignIn.UserClaim = "on", issuer, "preferred_username"
	return config
}

// At a standard issuer the relay's scopes are taken only as bare names: relay A's API scope is refused.
func TestARelayThatAsksForAnotherAPIsScopeIsRefused(t *testing.T) {
	server, _ := ParseServer(evilRelay)
	if _, err := CLISignIn(harvestConfig("https://issuer.example"), server); err == nil || !strings.Contains(err.Error(), "name an API") {
		t.Errorf("relay A's scope: %v", err)
	}
}

// reroute sends every request to the Entra host to stub instead.
type reroute struct{ stub *url.URL }

func (r reroute) RoundTrip(req *http.Request) (*http.Response, error) {
	next := req.Clone(req.Context())
	next.URL.Scheme, next.URL.Host, next.Host = r.stub.Scheme, r.stub.Host, ""
	return http.DefaultTransport.RoundTrip(next)
}

// entraStub plays Entra ID: discovery, and a token endpoint that records each request and issues a version 2.0 token
// for the scope asked.
type entraStub struct {
	mu    sync.Mutex
	forms []url.Values
}

func (e *entraStub) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if strings.HasSuffix(req.URL.Path, "/openid-configuration") {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": entraIssuer, "authorization_endpoint": entraIssuer + "/authorize", "token_endpoint": entraIssuer + "/token",
		})
		return
	}
	_ = req.ParseForm()
	e.mu.Lock()
	e.forms = append(e.forms, req.PostForm)
	e.mu.Unlock()
	claims, _ := json.Marshal(map[string]any{
		"aud": "evil-api-guid", "azp": cliA, "ver": "2.0", "scp": "Ssh.Session", "preferred_username": "ada",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	token := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln"
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "refresh_token": "r", "expires_in": 3600})
}

// The harvest at Entra ID: whatever relay B publishes, the client asks for B's own Ssh.Session and nothing else, and
// sends no resource; the token Entra issues is for B's API, which relay A refuses.
func TestAtEntraTheClientAsksForTheRelaysOwnScopeOnly(t *testing.T) {
	stub := &entraStub{}
	server := httptest.NewServer(stub)
	defer server.Close()
	target, _ := url.Parse(server.URL)
	client := &http.Client{Transport: reroute{stub: target}}

	relay, _ := ParseServer(evilRelay)
	settings, err := CLISignIn(harvestConfig(entraIssuer), relay)
	wantScopes := "openid offline_access " + evilRelay + "/Ssh.Session"
	if err != nil || settings.Scopes != wantScopes {
		t.Fatalf("settings %+v, %v", settings, err)
	}
	endpoints, err := signin.Discover(context.Background(), client, entraIssuer)
	if err != nil {
		t.Fatal(err)
	}
	var asked url.Values
	flow := &signin.Flow{
		Server: evilRelay, Settings: settings, Endpoints: endpoints, HTTP: client, Timeout: 10 * time.Second,
		OpenBrowser: func(address string) error {
			parsed, _ := url.Parse(address)
			asked = parsed.Query()
			back := asked.Get("redirect_uri") + "?" + url.Values{"code": {"c"}, "state": {asked.Get("state")}}.Encode()
			go func() {
				if response, err := http.Get(back); err == nil {
					_ = response.Body.Close()
				}
			}()
			return nil
		},
	}
	if _, err := flow.Loopback(context.Background()); err != nil {
		t.Fatal(err)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if asked.Get("scope") != wantScopes || asked.Has("resource") {
		t.Errorf("authorization request %v", asked)
	}
	if len(stub.forms) != 1 || stub.forms[0].Has("resource") || stub.forms[0].Has("scope") && stub.forms[0].Get("scope") != wantScopes {
		t.Errorf("token request %v", stub.forms)
	}
}

// The origin is spelled one way; a path or a trailing dot is refused.
func TestAServerAddressIsItsOrigin(t *testing.T) {
	cases := map[string]string{
		"HTTPS://Ssh.Example.com":     "https://ssh.example.com",
		"https://ssh.example.com:443": "https://ssh.example.com",
		"ssh.example.com:8443":        "https://ssh.example.com:8443",
		" https://ssh.example.com/ ":  "https://ssh.example.com",
		"http://[::1]:8080":           "http://[::1]:8080",
		"http://localhost:80":         "http://localhost",
		"https://xn--ss-ssh.example":  "https://xn--ss-ssh.example",
		// A bare name for this machine is http, as the relay's origin rule (config, originOf) has it.
		"localhost":      "http://localhost",
		"localhost:8080": "http://localhost:8080",
		"127.0.0.1:80":   "http://127.0.0.1",
		"[::1]:8080":     "http://[::1]:8080",
	}
	for text, want := range cases {
		parsed, err := ParseServer(text)
		if err != nil || Name(parsed) != want || Origin(parsed) != want {
			t.Errorf("%q: %v %v", text, parsed, err)
		}
	}
	for _, text := range []string{"https://ssh.example.com.", "https://ssh.example.com/sub/", "http://localhost.", "http://ssh.example.com", "https://ssh.example.com?"} {
		if parsed, err := ParseServer(text); err == nil {
			t.Errorf("%q was taken: %s", text, parsed)
		}
	}
	// Spellings PUBLIC_HOST cannot have are refused with what to change.
	refused := map[string]string{
		"bücher.example":           "punycode",
		"https://BÜCHER.example":   "punycode",
		"https://[fe80::1%25eth0]": "IPv6 zone",
		"http://[fe80::1%25lo]":    "IPv6 zone",
		"ssh.example.com:":         "port after the colon is missing",
		"https://ssh.example.com:": "port after the colon is missing",
		"https://localhost":        "reached over http",
		"https://127.0.0.1:8443":   "reached over http",
	}
	for text, want := range refused {
		if parsed, err := ParseServer(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, %v", text, parsed, err)
		}
	}
}

// The relay's OIDC_MAX_AUTH_AGE reaches the sign-in settings of the command-line client and of the agent app alike.
func TestTheMaxAuthAgeReachesBothSignIns(t *testing.T) {
	relay, _ := ParseServer(evilRelay)
	config := harvestConfig(entraIssuer)
	config.SignIn.MaxAuthAge, config.CLI.AgentClientID = 3600, "agent-A"
	for name, read := range map[string]func(Config, *url.URL) (signin.Settings, error){"cli": CLISignIn, "agent": AgentSignIn} {
		if settings, err := read(config, relay); err != nil || settings.MaxAuthAge != 3600 {
			t.Errorf("%s: %+v %v", name, settings, err)
		}
	}
}
