package signin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

const (
	keyToken         = "token_endpoint"
	keyAuthorization = "authorization_endpoint"
	issuerToken      = plainIssuer + "/token"
)

// fakeIssuer serves a discovery document with these endpoints (issuer: its own address).
func fakeIssuer(t *testing.T, endpoints map[string]string) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		document := map[string]string{"issuer": server.URL}
		for name, value := range endpoints {
			document[name] = value
		}
		_ = json.NewEncoder(w).Encode(document)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestDiscoveryTakesHTTPSOnly(t *testing.T) {
	cases := map[string]map[string]string{
		"an http token endpoint":          {keyToken: "http://issuer.example/token"},
		"a file authorization endpoint":   {keyToken: issuerToken, keyAuthorization: "file://host/share/x"},
		"an smb authorization endpoint":   {keyToken: issuerToken, keyAuthorization: "smb://host/x"},
		"an http device endpoint":         {keyToken: issuerToken, "device_authorization_endpoint": "http://issuer.example/device"},
		"a token endpoint with a user in": {keyToken: "https://user@issuer.example/token"},
	}
	for name, endpoints := range cases {
		server := fakeIssuer(t, endpoints)
		if _, err := Discover(context.Background(), server.Client(), server.URL); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	// An issuer that is not on this machine must be https before anything is asked of it.
	if _, err := Discover(context.Background(), http.DefaultClient, "http://issuer.example"); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Errorf("an http issuer: %v", err)
	}
	ok := fakeIssuer(t, map[string]string{keyToken: issuerToken, keyAuthorization: "https://issuer.example/authorize"})
	if _, err := Discover(context.Background(), ok.Client(), ok.URL); err != nil {
		t.Errorf("https endpoints: %v", err)
	}
}

// Whatever the endpoints say, only a web address reaches the system's opener.
func TestTheBrowserIsGivenOnlyAWebAddress(t *testing.T) {
	opened := false
	flow := &Flow{
		Server: testServer, HTTP: http.DefaultClient, OpenBrowser: func(string) error { opened = true; return nil },
		Settings:  Settings{Issuer: plainIssuer, ClientID: "c", Scopes: "openid"},
		Endpoints: Endpoints{Authorization: "file://host/share/x", Token: issuerToken},
		// A regression would open the "browser" and wait: the test ends in a second either way.
		Timeout: time.Second,
	}
	if _, err := flow.Loopback(context.Background()); err == nil || opened {
		t.Errorf("a file: address: opened %t, %v", opened, err)
	}
	flow.Endpoints.Authorization = "http://issuer.example/authorize"
	if _, err := flow.Loopback(context.Background()); err == nil || opened {
		t.Errorf("an http address: opened %t, %v", opened, err)
	}
}

func TestADeviceAnswerMustSendThePersonToHTTPS(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "d", "user_code": "U", "verification_uri": "http://phish.example/device", "interval": 1})
	}))
	defer server.Close()
	flow := &Flow{
		Server: testServer, HTTP: server.Client(), Settings: Settings{Issuer: server.URL, ClientID: "c", Scopes: "openid"},
		Endpoints: Endpoints{DeviceAuthorization: server.URL, Token: server.URL},
	}
	var told []string
	flow.Say = func(text string) { told = append(told, text) }
	if _, err := flow.Device(context.Background()); err == nil || len(told) != 0 {
		t.Errorf("an http verification address: told %v, %v", told, err)
	}
}

// The resource is named in every request for a token, so that the token is for that relay only.
func TestTheResourceIsAskedFor(t *testing.T) {
	flow, issuer := issuerFlow(t, follow)
	issuer.CLIClientID = "cli"
	flow.Settings.ClientID, flow.Settings.TokenUse, flow.Settings.Resource = "cli", UseAccessToken, testServer
	session, err := flow.Loopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if aud := claims(session.AccessToken)["aud"]; aud != testServer || claims(session.AccessToken)["azp"] != "cli" || session.Resource != flow.Settings.Resource {
		t.Errorf("access token aud %v", aud)
	}
	if err := session.Refresh(context.Background(), flow.HTTP, flow.now()); err != nil || claims(session.AccessToken)["aud"] != testServer {
		t.Errorf("after a refresh: %v %v", err, claims(session.AccessToken)["aud"])
	}
}

func TestTransientPollErrorsAreRetriedAFewTimes(t *testing.T) {
	unreachable := 0
	for i := range maxUnreachable {
		var done bool
		if unreachable, done = transient(errors.New("connection reset"), unreachable, true); done {
			t.Fatalf("gave up after %d", i+1)
		}
	}
	if _, done := transient(errors.New("connection reset"), unreachable, true); !done {
		t.Error("never gives up")
	}
	if count, done := transient(&OAuthError{Code: "authorization_pending"}, 3, false); count != 0 || done {
		t.Error("an answer does not reset the count")
	}
}

func TestLogoutRemovesTheKeychainEntryEvenWithTheFileStore(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	if where, err := (Store{Dir: dir}).Save(testSession()); err != nil || where != WhereKeychain {
		t.Fatalf("%s %v", where, err)
	}
	if removed, err := (Store{Dir: dir, FileOnly: true}).Delete(testServer); !removed || err != nil {
		t.Errorf("delete: %t %v", removed, err)
	}
	if _, err := keyring.Get(keyringService, testServer); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("the keychain entry is left: %v", err)
	}
}

func TestTheConfigurationDirectoryIsMadePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions come from the profile on Windows")
	}
	dir := t.TempDir() + "/shellsetu"
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELLSETU_CONFIG_DIR", dir)
	if _, err := ConfigDir(); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
}
