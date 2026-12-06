package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
)

const (
	argLogin       = "login"
	argServer      = "--server"
	argTrustServer = "--trust-server"
	envServer      = "SHELLSETU_SERVER"
)

// relayConfig is the world relay's /api/v1/config, as a phishing relay would copy it.
func relayConfig(t *testing.T, world *clitest.World) []byte {
	t.Helper()
	response, err := http.Get(world.Relay + "/api/v1/config")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var config map[string]any
	if err := json.NewDecoder(response.Body).Decode(&config); err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(config)
	return text
}

// Relay B publishes relay A's issuer, CLI client and resource: a sign-in there would get a token for A. The client
// refuses B before anyone signs in.
func TestARelayThatPublishesAnotherRelaysSignInIsRefused(t *testing.T) {
	world := clitest.New(t)
	copied := relayConfig(t, world)
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(copied)
	}))
	defer impostor.Close()
	status, _, said := shellsetu(t, argLogin, argServer, impostor.URL, argTrustServer)
	if status != exitFailure || !strings.Contains(said, "may be posing as another server") {
		t.Errorf("login at the impostor: %d %s", status, said)
	}
	if world.Issuer.Count("authorize") != 0 {
		t.Error("a sign-in was started for the impostor")
	}
}

// S12c: relay B publishes relay A's issuer and CLI client with B's own origin as the resource, and the issuer ignores
// the resource and writes A's origin in "aud". The client refuses the token: nothing is stored or trusted.
func TestATokenForAnotherRelayIsNotKept(t *testing.T) {
	world := clitest.New(t, clitest.Options{Device: true})
	var config map[string]any
	if err := json.Unmarshal(relayConfig(t, world), &config); err != nil {
		t.Fatal(err)
	}
	impostor := httptest.NewUnstartedServer(nil)
	defer impostor.Close()
	impostorURL := "http://" + impostor.Listener.Addr().String()
	config["cli"].(map[string]any)["resource"] = impostorURL
	copied, _ := json.Marshal(config)
	impostor.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(copied)
	})
	impostor.Start()
	world.Issuer.IgnoreResource(world.Relay)
	out, errOut := &syncBuffer{}, &syncBuffer{}
	go approveWhenAsked(world, errOut)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := run(ctx, []string{argLogin, argServer, impostorURL, "--device", argTrustServer}, out, errOut)
	if err == nil || !strings.Contains(err.Error(), "not bound to "+impostorURL) {
		t.Fatalf("login at the impostor: %v\n%s", err, errOut)
	}
	if entries, _ := os.ReadDir(world.Dir); len(entries) != 0 {
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("kept after the refusal: %v", names)
	}
}

func TestTheFirstLoginIsConfirmedAndTheServerPinned(t *testing.T) {
	world := clitest.New(t)
	status, _, said := shellsetu(t, argLogin, argServer, world.Relay, "--no-browser")
	if status != exitFailure || !strings.Contains(said, "for the first time") || !strings.Contains(said, "use --trust-server") {
		t.Errorf("a first login without a terminal: %d %s", status, said)
	}
	world.SignIn(t)
	pins := filepath.Join(world.Dir, "trusted.json")
	text, err := os.ReadFile(pins)
	if err != nil || !strings.Contains(string(text), world.Issuer.URL) || !strings.Contains(string(text), clitest.CLIClientID) {
		t.Fatalf("pinned: %s %v", text, err)
	}
	t.Setenv(envServer, world.Relay)
	if status, _, said := shellsetu(t, "ls"); status != 0 {
		t.Fatalf("ls: %d %s", status, said)
	}
	// The relay now names another issuer: neither the stored sign-in nor a new one is used there.
	changed := strings.ReplaceAll(string(text), world.Issuer.URL, "https://issuer.elsewhere.example")
	if err := os.WriteFile(pins, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"ls"}, {argLogin, argTrustServer}} {
		status, _, said := shellsetu(t, args...)
		if status != exitFailure || !strings.Contains(said, "sign-in settings changed") || !strings.Contains(said, "issuer was https://issuer.elsewhere.example") {
			t.Errorf("%v after the change: %d %s", args, status, said)
		}
	}
	if status, out, _ := shellsetu(t, "logout", "--forget-server"); status != 0 || !strings.Contains(out, "no longer trusted") {
		t.Errorf("logout --forget-server: %d %s", status, out)
	}
}

func TestTheDeviceSignInOnlyWhereTheRelayAllowsIt(t *testing.T) {
	world := clitest.New(t)
	status, _, said := shellsetu(t, argLogin, argServer, world.Relay, "--device", argTrustServer)
	if status != exitFailure || !strings.Contains(said, "OIDC_CLI_DEVICE=on") || world.Issuer.Count("device") != 0 {
		t.Errorf("--device where it is off: %d %s", status, said)
	}
}

func TestARelayWithoutACLISignInIsRefused(t *testing.T) {
	world := clitest.New(t, clitest.Options{NoCLI: true})
	status, _, said := shellsetu(t, argLogin, argServer, world.Relay, argTrustServer)
	if status != exitFailure || !strings.Contains(said, "OIDC_CLI_CLIENT_ID") {
		t.Errorf("login: %d %s", status, said)
	}
}

// Text from a relay is shown with its control characters visible, never sent to the terminal as they are.
func TestARelaysControlCharactersAreShown(t *testing.T) {
	clitest.New(t)
	var agent string
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		agent = req.Header.Get("User-Agent")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"message":"down \u001b]0;owned\u0007 \u009b2J for now"}`))
	}))
	defer relay.Close()
	status, _, said := shellsetu(t, "ls", argServer, relay.URL)
	if status != exitFailure || strings.ContainsAny(said, "\x1b\x07\u009b") || !strings.Contains(said, `own \x1b]0;owned\x07 \u009b2J for now`) {
		t.Errorf("ls: %d %q", status, said)
	}
	if agent != "shellsetu/dev" {
		t.Errorf("User-Agent %q", agent)
	}
}

// Standalone relays: without an access service the servers are the relay's own; without any sign-in, a key of one's
// own logs in and nobody signs in at all.
func TestARelayWithoutAnAccessService(t *testing.T) {
	world := clitest.New(t, clitest.Options{NoAccessService: true})
	world.SignIn(t)
	t.Setenv(envServer, world.Relay)
	if status, listed, said := shellsetu(t, "ls"); status != 0 || !strings.Contains(listed, clitest.WebName) || !strings.Contains(listed, "db-1") {
		t.Errorf("ls: %d %s %s", status, listed, said)
	}
	if status, out, said := shellsetu(t, "ssh", "--accept-new-host-key", "db-1", "--", "echo", "in"); status != 0 || out != "in\n" {
		t.Errorf("ssh: %d %q %s", status, out, said)
	}
	if line := world.RelayLog(); !strings.Contains(line, "client_kind=cli") {
		t.Errorf("relay log:\n%s", line)
	}
}

func TestARelayWithoutSignIn(t *testing.T) {
	world := clitest.New(t, clitest.Options{NoSignIn: true})
	t.Setenv(envServer, world.Relay)
	if status, listed, said := shellsetu(t, "ls"); status != 0 || !strings.Contains(listed, clitest.WebName) {
		t.Errorf("ls: %d %s %s", status, listed, said)
	}
	keys := t.TempDir()
	if err := world.SSHD.WriteCredentials(keys); err != nil {
		t.Fatal(err)
	}
	status, out, said := shellsetu(t, "ssh", "--accept-new-host-key", "--identity", filepath.Join(keys, "id_ed25519"), clitest.WebName, "--", "echo", "in")
	if status != 0 || out != "in\n" {
		t.Errorf("ssh --identity: %d %q %s", status, out, said)
	}
	if world.Issuer.Count("authorize")+world.Issuer.Count("code") != 0 {
		t.Error("someone signed in")
	}
}
