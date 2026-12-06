package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
)

// `shellsetu login --agent` signs in with the relay's agent app and keeps that sign-in beside the person's; logout
// removes both. A relay without an agent app refuses it in a sentence.
func TestLoginWithTheAgentApp(t *testing.T) {
	world := clitest.New(t, clitest.Options{Device: true, AgentApp: true})
	out, errOut := &syncBuffer{}, &syncBuffer{}
	go approveWhenAsked(world, errOut)
	err := run(context.Background(), []string{"login", "--server", world.Relay, "--device", "--trust-server", "--agent"}, out, errOut)
	if err != nil || !strings.Contains(out.String(), "Signed in to "+world.Relay+" with the agent app as "+world.Issuer.User) {
		t.Fatalf("login --agent: %v\n%s\n%s", err, out, errOut)
	}
	store := signin.NewStore(world.Dir)
	kept, err := store.Load(signin.AgentKey(world.Relay))
	if err != nil || kept == nil || kept.ClientID != clitest.AgentClientID {
		t.Fatalf("the agent sign-in: %+v %v", kept, err)
	}
	if person, _ := store.Load(world.Relay); person != nil {
		t.Error("login --agent kept a sign-in as the person's")
	}
	if status, _, said := shellsetu(t, "logout", "--server", world.Relay); status != 0 {
		t.Fatalf("logout: %d %s", status, said)
	}
	if kept, _ := store.Load(signin.AgentKey(world.Relay)); kept != nil {
		t.Error("logout left the agent sign-in")
	}
}

func TestLoginAgentWithoutAnAgentApp(t *testing.T) {
	world := clitest.New(t)
	status, _, said := shellsetu(t, "login", "--server", world.Relay, "--trust-server", "--agent", "--no-browser")
	if status != exitFailure || !strings.Contains(said, "no agent app") {
		t.Errorf("login --agent: %d %s", status, said)
	}
}

// writeRelays ships a relays file listing the world's relay with these client IDs.
func writeRelays(t *testing.T, world *clitest.World, server, cliClient, agentClient string) {
	t.Helper()
	settings := world.CLISettings()
	listed := map[string]signin.Relay{server: {
		Issuer: settings.Issuer, CLIClientID: cliClient, AgentClientID: agentClient, Resource: settings.Resource, Scopes: settings.Scopes,
	}}
	text, _ := json.Marshal(listed)
	if err := os.WriteFile(signin.RelaysFile(world.Dir), text, 0o600); err != nil {
		t.Fatal(err)
	}
}

// §3.7.7: an organisation's relays.json vouches for the relays it lists (no first-login question), and refuses one it
// does not list or that publishes another client.
func TestTheRelaysFile(t *testing.T) {
	world := clitest.New(t, clitest.Options{Device: true, AgentApp: true})
	login := func(extra ...string) error {
		out, errOut := &syncBuffer{}, &syncBuffer{}
		go approveWhenAsked(world, errOut)
		return run(context.Background(), append([]string{"login", "--server", world.Relay, "--device"}, extra...), out, errOut)
	}
	writeRelays(t, world, "https://elsewhere.example", clitest.CLIClientID, clitest.AgentClientID)
	if err := login("--trust-server"); !errors.Is(err, signin.ErrRelayNotListed) {
		t.Errorf("a relay not listed: %v", err)
	}
	writeRelays(t, world, world.Relay, clitest.CLIClientID, "")
	if err := login("--agent"); err == nil || !strings.Contains(err.Error(), "its agent app") {
		t.Errorf("an agent app not listed: %v", err)
	}
	writeRelays(t, world, world.Relay, clitest.AgentClientID, clitest.AgentClientID)
	if err := login(); err == nil || !strings.Contains(err.Error(), "its command-line client") {
		t.Errorf("the agent app's ID as the command-line client's: %v", err)
	}
	writeRelays(t, world, world.Relay, clitest.CLIClientID, "")
	// Listed: signed in without --trust-server and without a terminal to ask on.
	if err := login(); err != nil {
		t.Errorf("a listed relay: %v", err)
	}
	writeRelays(t, world, world.Relay, clitest.CLIClientID, clitest.AgentClientID)
	if err := login("--agent"); err != nil {
		t.Errorf("a listed agent app: %v", err)
	}
}

// With a relays file, `shellsetu login` to a relay it does not list never contacts that relay.
func TestLoginNeverContactsAnUnlistedRelay(t *testing.T) {
	world := clitest.New(t)
	asked := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked++ }))
	t.Cleanup(relay.Close)
	writeRelays(t, world, world.Relay, clitest.CLIClientID, "")
	err := run(context.Background(), []string{"login", "--server", relay.URL, "--trust-server"}, &syncBuffer{}, &syncBuffer{})
	if !errors.Is(err, signin.ErrRelayNotListed) || asked != 0 {
		t.Errorf("login at an unlisted relay: %v, asked %d times", err, asked)
	}
}
