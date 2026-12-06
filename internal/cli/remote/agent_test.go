package remote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
)

func openAs(world *clitest.World, kind string) (*Account, error) {
	return Open(context.Background(), Options{Server: world.Relay, Dir: world.Dir, Store: signin.NewStore(world.Dir), Kind: kind})
}

// Where the relay has an agent app, an agent never uses the person's own sign-in: without `shellsetu login --agent`
// it is signed out, and with it the relay sees the agent app's token, an agent's credential (§3.2, §3.7).
func TestAnAgentUsesTheAgentAppsSignIn(t *testing.T) {
	world := clitest.New(t, clitest.Options{AgentApp: true})
	world.SignIn(t)
	if _, err := openAs(world, relayclient.KindAgent); !errors.Is(err, signin.ErrAgentSignedOut) {
		t.Fatalf("an agent with only the person's sign-in: %v", err)
	}
	if _, err := openAs(world, relayclient.KindCLI); err != nil {
		t.Fatalf("the person: %v", err)
	}
	world.SignInAgent(t)
	account, err := openAs(world, relayclient.KindAgent)
	if err != nil {
		t.Fatal(err)
	}
	target, err := account.Find(context.Background(), clitest.WebName)
	if err != nil {
		t.Fatal(err)
	}
	result, err := account.Run(context.Background(), Request{Target: target, HostKeys: trustNew, Command: "echo in"}, 1024, 10*time.Second)
	if err != nil || string(result.Stdout) != "in\n" {
		t.Fatalf("result %+v: %v", result, err)
	}
	if sessions := world.AccessService.Sessions(); len(sessions) != 1 || sessions[0].ClientKind != relayclient.KindAgent {
		t.Errorf("recorded: %+v", sessions)
	}
}

// Without an agent app an agent signs in as the person, with the command-line client.
func TestWithoutAnAgentAppAnAgentIsThePerson(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	if _, err := openAs(world, relayclient.KindAgent); err != nil {
		t.Fatal(err)
	}
}

// §3.6: where the relay signs no certificate for agents, the agent is refused one, and logs in with a key of its own
// (shellsetu mcp --identity): it is then whoever that key logs in as.
func TestAnAgentWithoutTheAgentPathUsesItsOwnKey(t *testing.T) {
	world := clitest.New(t, clitest.Options{NoAgentPath: true})
	world.SignIn(t)
	account, err := openAs(world, relayclient.KindAgent)
	if err != nil {
		t.Fatal(err)
	}
	target, err := account.Find(context.Background(), clitest.WebName)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Target: target, HostKeys: trustNew, Command: "echo in"}
	if _, err := account.Run(context.Background(), request, 1024, 10*time.Second); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("an agent's certificate was signed: %v", err)
	}
	keys := t.TempDir()
	if err := world.SSHD.WriteCredentials(keys); err != nil {
		t.Fatal(err)
	}
	if account.Identity, err = LoadIdentity(filepath.Join(keys, "id_ed25519"), nil); err != nil {
		t.Fatal(err)
	}
	if result, err := account.Run(context.Background(), request, 1024, 10*time.Second); err != nil || string(result.Stdout) != "in\n" {
		t.Fatalf("with its own key: %+v %v", result, err)
	}
	if world.Vault.Counts().Signed != 0 {
		t.Error("a certificate was signed")
	}
}

// Attack review S4: with an organisation's relays.json in place, a relay it does not list is refused before it is
// asked anything, also one that says it has no sign-in.
func TestAnUnlistedRelayWithSignInOffIsRefused(t *testing.T) {
	asked := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"signIn":{"state":"off"}}`))
	}))
	t.Cleanup(relay.Close)
	dir := t.TempDir()
	listed := `{"https://listed.example":{"issuer":"https://i","cliClientId":"c","resource":"https://listed.example","scopes":"openid"}}`
	if err := os.WriteFile(signin.RelaysFile(dir), []byte(listed), 0o600); err != nil {
		t.Fatal(err)
	}
	account, err := Open(context.Background(), Options{Server: relay.URL, Dir: dir, Store: signin.NewStore(dir), Kind: relayclient.KindAgent})
	if !errors.Is(err, signin.ErrRelayNotListed) || account != nil || asked != 0 {
		t.Errorf("an unlisted relay with sign-in off: %v, asked %d times", err, asked)
	}
}
