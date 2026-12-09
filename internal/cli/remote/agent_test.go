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
	"github.com/cb-sigma/shellsetu/internal/sshclient"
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

// ForAgent (the remote MCP service) has nothing stored: the bearer token is given, the host keys are kept in memory,
// and a connection logs in as the one principal of the certificate the relay signs.
func TestAnAccountForAnAgentLogsInAsItsCertificatesPrincipal(t *testing.T) {
	world := clitest.New(t, clitest.Options{AgentApp: true})
	session := world.SignInAgent(t)
	known := NewMemoryKnownHosts(nil)
	account, err := ForAgent(context.Background(), AgentOptions{Server: world.Relay, KnownHosts: known,
		Token: func(context.Context) (string, error) { return session.Bearer(), nil }})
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
	if principal := account.certificatePrincipal(); principal == "" {
		t.Error("no principal was logged in as")
	}
	if kept, _ := known.read(); len(kept) != 1 {
		t.Errorf("the host key was not kept in memory: %v", kept)
	}
	if entries, _ := os.ReadDir(filepath.Join(world.Dir, "known_hosts")); len(entries) != 0 {
		t.Errorf("known hosts were written: %v", entries)
	}
}

// The remote MCP service's known hosts start from a file that is read once and never written.
func TestKnownHostsInMemoryNeverWriteTheirSeed(t *testing.T) {
	dir := t.TempDir()
	onDisk := NewKnownHosts(dir, "https://relay.example.test")
	key := sshclient.HostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:one", PublicKey: "AAAA"}
	if err := onDisk.Trust("web-1", key); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(onDisk.Path())
	seed, err := ReadKnownHostsFile(onDisk.Path())
	if err != nil || len(seed) != 1 {
		t.Fatalf("%v %v", seed, err)
	}
	memory := NewMemoryKnownHosts(seed)
	if verdict, _, _ := memory.Check("web-1", key); verdict != VerdictTrusted {
		t.Errorf("the seed is not trusted: %s", verdict)
	}
	if err := memory.Trust("web-2", sshclient.HostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:two", PublicKey: "BBBB"}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(onDisk.Path()); string(after) != string(before) {
		t.Error("the file was written")
	}
	if _, err := ReadKnownHostsFile(filepath.Join(dir, "missing.json")); err != nil {
		t.Errorf("a missing file: %v", err)
	}
}

// An agent's account logs in as the certificate's one principal, unless a user is asked for; any other account as
// root by default.
func TestAnAgentsAccountLogsInAsTheCertificatesPrincipal(t *testing.T) {
	agent := &Account{certificateUser: true, issued: &issued{principals: []string{"agent-deploy"}}}
	for asked, want := range map[string]string{"": "agent-deploy", "ops": "ops"} {
		if user, err := agent.userFor(Request{User: asked}); err != nil || user != want {
			t.Errorf("asked %q: %q %v", asked, user, err)
		}
	}
	for name, principals := range map[string][]string{"none": nil, "two": {"agent-deploy", "root"}} {
		several := &Account{certificateUser: true, issued: &issued{principals: principals}}
		if user, err := several.userFor(Request{}); err == nil {
			t.Errorf("%s: logged in as %q", name, user)
		}
	}
	if user, _ := (&Account{issued: &issued{principals: []string{"agent-deploy"}}}).userFor(Request{}); user != DefaultUser {
		t.Errorf("a person's account: %q", user)
	}
}
