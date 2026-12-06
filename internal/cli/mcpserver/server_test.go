package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	toolRun   = "run_command"
	toolRead  = "read_file"
	toolWrite = "write_file"
	keyServer = "server"
	keyPath   = "path"
)

// agent is an MCP client session connected to a shellsetu MCP server in the same process.
type agent struct {
	t       *testing.T
	session *mcp.ClientSession
	log     *syncBuffer
}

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

// newAgent starts the MCP server for the world's relay with guard, and connects a client to it.
func newAgent(t *testing.T, world *clitest.World, guard Guard) *agent {
	t.Helper()
	log := &syncBuffer{}
	server := New(Options{
		Open: func(ctx context.Context) (*remote.Account, error) {
			return remote.Open(ctx, remote.Options{Server: world.Relay, Dir: world.Dir, Store: signin.NewStore(world.Dir), Kind: relayclient.KindAgent})
		},
		Server: world.Relay, Guard: guard, AcceptNewHostKeys: true, Log: log, Version: "test",
	})
	serverSide, clientSide := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := server.Connect(ctx, serverSide, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "test"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return &agent{t: t, session: session, log: log}
}

// call calls a tool and returns its structured answer, and whether the tool said it failed (with its text).
func (a *agent) call(name string, arguments map[string]any) (map[string]any, string, bool) {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := a.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		a.t.Fatalf("%s: %v", name, err)
	}
	text := ""
	for _, content := range result.Content {
		if part, ok := content.(*mcp.TextContent); ok {
			text += part.Text
		}
	}
	var structured map[string]any
	if result.StructuredContent != nil {
		encoded, _ := json.Marshal(result.StructuredContent)
		_ = json.Unmarshal(encoded, &structured)
	}
	return structured, text, result.IsError
}

// mustCall calls a tool that must succeed.
func (a *agent) mustCall(name string, arguments map[string]any) map[string]any {
	a.t.Helper()
	answer, text, failed := a.call(name, arguments)
	if failed {
		a.t.Fatalf("%s %v failed: %s", name, arguments, text)
	}
	return answer
}

// mustRefuse calls a tool that must fail, with a message containing want.
func (a *agent) mustRefuse(name string, arguments map[string]any, want string) {
	a.t.Helper()
	_, text, failed := a.call(name, arguments)
	if !failed || !strings.Contains(text, want) {
		a.t.Errorf("%s %v: failed %t, %q; want a refusal saying %q", name, arguments, failed, text, want)
	}
}

func TestTheToolsWorkEndToEnd(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	agent := newAgent(t, world, Guard{Allow: []string{"web-*"}})

	listed := agent.mustCall("list_servers", nil)
	servers, _ := listed["servers"].([]any)
	if len(servers) != 2 || !allowedIs(servers, clitest.WebName, true) || !allowedIs(servers, clitest.DBName, false) {
		t.Errorf("list_servers: %v", listed)
	}

	ran := agent.mustCall(toolRun, map[string]any{keyServer: clitest.WebName, "command": "echo hello; echo trouble >&2; exit 3"})
	if ran["stdout"] != "hello\n" || ran["stderr"] != "trouble\n" || ran["exit_code"] != float64(3) || ran["timed_out"] != false {
		t.Errorf("run_command: %v", ran)
	}
	checkTheAgentIsOnRecord(t, world)

	written := agent.mustCall(toolWrite, map[string]any{keyServer: clitest.WebName, keyPath: "agent.txt", "content": "written by an agent\n"})
	if written["bytes_written"] != float64(20) {
		t.Errorf("write_file: %v", written)
	}
	read := agent.mustCall(toolRead, map[string]any{keyServer: clitest.WebID, keyPath: "agent.txt"})
	if read["content"] != "written by an agent\n" || read["encoding"] != "utf-8" || read["size"] != float64(20) || read["truncated"] != false {
		t.Errorf("read_file: %v", read)
	}
	agent.mustRefuse(toolWrite, map[string]any{keyServer: clitest.WebName, keyPath: "agent.txt", "content": "again", "create_only": true}, "")
	short := agent.mustCall(toolRead, map[string]any{keyServer: clitest.WebName, keyPath: "agent.txt", "max_bytes": 7})
	if short["content"] != "written" || short["truncated"] != true {
		t.Errorf("read_file with max_bytes: %v", short)
	}

	// The allowlist: db-1 is the person's, but not the agent's.
	agent.mustRefuse(toolRun, map[string]any{keyServer: clitest.DBName, "command": "id"}, "not allowed agents to use")
	agent.mustRefuse(toolRead, map[string]any{keyServer: clitest.DBID, keyPath: "agent.txt"}, "not allowed agents to use")
	agent.mustRefuse(toolRun, map[string]any{keyServer: "nowhere", "command": "id"}, "is not among the servers")

	logged := agent.log.String()
	if !strings.Contains(logged, `msg=run_command server=web-1 command="echo hello; echo trouble >&2; exit 3"`) || !strings.Contains(logged, "msg=write_file server=web-1 path=agent.txt bytes=20") {
		t.Errorf("the calls are not logged:\n%s", logged)
	}
	if strings.Contains(logged, "written by an agent") {
		t.Errorf("a file's content was logged:\n%s", logged)
	}
	// One certificate served every connection: the relay signs at most 10 a minute per person.
	if counts := world.Vault.Counts(); counts.Signed != 1 {
		t.Errorf("certificates signed: %+v", counts)
	}
}

// An agent opens a server it is allowed on a port of its choosing as name:port: the allowlist judges the name, and
// the access service is told the port.
func TestAnAgentChoosesAPort(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	agent := newAgent(t, world, Guard{Allow: []string{"web-*"}})
	ran := agent.mustCall(toolRun, map[string]any{keyServer: clitest.WebName + ":2201", "command": "echo on"})
	if ran["stdout"] != "on\n" {
		t.Errorf("run_command: %v", ran)
	}
	agent.mustRefuse(toolRun, map[string]any{keyServer: clitest.DBName + ":2201", "command": "id"}, "not allowed agents to use")
	if sessions := world.AccessService.Sessions(); len(sessions) != 1 || sessions[0].Port != 2201 || sessions[0].ClientKind != relayclient.KindAgent {
		t.Errorf("recorded: %+v", sessions)
	}
}

func allowedIs(servers []any, name string, allowed bool) bool {
	for _, entry := range servers {
		server, _ := entry.(map[string]any)
		if server["name"] == name {
			return server["allowed"] == allowed
		}
	}
	return false
}

// checkTheAgentIsOnRecord: the access service recorded the session as an agent's, with the certificate the relay
// signed for it; that certificate's key ID is the person's, as the issuer makes it (the kind is a label only).
func checkTheAgentIsOnRecord(t *testing.T, world *clitest.World) {
	t.Helper()
	var sessions []devauth.AccessServiceSession
	deadline := time.Now().Add(5 * time.Second)
	for len(sessions) == 0 && time.Now().Before(deadline) {
		sessions = world.AccessService.Sessions()
		time.Sleep(10 * time.Millisecond)
	}
	if len(sessions) != 1 || sessions[0].ClientKind != relayclient.KindAgent || sessions[0].TargetID != clitest.WebID || !sessions[0].CertificateVerified {
		t.Errorf("recorded: %+v", sessions)
	}
	issued := world.Vault.Certificates()
	if len(issued) != 1 || issued[0].Serial != sessions[0].CertificateSerial {
		t.Errorf("issued: %+v", issued)
	}
}

func TestReadOnlyRefusesWritesAndCommandsThatAreNotReadOnly(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	agent := newAgent(t, world, Guard{Allow: []string{"*"}, ReadOnly: true})
	agent.mustRefuse(toolWrite, map[string]any{keyServer: clitest.WebName, keyPath: "x.txt", "content": "x"}, "read-only")
	for _, command := range []string{"rm -rf notes", "ls; rm hello.txt", "cat hello.txt > copy", "find . -delete", "echo $(id)", "sh -c id"} {
		agent.mustRefuse(toolRun, map[string]any{keyServer: clitest.WebName, "command": command}, "read-only")
	}
	ran := agent.mustCall(toolRun, map[string]any{keyServer: clitest.WebName, "command": "cat hello.txt"})
	if ran["exit_code"] != float64(0) || ran["stdout"] == "" {
		t.Errorf("a read-only command: %v", ran)
	}
	if calls := world.AccessService.Calls(); calls["sessions"] != 1 {
		t.Errorf("a refused call reached the relay: %v", calls)
	}
}

// A tool read-only mode refuses tells the agent the rule the call broke, and the MCP server's log says the same.
func TestReadOnlyRefusalsTellTheRule(t *testing.T) {
	log := &syncBuffer{}
	a := connect(t, New(Options{
		Open:   func(context.Context) (*remote.Account, error) { return nil, errors.New("not reached") },
		Server: exampleServer, Guard: Guard{Allow: []string{"*"}, ReadOnly: true}, Log: log,
	}))
	for command, rule := range map[string]string{
		"grep -r password /etc": `grep "-r" reads whole directory trees or devices`,
		"cat /dev/watchdog":     `"/dev/watchdog" has a "dev" path component`,
		"cat /proc/1/environ":   `"/proc/1/environ" has a "proc" path component`,
		"cat ../secret":         `"../secret" climbs with ..`,
		"cat x | sh":            "the command contains '|'",
	} {
		a.mustRefuse(toolRun, map[string]any{keyServer: clitest.WebName, "command": command}, ReadOnlyRefused+rule)
	}
	a.mustRefuse(toolRead, map[string]any{keyServer: clitest.WebName, keyPath: "/proc/self/root/etc/shadow"}, ReadOnlyRefused+`"/proc/self/root/etc/shadow" has a "proc" path component`)
	a.mustRefuse(toolWrite, map[string]any{keyServer: clitest.WebName, keyPath: "x.txt", "content": "x"}, ReadOnlyRefused+ReadOnlyWriteRefusal)
	logged := log.String()
	for _, want := range []string{"tool=write_file rule=\"" + ReadOnlyWriteRefusal + "\"", "tool=read_file", "reads whole directory trees or devices", "climbs with .."} {
		if !strings.Contains(logged, "msg=\"refused by read-only mode\"") || !strings.Contains(logged, want) {
			t.Errorf("the log does not say %q:\n%s", want, logged)
		}
	}
}

func TestOutputIsCappedAndACommandIsTimedOut(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	agent := newAgent(t, world, Guard{Allow: []string{clitest.WebName}})
	large := agent.mustCall(toolRun, map[string]any{keyServer: clitest.WebName, "command": "head -c 70000 /dev/zero | tr '\\000' a"})
	if stdout, _ := large["stdout"].(string); len(stdout) != OutputLimit || large["stdout_truncated"] != true || large["exit_code"] != float64(0) {
		t.Errorf("large output: %d bytes, truncated %v, exit %v", len(stdout), large["stdout_truncated"], large["exit_code"])
	}
	slow := agent.mustCall(toolRun, map[string]any{keyServer: clitest.WebName, "command": "echo started; sleep 30", "timeout_seconds": 4})
	if slow["timed_out"] != true || slow["exit_code"] != nil || slow["stdout"] != "started\n" {
		t.Errorf("timed out: %v", slow)
	}
	agent.mustRefuse(toolRun, map[string]any{keyServer: clitest.WebName, "command": "id", "timeout_seconds": 601}, "timeout_seconds")
}

func TestWithoutASignInTheToolsSayHowToSignIn(t *testing.T) {
	world := clitest.New(t)
	agent := newAgent(t, world, Guard{Allow: []string{"*"}})
	agent.mustRefuse("list_servers", nil, "shellsetu login --server "+world.Relay)
	agent.mustRefuse(toolRun, map[string]any{keyServer: clitest.WebName, "command": "id"}, "shellsetu login")
	if world.Issuer.Count("authorize") != 0 || world.Issuer.Count("device") != 0 {
		t.Error("the MCP server started a sign-in")
	}
	// Signing in afterwards is enough: the next call reads the stored sign-in.
	world.SignIn(t)
	agent.mustCall("list_servers", nil)
}

func TestANewHostKeyIsRefusedUnlessAllowed(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	first := newAgent(t, world, Guard{Allow: []string{"*"}})
	first.mustCall(toolRun, map[string]any{keyServer: clitest.WebName, "command": "true"})

	cautious := New(Options{
		Open: func(ctx context.Context) (*remote.Account, error) {
			return remote.Open(ctx, remote.Options{Server: world.Relay, Dir: world.Dir, Store: signin.NewStore(world.Dir), Kind: relayclient.KindAgent})
		},
		Server: world.Relay, Guard: Guard{Allow: []string{"*"}},
	})
	serverSide, clientSide := mcp.NewInMemoryTransports()
	if _, err := cautious.Connect(context.Background(), serverSide, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "cautious", Version: "test"}, nil).Connect(context.Background(), clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	cautiousAgent := &agent{t: t, session: session}
	// web-1's key was trusted by the first agent; db-1's was never seen.
	cautiousAgent.mustCall(toolRun, map[string]any{keyServer: clitest.WebName, "command": "true"})
	cautiousAgent.mustRefuse(toolRun, map[string]any{keyServer: clitest.DBName, "command": "true"}, "host key")
}

// Output cut at OutputLimit is cut on a UTF-8 boundary: the start of a character the cut split is dropped, not turned
// into replacement characters that would take the text past the limit. Output that was not cut keeps what it has.
func TestCutOutputEndsOnACharacterBoundary(t *testing.T) {
	cut := append(bytes.Repeat([]byte("a"), OutputLimit-1), "é"[0])
	if text := outputText(cut, true); text != strings.Repeat("a", OutputLimit-1) {
		t.Errorf("cut output ends %q (%d bytes)", text[len(text)-8:], len(text))
	}
	if text := outputText([]byte("€uro"[:2]), true); text != "" {
		t.Errorf("a cut character: %q", text)
	}
	if text := outputText([]byte("done: €"), true); text != "done: €" {
		t.Errorf("a whole last character: %q", text)
	}
	if text := outputText([]byte("bin\xff\xc3"), false); text != "bin��" {
		t.Errorf("output that was not cut: %q", text)
	}
}
