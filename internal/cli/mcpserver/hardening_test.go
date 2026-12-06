package mcpserver

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
)

const personalAddress = "10.0.0.5"

// Personal connections are not the access service's to authorize or record: an agent gets none, whatever --allow
// says, even where the relay allows them for people.
func TestAnAgentNeverOpensAPersonalConnection(t *testing.T) {
	world := clitest.New(t, clitest.Options{PersonalNetworks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	world.SignIn(t)
	agent := newAgent(t, world, Guard{Allow: []string{"*", "a*"}})
	for _, tool := range []string{toolRun, toolRead} {
		agent.mustRefuse(tool, map[string]any{keyServer: personalAddress, "command": "id", keyPath: "x"}, "")
	}
	if sessions := world.AccessService.Sessions(); len(sessions) != 0 {
		t.Errorf("sessions: %+v", sessions)
	}
	guard := Guard{Allow: []string{"*", "a*", "addr:*"}}
	if guard.Allowed(relayclient.Target{ID: "addr:" + personalAddress, Name: personalAddress}) {
		t.Error("an address is allowed")
	}
}

func TestAnEmptyCommandIsRefused(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	agent := newAgent(t, world, Guard{Allow: []string{"*"}})
	for _, command := range []string{"", "   ", "\t\n"} {
		agent.mustRefuse(toolRun, map[string]any{keyServer: clitest.WebName, "command": command}, "empty")
	}
	if world.SSHD.Shells() != 0 {
		t.Error("a shell was started")
	}
}

// The SDK recovers from nothing: a panic in a tool would end the server. It is a failed call instead.
func TestAPanicInAToolIsAFailedCall(t *testing.T) {
	calls := 0
	server := New(Options{
		Open: func(context.Context) (*remote.Account, error) {
			calls++
			if calls == 1 {
				panic("boom")
			}
			return nil, errors.New("the second call answers")
		},
		Server: exampleServer, Guard: Guard{Allow: []string{"*"}},
	})
	a := connect(t, server)
	a.mustRefuse("list_servers", nil, "failed unexpectedly")
	a.mustRefuse("list_servers", nil, "the second call answers")
}

// write_file replaces the file in place: a call that failed unexpectedly says the file may be partly written.
func TestAPanicInWriteFileSaysTheFileMayBePartlyWritten(t *testing.T) {
	server := New(Options{
		Open:   func(context.Context) (*remote.Account, error) { panic("boom") },
		Server: exampleServer, Guard: Guard{Allow: []string{"*"}},
	})
	a := connect(t, server)
	a.mustRefuse(toolWrite, map[string]any{keyServer: clitest.WebName, keyPath: "x", "content": "y"}, "may be partly written")
	a.mustRefuse(toolRead, map[string]any{keyServer: clitest.WebName, keyPath: "x"}, "it was not completed")
}

// A write_file cut off during the call (the agent gave up, or the call's time ran out) says the file may be partly
// written; a refusal before anything was cut off, or a create_only call (a new file, written whole or not at all), does
// not.
func TestAWriteCutOffSaysTheFileMayBePartlyWritten(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &Server{options: Options{
		Open: func(context.Context) (*remote.Account, error) {
			cancel()
			return nil, errors.New("cut off")
		},
		Server: exampleServer, Guard: Guard{Allow: []string{"*"}},
	}}
	server.logger = slog.New(slog.DiscardHandler)
	input := WriteInput{Server: clitest.WebName, Path: "x", Content: "y"}
	if _, _, err := server.writeFile(ctx, nil, input); err == nil || !strings.Contains(err.Error(), "cut off; the file may be partly written") {
		t.Errorf("cut off: %v", err)
	}
	input.CreateOnly = true
	if _, _, err := server.writeFile(ctx, nil, input); err == nil || strings.Contains(err.Error(), "partly") {
		t.Errorf("create_only cut off: %v", err)
	}
	if _, _, err := server.writeFile(context.Background(), nil, WriteInput{Server: clitest.WebName, Path: "x"}); err == nil || strings.Contains(err.Error(), "partly") {
		t.Errorf("not cut off: %v", err)
	}
}

// Read-only mode reads no device: opening one can act (/dev/watchdog).
func TestReadOnlyReadsNoDevice(t *testing.T) {
	server := New(Options{
		Open:   func(context.Context) (*remote.Account, error) { return nil, errors.New("not reached") },
		Server: exampleServer, Guard: Guard{Allow: []string{"*"}, ReadOnly: true},
	})
	a := connect(t, server)
	for _, name := range []string{"/dev/watchdog", "//dev/../dev/watchdog", "/./dev/sda", "../../dev/watchdog",
		"/proc/self/root/dev/watchdog", "/proc/1/root/dev/mem", "/proc/self/cwd/../../dev/watchdog", " /dev/x", "dev/watchdog",
		"/proc/self/fd/0", "/DEV/watchdog", "/sys/class/watchdog/watchdog0/../../../../dev/watchdog"} {
		a.mustRefuse(toolRead, map[string]any{keyServer: clitest.WebName, keyPath: name}, ReadOnlyRefused+strconv.Quote(strings.TrimSpace(name)))
	}
	a.mustRefuse(toolRead, map[string]any{keyServer: clitest.WebName, keyPath: "/etc/hostname"}, "not reached")
}

// exampleServer is a relay address the tests never reach.
const exampleServer = "https://ssh.example.test"

// connect is an agent connected to server in memory.
func connect(t *testing.T, server *mcp.Server) *agent {
	t.Helper()
	serverSide, clientSide := mcp.NewInMemoryTransports()
	if _, err := server.Connect(context.Background(), serverSide, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "t"}, nil).Connect(context.Background(), clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return &agent{t: t, session: session}
}

func TestEveryCallIsBounded(t *testing.T) {
	slow := guarded(nil, 50*time.Millisecond, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, struct{}, error) {
		<-ctx.Done()
		return nil, struct{}{}, ctx.Err()
	}, notCompleted)
	started := time.Now()
	if _, _, err := slow(context.Background(), nil, struct{}{}); !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 5*time.Second {
		t.Errorf("%v after %s", err, time.Since(started))
	}
}
