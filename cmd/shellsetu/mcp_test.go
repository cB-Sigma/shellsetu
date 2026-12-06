package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
)

// The test binary stands in for shellsetu when SHELLSETU_TEST_AS_COMMAND is set: it runs main with the arguments after
// "--", so a test can start `shellsetu mcp` as an MCP client does, a process speaking on its standard input and output.
func TestMain(m *testing.M) {
	if os.Getenv("SHELLSETU_TEST_AS_COMMAND") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append([]string{"shellsetu"}, os.Args[i+1:]...)
				break
			}
		}
		main()
		return
	}
	os.Exit(m.Run())
}

func TestMCPOverStandardInputAndOutput(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	command := exec.Command(os.Args[0], "-test.run=^$", "--", "mcp", "--server", world.Relay, "--allow", "web-*", "--accept-new-host-keys")
	command.Env = append(os.Environ(), "SHELLSETU_TEST_AS_COMMAND=1")
	var logged syncBuffer
	command.Stderr = &logged
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil).Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools := map[string]bool{}
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		tools[tool.Name] = strings.Contains(tool.Description, "untrusted")
	}
	for _, name := range []string{"list_servers", "run_command", "read_file", "write_file"} {
		if !tools[name] {
			t.Errorf("tool %s missing, or its description does not warn of untrusted output: %v", name, tools)
		}
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "run_command", Arguments: map[string]any{"server": "web-1", "command": "uname -s"}})
	if err != nil || result.IsError {
		t.Fatalf("run_command: %v %+v", err, result)
	}
	if text := result.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, `"exit_code":0`) {
		t.Errorf("run_command: %s", text)
	}
	if sessions := world.AccessService.Sessions(); len(sessions) != 1 || sessions[0].ClientKind != "agent" {
		t.Errorf("recorded: %+v", sessions)
	}
	_ = session.Close()
	if !strings.Contains(logged.String(), `msg=run_command server=web-1 command="uname -s"`) {
		t.Errorf("standard error:\n%s", logged.String())
	}
}
