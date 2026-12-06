package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
)

// -p is read before or after the server, and only as a port written the one way.
func TestSSHTakesAPort(t *testing.T) {
	cases := map[string]int{
		"-p 2222 web-1 -- uptime": 2222,
		"web-1 -p 2222 -- uptime": 2222,
		"web-1:2222 -- uptime":    0,
		"web-1 -- uptime -p 1":    0,
	}
	for line, want := range cases {
		flags, options := sshFlags(io.Discard)
		if err := parseSSH(flags, options, strings.Fields(line)); err != nil || options.port != want {
			t.Errorf("%s: port %d, %v; want %d", line, options.port, err, want)
		}
	}
	for _, port := range []string{"0", "022", "65536", "ssh", "-1", ""} {
		flags, options := sshFlags(io.Discard)
		if err := parseSSH(flags, options, []string{"-p", port, "web-1"}); err == nil {
			t.Errorf("-p %q: read as %d", port, options.port)
		}
	}
}

// Without sign-in the port chosen goes in the WebSocket's query: the relay dials it and says so.
func TestARelayWithoutSignInOpensAServerOnAChosenPort(t *testing.T) {
	world := clitest.New(t, clitest.Options{NoSignIn: true})
	t.Setenv(envServer, world.Relay)
	keys := t.TempDir()
	if err := world.SSHD.WriteCredentials(keys); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(keys, "id_ed25519")
	for _, args := range [][]string{{"-p", "2222", clitest.WebName}, {clitest.WebName + ":2201"}} {
		args = append(append([]string{"ssh", "--accept-new-host-key", "--identity", identity}, args...), "--", "echo", "in")
		if status, out, said := shellsetu(t, args...); status != 0 || out != "in\n" {
			t.Errorf("%v: %d %q %s", args, status, out, said)
		}
	}
	log := world.RelayLog()
	for _, port := range []string{"2222", "2201"} {
		if !strings.Contains(log, `msg="relay opened" target=`+clitest.WebName+" port="+port) {
			t.Errorf("not opened on %s:\n%s", port, log)
		}
	}
	if status, _, said := shellsetu(t, "ssh", "-p", "2200", clitest.WebName+":2201", "--", "true"); status == 0 || !strings.Contains(said, "-p says 2200") {
		t.Errorf("two ports: %d %s", status, said)
	}
}
