package sshclient

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

func TestExecRunsACommandBesideTheShell(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)

	result, failure := conn.Exec("echo out-$((6*7)); echo err >&2; exit 3", nil, ExecLimits{})
	if failure != nil {
		t.Fatal(failure)
	}
	if string(result.Stdout) != "out-42\n" || string(result.Stderr) != "err\n" || result.Code != 3 || result.Truncated {
		t.Errorf("result = stdout %q, stderr %q, code %d, truncated %v", result.Stdout, result.Stderr, result.Code, result.Truncated)
	}
	// The shell is untouched: it still answers, and nothing the command printed reached it.
	conn.Write([]byte("echo shell-$((40+2))\n"))
	waitFor(t, "the shell's answer", func() bool { return strings.Contains(rec.text(), "shell-42") })
	if strings.Contains(rec.text(), "out-42") {
		t.Error("the command's output reached the terminal")
	}
	if got := server.Commands(); len(got) != 1 || got[0] != "echo out-$((6*7)); echo err >&2; exit 3" {
		t.Errorf("the server ran %q", got)
	}
	// A second connection that runs nothing is counted on its own.
	_, other := connect(t, server, nil)
	waitReady(t, other)
	if got := server.ExecRequests(); len(got) != 2 || got[0] != 1 || got[1] != 0 {
		t.Errorf("exec requests per connection = %v, want [1 0]", got)
	}
}

func TestExecGivesTheCommandItsInputOnStdin(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)
	const script = `IFS= read -r a; IFS= read -r b; printf '[%s][%s]' "$a" "$b"`
	result, failure := conn.Exec(script, []byte("it's $(touch x)\n`y` \"z\"\n"), ExecLimits{})
	if failure != nil || string(result.Stdout) != "[it's $(touch x)][`y` \"z\"]" {
		t.Errorf("result = %+v, %v", result, failure)
	}
	if _, err := os.Stat(filepath.Join(server.Root, "x")); err == nil {
		t.Error("the input was run")
	}
	if got := server.Commands(); len(got) != 1 || got[0] != script {
		t.Errorf("the command line was %q", got)
	}
	if _, failure := conn.Exec(script, make([]byte, MaxExecStdin+1), ExecLimits{}); failure == nil || failure.Code != CodeError {
		t.Errorf("too much input: %v", failure)
	}
}

func TestExecKeepsToItsLimits(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)

	// Endless output: the first MaxBytes are kept and the command is stopped.
	started := time.Now()
	result, failure := conn.Exec("while :; do echo 0123456789; done", nil, ExecLimits{MaxBytes: 1000, Timeout: 5 * time.Second})
	if failure != nil {
		t.Fatal(failure)
	}
	if len(result.Stdout) != 1000 || !result.Truncated || result.Code != -1 || time.Since(started) > 4*time.Second {
		t.Errorf("result = %d bytes, truncated %v, code %d, after %s", len(result.Stdout), result.Truncated, result.Code, time.Since(started))
	}

	// A command that runs too long is stopped and reported.
	started = time.Now()
	if slow, failure := conn.Exec("sleep 5", nil, ExecLimits{Timeout: 200 * time.Millisecond}); failure != nil || !slow.TimedOut || slow.Code != -1 || len(slow.Stdout) != 0 {
		t.Errorf("a slow command: %+v, %v", slow, failure)
	}
	if time.Since(started) > 3*time.Second {
		t.Errorf("the timeout took %s", time.Since(started))
	}

	// Limits above the maximum are lowered to it; nothing asked for is the default.
	if got := (ExecLimits{MaxBytes: 1 << 40, Timeout: time.Hour}).normalized(); got.MaxBytes != MaxExecMaxBytes || got.Timeout != MaxExecTimeout {
		t.Errorf("normalized = %+v", got)
	}
	if got := (ExecLimits{}).normalized(); got.MaxBytes != DefaultExecMaxBytes || got.Timeout != DefaultExecTimeout {
		t.Errorf("defaults = %+v", got)
	}
}

// noop is a command that does nothing, for tests of whether a command runs at all.
const noop = "true"

func TestExecRefusedBeforeReadyAfterCloseAndPastMaxSessions(t *testing.T) {
	// The shell's channel is the one session sshd allows: a second is refused, and says so.
	server := startServer(t, devsshd.Options{MaxSessions: 1})
	conn, rec := connect(t, server, nil)
	if _, failure := conn.Exec(noop, nil, ExecLimits{}); failure == nil || failure.Code != CodeError {
		t.Errorf("before ready: %v", failure)
	}
	waitReady(t, rec)
	if _, failure := conn.Exec(noop, nil, ExecLimits{}); failure == nil || failure.Code != CodeError || !strings.Contains(failure.Message, "refused to open a session") {
		t.Errorf("past MaxSessions: %v", failure)
	}
	if len(server.Commands()) != 0 {
		t.Errorf("a refused session ran %q", server.Commands())
	}
	conn.Close()
	waitClosed(t, rec)
	if _, failure := conn.Exec(noop, nil, ExecLimits{}); failure == nil || failure.Code != CodeClosed {
		t.Errorf("after close: %v", failure)
	}
}

func TestExecOnAFilesConnectionAndWithBuiltinsOnly(t *testing.T) {
	empty := t.TempDir()
	server := startServer(t, devsshd.Options{ExecPath: empty, History: "ls -la\ncd /tmp\n"})
	conn, rec := connect(t, server, func(o *Options) { o.NoShell = true })
	waitReady(t, rec)

	// With nothing on PATH, a program fails and the shell's builtins still work.
	result, failure := conn.Exec("cat .bash_history", nil, ExecLimits{})
	if failure != nil || result.Code != 127 {
		t.Errorf("a program with an empty PATH: %+v, %v", result, failure)
	}
	result, failure = conn.Exec(`while IFS= read -r line; do printf '[%s]' "$line"; done < "$HOME/.bash_history"`, nil, ExecLimits{})
	if failure != nil || string(result.Stdout) != "[ls -la][cd /tmp]" || result.Code != 0 {
		t.Errorf("builtins: %+v, %v", result, failure)
	}
}

func TestDevServerFakeSudo(t *testing.T) {
	server := startServer(t, devsshd.Options{SudoPassword: "s3cret pass"})
	if info, err := os.Stat(filepath.Join(server.Root, "bin", "fakesudo")); err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("bin/fakesudo: %v", err)
	}
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)
	conn.Write([]byte("bin/fakesudo\n"))
	waitFor(t, "the password prompt", func() bool { return strings.Contains(rec.text(), "[sudo] password for root: ") })
	conn.Write([]byte("s3cret pass\n"))
	waitFor(t, "the answer", func() bool { return strings.Contains(rec.text(), "fakesudo: accepted") })
	if strings.Contains(rec.text(), "s3cret") {
		t.Error("the password was echoed")
	}
}

// muting passes bytes from the server until mute is set, and then swallows them: a server that has stopped answering,
// as one that never answers a channel's close would look.
type muting struct {
	net.Conn
	mute atomic.Bool
}

func (m *muting) Read(p []byte) (int, error) {
	for {
		n, err := m.Conn.Read(p)
		if err != nil || !m.mute.Load() {
			return n, err
		}
	}
}

func TestExecReturnsSoonAfterItsTimeoutWhateverTheServerDoes(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	transport := &muting{}
	conn, rec := connect(t, server, func(o *Options) {
		o.Dial = func(ctx context.Context) (net.Conn, error) {
			var dialer net.Dialer
			c, err := dialer.DialContext(ctx, "tcp", server.Addr.String())
			transport.Conn = c
			return transport, err
		}
	})
	waitReady(t, rec)
	done := make(chan *ExecResult, 1)
	started := time.Now()
	go func() {
		result, _ := conn.Exec("sleep 30", nil, ExecLimits{Timeout: 500 * time.Millisecond})
		done <- result
	}()
	waitFor(t, "the server to start the command", func() bool { return len(server.Commands()) == 1 })
	time.Sleep(100 * time.Millisecond)
	// From here on nothing the server sends arrives: not the exit, not the answer to the close.
	transport.mute.Store(true)
	select {
	case result := <-done:
		if result == nil || !result.TimedOut || time.Since(started) > 3*time.Second {
			t.Errorf("result %+v after %s", result, time.Since(started))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Exec still waits for a server that does not answer")
	}
}

func TestLookupsAreFixedDocumentedAndNamedOnly(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "docs", "GUIDE.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"history", "paths"} {
		command, known := LookupCommand(id)
		if !known || !strings.HasSuffix(command, " # webssh-suggest") || strings.Contains(command, "`") {
			t.Errorf("%s: %q", id, command)
		}
		if !strings.Contains(string(readme), command) || !strings.Contains(string(readme), strings.ToUpper(hex.EncodeToString([]byte(command)))) {
			t.Errorf("the guide does not give the %s lookup exactly, and its hex", id)
		}
	}
	for _, id := range []string{"", "History", "sh", "history ", "paths;rm"} {
		if _, known := LookupCommand(id); known {
			t.Errorf("%q is a lookup", id)
		}
	}
	// The documented audit view hides an event only when its SYSCALL record's exe is a login shell.
	if !strings.Contains(string(readme), `exe !~ "^/(usr/)?bin/(bash|sh|dash|zsh)$"`) {
		t.Error("the guide's audit view does not require exe to be a login shell")
	}
}

// lookupFixture is what the page sends for a few lookups, from testdata/lookup-stdin.json.
func lookupFixture(t *testing.T) []struct{ ID, Stdin string } {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "lookup-stdin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Lookups []struct{ ID, Stdin string }
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Lookups) == 0 {
		t.Fatalf("lookup fixture: %v", err)
	}
	return fixture.Lookups
}

func TestLookupStdin(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)

	// Exactly what web/src/suggest/lookup.ts sends: the fixture is its output (lookup.test.ts checks that it is).
	for _, ok := range lookupFixture(t) {
		if problem := lookupStdinProblem(ok.ID, []byte(ok.Stdin)); problem != "" {
			t.Errorf("%s %q refused: %s", ok.ID, ok.Stdin, problem)
		}
	}
	refused := []struct{ id, stdin string }{
		{"paths", "abs\n/x/\ncmd\n"},
		{"paths", "#abs\n#/x/\ncmd\n"},
		{"paths", "#abs\n/x/\n#p\n"},
		{"paths", "#abs\n#/x/\n#p\n#extra\n"},
		{"paths", "#abs\n#/x/\n"},
		{"paths", "#abs\n#/x/\n#p"},
		{"paths", "#other\n#/x/\n#p\n"},
		{"paths", "#abs\n#/x/\r\n#p\n"},
		{"paths", "#abs\n#/x/\n#p\x1b[2J\n"},
		{"paths", "#abs\n#/x/\n#p\u0085\n"},
		{"paths", "#abs\n#/x/\n#\xff\n"},
		{"paths", "#abs\n#" + strings.Repeat("a", 9000) + "\n#p\n"},
		{"history", "#5\nsentinel\n"},
		{"history", "#x\n"},
		{"history", "#1234567\n"},
		{"history", "2000\n"},
		{"history", ""},
	}
	for _, bad := range refused {
		if _, failure := conn.Lookup(bad.id, []byte(bad.stdin), ExecLimits{}); failure == nil || failure.Code != CodeError {
			t.Errorf("%s %q was run: %v", bad.id, bad.stdin, failure)
		}
	}
	if _, failure := conn.Lookup("sh", []byte("#2000\n"), ExecLimits{}); failure == nil {
		t.Error("an unknown lookup was run")
	}
	// Nothing refused reached the server: no channel was opened for it.
	if got := server.ExecRequests(); len(got) != 1 || got[0] != 0 {
		t.Errorf("exec requests = %v", got)
	}
	result, failure := conn.Lookup("history", []byte("#2000\n"), ExecLimits{})
	if failure != nil || result.Code != 0 || server.ExecRequests()[0] != 1 {
		t.Errorf("a valid lookup: %+v, %v, %v", result, failure, server.ExecRequests())
	}
}
