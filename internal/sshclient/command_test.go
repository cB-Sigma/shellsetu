package sshclient

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

// commandRun is what a command's connection reported, its two streams apart.
type commandRun struct {
	mu     sync.Mutex
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func (r *commandRun) streams() (string, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stdout.String(), r.stderr.String()
}

// runCommand runs line on the server with its standard error kept apart, sends input and then EOF, and returns the
// run and how the connection ended.
func runCommand(t *testing.T, line string, pty bool, input string) (*commandRun, *Error, *recorder) {
	t.Helper()
	server := startServer(t, devsshd.Options{})
	run := &commandRun{}
	conn, rec := connect(t, server, func(opts *Options) {
		opts.Command, opts.Pty = line, pty
		opts.Data = func(chunk []byte) {
			run.mu.Lock()
			defer run.mu.Unlock()
			run.stdout.Write(chunk)
		}
		opts.Stderr = func(chunk []byte) {
			run.mu.Lock()
			defer run.mu.Unlock()
			run.stderr.Write(chunk)
		}
	})
	if input != "" {
		// A command that reads its input waits for it, so the connection is still there to see ready.
		waitReady(t, rec)
		conn.Write([]byte(input))
	}
	conn.CloseInput()
	return run, waitClosed(t, rec), rec
}

func TestACommandRunsWithItsStreamsApartAndItsExitStatus(t *testing.T) {
	run, reason, rec := runCommand(t, "cat; echo oops >&2; exit 3", false, "hello\n")
	stdout, stderr := run.streams()
	if stdout != "hello\n" || stderr != "oops\n" {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	if reason.Code != CodeExited || reason.ExitStatus == nil || *reason.ExitStatus != 3 {
		t.Errorf("ended with %+v", reason)
	}
	if steps := rec.stepList(); len(steps) == 0 || steps[len(steps)-1] != StepReady {
		t.Errorf("steps %v", steps)
	}
}

func TestACommandWithAPtyHasATerminal(t *testing.T) {
	run, reason, _ := runCommand(t, "test -t 0 && echo terminal", true, "")
	if stdout, _ := run.streams(); !strings.Contains(stdout, "terminal") || reason.ExitStatus == nil || *reason.ExitStatus != 0 {
		t.Errorf("stdout %q, %+v", stdout, reason)
	}
	run, reason, _ = runCommand(t, "test -t 0 || echo none", false, "")
	if stdout, _ := run.streams(); stdout != "none\n" || reason.ExitStatus == nil {
		t.Errorf("without a pty: stdout %q, %+v", stdout, reason)
	}
}

func TestCreateRefusesAFileThatExists(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, func(opts *Options) { opts.NoShell = true })
	waitReady(t, rec)
	files, failure := conn.SFTP()
	must(t, failure)
	name := server.Root + "/created.txt"
	must(t, files.Create(name, []byte("first")))
	if failure := files.Create(name, []byte("second")); failure == nil || failure.Code != CodeSFTPFailed {
		t.Errorf("a second create: %v", failure)
	}
	data, _, _, failure := files.Read(name, 100)
	must(t, failure)
	if string(data) != "first" {
		t.Errorf("the file holds %q", data)
	}
}
