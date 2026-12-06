package sshclient

import (
	"bytes"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Limits of Exec: what a caller may ask for, and what it gets when it asks for nothing.
const (
	DefaultExecMaxBytes = 1 << 20
	MaxExecMaxBytes     = 8 << 20
	DefaultExecTimeout  = 10 * time.Second
	MaxExecTimeout      = 60 * time.Second
	// MaxExecStdin is the most a command is given on its standard input.
	MaxExecStdin = 64 << 10
)

// ExecLimits bounds one Exec: at most MaxBytes of stdout and of stderr each are kept (the rest ends the command), and
// a command still running after Timeout is stopped. Zero means the default; values above the maximum are lowered to
// it.
type ExecLimits struct {
	MaxBytes int
	Timeout  time.Duration
}

func (l ExecLimits) normalized() ExecLimits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultExecMaxBytes
	}
	l.MaxBytes = min(l.MaxBytes, MaxExecMaxBytes)
	if l.Timeout <= 0 {
		l.Timeout = DefaultExecTimeout
	}
	l.Timeout = min(l.Timeout, MaxExecTimeout)
	return l
}

// ExecResult is what a command run with Exec printed and how it ended.
type ExecResult struct {
	Stdout []byte
	Stderr []byte
	// Code is the exit status, or -1 when the server reported none (the command was stopped, or killed by a signal).
	Code int
	// Truncated says that stdout or stderr reached MaxBytes: what is here is its start, and the command was stopped.
	Truncated bool
	// TimedOut says the command ran past ExecLimits.Timeout and was stopped: there is no output and Code is -1.
	TimedOut bool
}

// stopGrace is how long a stopped command's channel gets to close before Exec returns without waiting for it: a
// server that never answers the close must not hold the caller.
const stopGrace = time.Second

// capped keeps the first limit bytes written to it and drops the rest; the first byte past the limit calls full.
type capped struct {
	limit     int
	data      []byte
	truncated bool
	full      func()
}

func (w *capped) Write(p []byte) (int, error) {
	room := w.limit - len(w.data)
	if len(p) > room {
		w.data = append(w.data, p[:max(room, 0)]...)
		if !w.truncated {
			w.truncated = true
			w.full()
		}
		return len(p), nil
	}
	w.data = append(w.data, p...)
	return len(p), nil
}

// Exec runs one command on a session channel of its own on this connection (an SSH "exec" request: no pty, no
// shell of the client's making; the server starts the command the way it starts any, through the user's login shell)
// and returns its output once it has ended. It does not touch the shell of the connection, and needs no second login.
// stdin (at most MaxExecStdin bytes) is the command's standard input, closed after it: the way to hand a command
// values without making them part of the command line.
//
// A command that runs past limits.Timeout is stopped and reported with TimedOut. It fails with CodeError before the
// connection is ready and when the server refuses the channel or the command (sshd's MaxSessions, a restricted
// account); with CodeClosed once the connection has ended. However the server behaves, it returns at most about a
// second after the timeout.
func (c *Conn) Exec(command string, stdin []byte, limits ExecLimits) (*ExecResult, *Error) {
	client := c.sshClient()
	if client == nil || !c.ready.Load() {
		return nil, newError(CodeError, "a command can run only on a connected session")
	}
	if c.ctx.Err() != nil {
		return nil, connectionClosed()
	}
	if len(stdin) > MaxExecStdin {
		return nil, newError(CodeError, "the input for the command is larger than %d bytes", MaxExecStdin)
	}
	limits = limits.normalized()
	session, err := client.NewSession()
	if err != nil {
		return nil, c.execRefused(err)
	}
	defer session.Close()
	var stopping sync.Once
	stop := func() { stopping.Do(func() { _ = session.Close() }) }
	stdout := &capped{limit: limits.MaxBytes, full: stop}
	stderr := &capped{limit: limits.MaxBytes, full: stop}
	session.Stdin, session.Stdout, session.Stderr = bytes.NewReader(stdin), stdout, stderr
	if err := session.Start(command); err != nil {
		return nil, c.execRefused(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- session.Wait() }()
	select {
	case err = <-ended:
	case <-time.After(limits.Timeout):
		stop()
		waitBriefly(ended)
		return &ExecResult{Code: -1, TimedOut: true}, nil
	case <-c.ctx.Done():
		stop()
		waitBriefly(ended)
		return nil, connectionClosed()
	}
	return &ExecResult{Stdout: stdout.data, Stderr: stderr.data, Code: exitCode(err), Truncated: stdout.truncated || stderr.truncated}, nil
}

// waitBriefly waits for a stopped command's channel to end, at most stopGrace. ended is buffered, so the goroutine
// that fills it never blocks.
func waitBriefly(ended <-chan error) {
	select {
	case <-ended:
	case <-time.After(stopGrace):
	}
}

// exitCode is the status Wait reported: 0 for none, the server's status, or -1 when it sent none.
func exitCode(err error) int {
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitStatus()
	default:
		return -1
	}
}

// execRefused says why a command could not be started: a refused channel or request, or a connection that is gone.
func (c *Conn) execRefused(err error) *Error {
	if c.ctx.Err() != nil {
		return connectionClosed()
	}
	var open *ssh.OpenChannelError
	if errors.As(err, &open) {
		return newError(CodeError, "%s refused to open a session: %s", c.opts.Host, open.Message)
	}
	return newError(CodeError, "%s refused to run the command: %s", c.opts.Host, trimLibraryPrefix(err))
}

func connectionClosed() *Error { return newError(CodeClosed, "the connection is closed") }
