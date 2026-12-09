package remote

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// HostKeyPolicy decides about a host key the known hosts do not already trust: verdict is VerdictNew or
// VerdictChanged (then known is what was trusted). True trusts it, and it is remembered.
type HostKeyPolicy func(server string, key sshclient.HostKey, verdict Verdict, known *KnownHost) bool

// Request is one connection.
type Request struct {
	Target relayclient.Target
	// User is the user name on the server ("root" when empty, as in the page).
	User string
	// Password logs in with a password or the server's questions (Prompt answers them) instead of a key.
	Password bool
	Prompt   func(sshclient.Challenge) ([]string, bool)
	// HostKeys decides about keys that are not trusted yet.
	HostKeys HostKeyPolicy
	// What sshclient.Options says: a command (or a shell), a terminal, files only, and the callbacks. Step,
	// Data and Close may be nil.
	Command    string
	Pty        bool
	NoShell    bool
	Cols, Rows int
	Step       func(sshclient.Step)
	Data       func([]byte)
	Stderr     func([]byte)
	Banner     func(string)
	Close      func(*sshclient.Error)
}

// DefaultUser is the user name a connection logs in as when none is given, as in the page.
const DefaultUser = "root"

// Connect gets the identity (a certificate signed now, or one still good, or the person's own key), a ticket that
// names it and this kind of client, and starts the SSH connection over the relay's WebSocket. Progress and the end
// arrive through the request's callbacks.
func (a *Account) Connect(ctx context.Context, request Request) (*sshclient.Conn, error) {
	identity, claim, err := a.login(ctx, request.Password)
	if err != nil {
		return nil, err
	}
	ticket := ""
	target := request.Target
	if a.Relay.Token != nil {
		var port int
		if ticket, port, err = a.Relay.Ticket(ctx, request.Target.ID, target.ChosenPort(), claim); err != nil {
			return nil, err
		}
		if port != 0 {
			// The port authorized now is the one dialled: its host key is kept by it, whatever the list said.
			target.Port = port
		}
	}
	user, err := a.userFor(request)
	if err != nil {
		return nil, err
	}
	options := sshclient.Options{
		Dial: func(ctx context.Context) (net.Conn, error) {
			return a.Relay.Dial(ctx, target.ID, ticket, target.ChosenPort())
		},
		Host:     target.Name,
		User:     user,
		Identity: identity,
		Command:  request.Command, Pty: request.Pty, NoShell: request.NoShell,
		Cols: max(request.Cols, 80), Rows: max(request.Rows, 24),
		Step: orStep(request.Step),
		// Remembered by name and port, as OpenSSH does: "[name]:port" when the port is not 22.
		HostKey: a.hostKeyCheck(ctx, target, request.HostKeys),
		Data:    orData(request.Data),
		Stderr:  request.Stderr,
		Banner:  request.Banner,
		Close:   orClose(request.Close),
	}
	if request.Password {
		options.Prompt = request.Prompt
		if options.Prompt == nil {
			return nil, errors.New("a password login needs someone to type the password")
		}
	}
	return sshclient.Connect(options), nil
}

// userFor is the user a connection logs in as: the one asked for; for an agent's account (ForAgent) the certificate's
// one principal; otherwise DefaultUser.
func (a *Account) userFor(request Request) (string, error) {
	switch {
	case request.User != "":
		return request.User, nil
	case !a.certificateUser:
		return DefaultUser, nil
	}
	if principal := a.certificatePrincipal(); principal != "" {
		return principal, nil
	}
	return "", errors.New("the relay signed a certificate without exactly one principal: there is no user to log in as")
}

func orStep(step func(sshclient.Step)) func(sshclient.Step) {
	if step == nil {
		return func(sshclient.Step) {
			// No caller wants the steps: drop them.
		}
	}
	return step
}

func orData(data func([]byte)) func([]byte) {
	if data == nil {
		return func([]byte) {
			// No caller wants the output: drop it.
		}
	}
	return data
}

func orClose(closed func(*sshclient.Error)) func(*sshclient.Error) {
	if closed == nil {
		return func(*sshclient.Error) {
			// No caller wants to hear of the close: nothing to do.
		}
	}
	return closed
}

// hostKeyCheck trusts what the known hosts trust, puts anything else to the policy, and remembers what it accepts.
// The key is looked up under the target's known-hosts name (relayclient.Target.KnownHostsKeys) and, when nothing is
// kept there, under the name a personal connection's key was kept under before ports existed: one trusted there is
// trusted, and kept under the new name from then on, without a question.
func (a *Account) hostKeyCheck(ctx context.Context, target relayclient.Target, policy HostKeyPolicy) func(sshclient.HostKey) bool {
	names := target.KnownHostsKeys()
	name := names.Key
	return func(key sshclient.HostKey) bool {
		verdict, known, err := a.knownHost(ctx, names, key)
		if err != nil || policy == nil {
			return err == nil && verdict == VerdictTrusted
		}
		if verdict == VerdictTrusted {
			return true
		}
		if !policy(name, key, verdict, known) {
			return false
		}
		return a.KnownHosts.Trust(name, key) == nil
	}
}

// knownHost is what the known hosts say about key under names.Key or, when nothing is kept there, under names.Legacy.
// A key that matches what is kept under Legacy is trusted and moved to Key (the old entry is removed unless a listed
// server is called that). One that does not match is a changed key when Legacy is this server's own, and otherwise a
// new one: a listed server's key under a personal connection's old name says nothing about it.
func (a *Account) knownHost(ctx context.Context, names relayclient.KnownHostsNames, key sshclient.HostKey) (Verdict, *KnownHost, error) {
	verdict, known, err := a.KnownHosts.Check(names.Key, key)
	if err != nil || verdict != VerdictNew || names.Legacy == "" {
		return verdict, known, err
	}
	verdict, known, err = a.KnownHosts.Check(names.Legacy, key)
	switch {
	case err != nil:
		return verdict, known, err
	case verdict == VerdictTrusted:
		if err := a.KnownHosts.Trust(names.Key, key); err != nil {
			return verdict, known, err
		}
		if names.LegacyIsThisServer || !a.listedAs(ctx, names.Legacy) {
			_, _ = a.KnownHosts.Forget(names.Legacy)
		}
		return verdict, known, nil
	case names.LegacyIsThisServer:
		return verdict, known, nil
	}
	return VerdictNew, nil, nil
}

// listedAs reports whether a listed server is called name; true when the list cannot be read (nothing is removed).
func (a *Account) listedAs(ctx context.Context, name string) bool {
	targets, err := a.Relay.Targets(ctx)
	if err != nil {
		return true
	}
	for _, target := range targets {
		if !relayclient.IsPersonal(target) && target.Name == name {
			return true
		}
	}
	return false
}

// Result is what a command did: its output (each stream at most the limit asked for), and how it ended.
type Result struct {
	Stdout, Stderr                   []byte
	StdoutTruncated, StderrTruncated bool
	// ExitCode is the command's exit status; nil when the server reported none (killed, or timed out).
	ExitCode *int
	TimedOut bool
}

// capped is output kept up to a limit.
type capped struct {
	limit     int
	data      []byte
	truncated bool
}

func (c *capped) add(chunk []byte) {
	room := c.limit - len(c.data)
	if len(chunk) > room {
		chunk, c.truncated = chunk[:max(room, 0)], true
	}
	c.data = append(c.data, chunk...)
}

// Run runs command on the server in a connection of its own, without a terminal unless pty, and returns its output
// (each stream at most limit bytes) and exit status. After timeout the connection is closed and the result says so.
func (a *Account) Run(ctx context.Context, request Request, limit int, timeout time.Duration) (Result, error) {
	if strings.TrimSpace(request.Command) == "" {
		// An empty command would be a login shell with a terminal.
		return Result{}, errors.New("there is no command to run")
	}
	var mu sync.Mutex
	stdout, stderr := &capped{limit: limit}, &capped{limit: limit}
	ended := make(chan *sshclient.Error, 1)
	request.Data = func(chunk []byte) { mu.Lock(); stdout.add(chunk); mu.Unlock() }
	request.Stderr = func(chunk []byte) { mu.Lock(); stderr.add(chunk); mu.Unlock() }
	request.Close = func(reason *sshclient.Error) { ended <- reason }
	request.NoShell = false
	conn, err := a.Connect(ctx, request)
	if err != nil {
		return Result{}, err
	}
	// The command gets no input.
	conn.CloseInput()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var reason *sshclient.Error
	timedOut := false
	select {
	case reason = <-ended:
	case <-timer.C:
		timedOut = true
	case <-ctx.Done():
		conn.Close()
		return Result{}, ctx.Err()
	}
	if timedOut {
		conn.Close()
		reason = <-ended
	}
	mu.Lock()
	defer mu.Unlock()
	result := Result{
		Stdout: stdout.data, Stderr: stderr.data, StdoutTruncated: stdout.truncated, StderrTruncated: stderr.truncated,
		TimedOut: timedOut,
	}
	if timedOut || reason.Code == sshclient.CodeExited {
		if reason.ExitStatus != nil && !timedOut {
			code := *reason.ExitStatus
			result.ExitCode = &code
		}
		return result, nil
	}
	return result, Explain(reason)
}

// Files opens a connection for files only (no shell or pty on the server) and gives its SFTP to use; the connection
// is closed when use returns.
func (a *Account) Files(ctx context.Context, request Request, use func(*sshclient.SFTP) error) error {
	ready := make(chan struct{})
	ended := make(chan *sshclient.Error, 1)
	var once sync.Once
	request.NoShell, request.Command = true, ""
	request.Step = func(step sshclient.Step) {
		if step == sshclient.StepReady {
			once.Do(func() { close(ready) })
		}
	}
	request.Close = func(reason *sshclient.Error) { ended <- reason }
	conn, err := a.Connect(ctx, request)
	if err != nil {
		return err
	}
	defer conn.Close()
	select {
	case <-ready:
	case reason := <-ended:
		return Explain(reason)
	case <-ctx.Done():
		return ctx.Err()
	}
	files, failure := conn.SFTP()
	if failure != nil {
		return Explain(failure)
	}
	return use(files)
}

// Explain turns how a connection ended into a sentence. A refused host key is said with what to do.
func Explain(reason *sshclient.Error) error {
	if reason == nil {
		return errors.New("the connection ended")
	}
	switch reason.Code {
	case sshclient.CodeHostKeyRejected:
		return fmt.Errorf("%s: it is new to this computer or differs from the one trusted before; check it with `shellsetu ssh` and trust it there", reason.Message)
	case sshclient.CodeAuthFailed:
		return fmt.Errorf("%s (is the certificate's principal a user on that server?)", reason.Message)
	}
	return errors.New(reason.Message)
}
