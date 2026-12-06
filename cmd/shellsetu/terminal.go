package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/term"

	"github.com/cb-sigma/shellsetu/internal/cli/clitext"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// terminal is shellsetu ssh's side of the person's terminal: questions, the raw mode of a shell, and the session's
// input and output.
type terminal struct {
	in     *os.File
	out    io.Writer
	errOut io.Writer
}

func newTerminal(in *os.File, out, errOut io.Writer) *terminal {
	return &terminal{in: in, out: out, errOut: errOut}
}

// interactive reports whether standard input is a terminal someone types into.
func (t *terminal) interactive() bool { return term.IsTerminal(int(t.in.Fd())) }

// errNoTerminal: a question needs someone to answer it.
var errNoTerminal = errors.New("a question needs a terminal to be answered in")

// readHidden reads one line without showing it.
func (t *terminal) readHidden(question string) (string, error) {
	if !t.interactive() {
		return "", errNoTerminal
	}
	fmt.Fprint(t.errOut, question)
	answer, err := term.ReadPassword(int(t.in.Fd()))
	fmt.Fprintln(t.errOut)
	return string(answer), err
}

// readLine reads one line as it is typed (shown). It reads byte by byte, so nothing meant for the session is taken.
func (t *terminal) readLine(question string) (string, error) {
	if !t.interactive() {
		return "", errNoTerminal
	}
	fmt.Fprint(t.errOut, question)
	var line []byte
	one := make([]byte, 1)
	for {
		n, err := t.in.Read(one)
		if n == 1 && one[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		if n == 1 {
			line = append(line, one[0])
		}
		if err != nil {
			return string(line), err
		}
	}
}

// passphrase asks for a key's passphrase.
func (t *terminal) passphrase() (string, error) {
	return t.readHidden("Passphrase for the key: ")
}

// printable is text a server sent, with control characters that could drive the terminal shown instead.
func printable(text string) string { return clitext.Printable(text) }

// prompter answers a server's login questions on the terminal: a password (hidden), or the server's own questions,
// shown in its words, hidden unless the server says they may be shown.
func (t *terminal) prompter(user, host string) func(sshclient.Challenge) ([]string, bool) {
	return func(challenge sshclient.Challenge) ([]string, bool) {
		if challenge.Kind == sshclient.ChallengePassword {
			answer, err := t.readHidden(fmt.Sprintf("Password for %s@%s: ", user, host))
			return []string{answer}, err == nil
		}
		for _, text := range []string{challenge.Name, challenge.Instruction} {
			if text = strings.TrimSpace(printable(text)); text != "" {
				fmt.Fprintln(t.errOut, text)
			}
		}
		answers := make([]string, 0, len(challenge.Questions))
		for _, question := range challenge.Questions {
			read := t.readHidden
			if question.Echo {
				read = t.readLine
			}
			answer, err := read(printable(question.Text))
			if err != nil {
				return nil, false
			}
			answers = append(answers, answer)
		}
		return answers, true
	}
}

// hostKeyPolicy is shellsetu ssh's answer to a host key the known hosts do not trust: a changed key is refused with a
// warning; a new one is shown and, unless acceptNew, asked about.
func (t *terminal) hostKeyPolicy(acceptNew bool) remote.HostKeyPolicy {
	return func(server string, key sshclient.HostKey, verdict remote.Verdict, known *remote.KnownHost) bool {
		if verdict == remote.VerdictChanged {
			t.warnChanged(server, key, known)
			return false
		}
		fmt.Fprintf(t.errOut, "%s presents a host key this computer has not seen before:\n  %s\n", server, describeKey(key))
		switch {
		case acceptNew:
			fmt.Fprintln(t.errOut, "Trusted (--accept-new-host-key).")
			return true
		case !t.interactive():
			fmt.Fprintln(t.errOut, "Not trusted: check the fingerprint, then connect again with --accept-new-host-key.")
			return false
		}
		answer, err := t.readLine("Trust this key and connect? [y/N] ")
		return err == nil && strings.EqualFold(strings.TrimSpace(answer), "y")
	}
}

func describeKey(key sshclient.HostKey) string {
	if key.IsCertificate {
		return fmt.Sprintf("%s %s, a host certificate signed by the CA %s", key.Type, key.Fingerprint, key.CAFingerprint)
	}
	return key.Type + " " + key.Fingerprint
}

func (t *terminal) warnChanged(server string, key sshclient.HostKey, known *remote.KnownHost) {
	was := known.Type + " " + known.Fingerprint
	if known.CAFingerprint != "" {
		was = "a host certificate signed by the CA " + known.CAFingerprint
	}
	fmt.Fprintf(t.errOut, "WARNING: the host key of %s has changed.\n  It was: %s\n  It is:  %s\n"+
		"Someone may be intercepting the connection, or the server was reinstalled. Nothing was sent to it.\n"+
		"If the change is expected, run `shellsetu forget-host %s` and connect again.\n", server, was, describeKey(key), server)
}

// session runs one connection to its end: a shell (raw terminal, resize) or a command (its streams, its exit
// status).
func (t *terminal) session(ctx context.Context, account *remote.Account, target relayclient.Target, options *sshOptions) error {
	interactive := options.command == "" || (*options.pty && options.stdinTerminal)
	request := options.request(target, t)
	request.Prompt = t.prompter(*options.user, target.Name)
	request.Cols, request.Rows = t.size()
	ready, ended := make(chan struct{}), make(chan *sshclient.Error, 1)
	var once sync.Once
	userStep := request.Step
	request.Step = func(step sshclient.Step) {
		if userStep != nil {
			userStep(step)
		}
		if step == sshclient.StepReady {
			once.Do(func() { close(ready) })
		}
	}
	request.Data = func(chunk []byte) { _, _ = t.out.Write(chunk) }
	if !interactive {
		request.Stderr = func(chunk []byte) { _, _ = t.errOut.Write(chunk) }
	}
	request.Close = func(reason *sshclient.Error) { ended <- reason }
	conn, err := account.Connect(ctx, request)
	if err != nil {
		return err
	}
	select {
	case <-ready:
	case reason := <-ended:
		return outcome(reason)
	case <-ctx.Done():
		conn.Close()
		return ctx.Err()
	}
	if interactive && options.stdinTerminal {
		restore, err := t.raw(ctx, conn)
		if err != nil {
			conn.Close()
			return err
		}
		defer restore()
	}
	go t.pumpInput(conn)
	select {
	case reason := <-ended:
		return outcome(reason)
	case <-ctx.Done():
		conn.Close()
		<-ended
		return ctx.Err()
	}
}

// raw puts the terminal in raw mode and follows its size; restore undoes both.
func (t *terminal) raw(ctx context.Context, conn *sshclient.Conn) (func(), error) {
	state, err := term.MakeRaw(int(t.in.Fd()))
	if err != nil {
		return nil, fmt.Errorf("the terminal cannot be put in raw mode: %w", err)
	}
	watchCtx, stop := context.WithCancel(ctx)
	go watchSize(watchCtx, t.size, conn.Resize)
	return func() {
		stop()
		_ = term.Restore(int(t.in.Fd()), state)
	}, nil
}

// size is the terminal's size: of the output, or of the input when the output is not the terminal (piped to tee),
// or 80 by 24 when neither is one.
func (t *terminal) size() (int, int) {
	files := []*os.File{t.in}
	if file, ok := t.out.(*os.File); ok {
		files = append([]*os.File{file}, files...)
	}
	for _, file := range files {
		if cols, rows, err := term.GetSize(int(file.Fd())); err == nil {
			return cols, rows
		}
	}
	return 80, 24
}

// pumpInput sends what is typed (or piped in) to the session, and the end of the input when it ends.
func (t *terminal) pumpInput(conn *sshclient.Conn) {
	buffer := make([]byte, 32<<10)
	for {
		n, err := t.in.Read(buffer)
		if n > 0 {
			conn.Write(append([]byte(nil), buffer[:n]...))
		}
		if err != nil {
			conn.CloseInput()
			return
		}
	}
}

// outcome is how a session ended, as shellsetu's own result: the remote exit status, or the reason it could not run.
func outcome(reason *sshclient.Error) error {
	if reason.Code != sshclient.CodeExited {
		return &connectionError{err: remote.Explain(reason)}
	}
	if reason.ExitStatus == nil {
		return exitCode(exitConnection)
	}
	if *reason.ExitStatus == 0 {
		return nil
	}
	return exitCode(*reason.ExitStatus)
}
