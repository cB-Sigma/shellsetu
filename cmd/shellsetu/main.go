// Command shellsetu is ShellSetu's command-line client: it does on the person's own machine what the page does in the
// browser. It signs in at the issuer the relay names (`shellsetu login`), lists the servers the person may open
// (`shellsetu ls`), and opens SSH sessions through the relay (`shellsetu ssh`) with a key made in memory that the relay has
// signed; the relay only carries encrypted bytes, and no private key is written anywhere. `shellsetu mcp` serves the
// same to AI agents over the Model Context Protocol.
//
// See docs/GUIDE.md, "Command-line client and MCP server".
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/cb-sigma/shellsetu/internal/cli/clitext"
)

// version is set at build time: -ldflags "-X main.version=...".
var version = "dev"

// userAgent names this program in its requests to the relay.
func userAgent() string { return "shellsetu/" + version }

// exitFailure is the exit status of shellsetu itself failing; exitConnection that of a connection that could not be
// made or was lost (as ssh does).
const (
	exitFailure    = 1
	exitUsage      = 2
	exitConnection = 255
)

// errUsage is a mistake on the command line; the message has been printed with the usage.
var errUsage = errors.New("usage")

// exitCode carries a remote command's exit status out of run.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

const usage = `shellsetu: ShellSetu (SSH through your relay) from a terminal, and for AI agents (MCP)

Usage:
  shellsetu login --server https://ssh.example.com [--device] [--agent]
  shellsetu logout [--server URL]
  shellsetu ls [--server URL]
  shellsetu ssh [options] <server> [-- command...]
  shellsetu forget-host [--server URL] <server>
  shellsetu mcp [--server URL] --allow <patterns> [--read-only] [--user name] [--identity file]
  shellsetu mcp serve --http <host:port> --relay URL --resource URL [options]   (the remote MCP service, WAG)
  shellsetu hash-secret < secret   (the hash of an ID-JAG client's secret, for IDJAG_CONFIG)
  shellsetu version

<server> is a listed server's name, ID or address (host:port when its port is not 22), or, where the relay allows
connections of your own, an IP address with an optional port: 192.0.2.10, 192.0.2.10:2222, [2001:db8::10]:2222.
A listed server's name or ID followed by :<port> (web-1:2222), or ssh -p <port>, opens it on that port instead.
forget-host takes the name a host key is kept under: the server's name, or [name]:port on a port other than 22;
for a connection of your own its ID, addr:192.0.2.10 or addr:192.0.2.10:2222.

The server is remembered from the last login; --server or SHELLSETU_SERVER choose another.
Run "shellsetu <command> -h" for a command's options.
`

func main() {
	// The terminal as it was, put back before every exit: a password prompt turns echo off and a shell turns raw
	// mode on, and neither may outlast shellsetu, whatever ends it.
	restore := saveTerminal(os.Stdin)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := watchSignals(cancel, restore)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	code := report(err, os.Stderr)
	if received := stopped(); received != 0 {
		code = 128 + received
	}
	restore()
	os.Exit(code)
}

// saveTerminal remembers the state of in when it is a terminal, and returns what puts it back.
func saveTerminal(in *os.File) func() {
	state, err := term.GetState(int(in.Fd()))
	if err != nil {
		return func() {
			// Not a terminal: there is no state to put back.
		}
	}
	return func() { _ = term.Restore(int(in.Fd()), state) }
}

// signalGrace is how long shellsetu has to end by itself after Ctrl-C, SIGTERM or SIGHUP (a read of the terminal
// cannot be interrupted) before it puts the terminal back and exits regardless.
const signalGrace = 2 * time.Second

// watchSignals cancels the work on SIGINT, SIGTERM or SIGHUP and, if it has not ended within signalGrace, restores the
// terminal and exits. The function it returns stops watching and says which signal arrived (0: none).
func watchSignals(cancel context.CancelFunc, restore func()) func() int {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	var received atomic.Int32
	go func() {
		select {
		case got := <-signals:
			if number, ok := got.(syscall.Signal); ok {
				received.Store(int32(number))
			}
			cancel()
		case <-done:
			return
		}
		select {
		case <-time.After(signalGrace):
			restore()
			os.Exit(128 + int(received.Load()))
		case <-done:
		}
	}()
	return func() int {
		signal.Stop(signals)
		close(done)
		return int(received.Load())
	}
}

// report prints err as a sentence and returns the exit status.
func report(err error, stderr io.Writer) int {
	var code exitCode
	switch {
	case err == nil:
		return 0
	case errors.As(err, &code):
		return int(code)
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return exitUsage
	case errors.Is(err, context.Canceled):
		return exitFailure
	}
	// Text from the relay, the issuer or a server can be in it: its control characters are shown, not obeyed.
	fmt.Fprintln(stderr, "shellsetu: "+clitext.Printable(sentence(err.Error())))
	var lost *connectionError
	if errors.As(err, &lost) {
		return exitConnection
	}
	return exitFailure
}

// sentence makes a message start with a capital letter and end with a full stop.
func sentence(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return "Something went wrong."
	}
	text = strings.ToUpper(text[:1]) + text[1:]
	if !strings.HasSuffix(text, ".") && !strings.HasSuffix(text, "?") {
		text += "."
	}
	return text
}

// connectionError is a connection that failed or was lost: exit status 255, as ssh's.
type connectionError struct{ err error }

func (c *connectionError) Error() string { return c.err.Error() }
func (c *connectionError) Unwrap() error { return c.err }

// commands are shellsetu's subcommands.
var commands = map[string]func(ctx context.Context, args []string, out, errOut io.Writer) error{
	"login":       runLogin,
	"logout":      runLogout,
	"ls":          runList,
	"ssh":         runSSH,
	"forget-host": runForgetHost,
	"mcp":         runMCP,
	"hash-secret": runHashSecret,
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errUsage
	}
	switch args[0] {
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "shellsetu %s (%s, %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	case "help", "--help", "-h", "-help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	command, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "shellsetu: there is no command %q.\n\n%s", args[0], usage)
		return errUsage
	}
	return command(ctx, args[1:], stdout, stderr)
}

// newFlags is a command's flag set, printing its usage on stderr.
func newFlags(name, synopsis string, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet("shellsetu "+name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: shellsetu %s %s\n\nOptions:\n", name, synopsis)
		flags.PrintDefaults()
	}
	return flags
}

// parse reads the flags; a mistake is errUsage (the flag package has printed why).
func parse(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return errUsage
	}
	return nil
}
