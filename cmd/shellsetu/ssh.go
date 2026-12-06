package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/cb-sigma/shellsetu/internal/cli/clitext"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

func runList(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags := newFlags("ls", "[--server URL]", errOut)
	server := serverFlag(flags)
	if err := parse(flags, args); err != nil {
		return err
	}
	name, err := chooseServer(*server)
	if err != nil {
		return err
	}
	account, err := openAccount(ctx, name, relayclient.KindCLI)
	if err != nil {
		return err
	}
	targets, err := account.Relay.Targets(ctx)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Fprintf(errOut, "There are no servers you can open through %s.\n", name)
		return nil
	}
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tID\tHOST")
	for _, target := range targets {
		fmt.Fprintf(table, "%s\t%s\t%s\n", target.Name, target.ID, target.Address())
	}
	return table.Flush()
}

func runForgetHost(_ context.Context, args []string, out, errOut io.Writer) error {
	flags := newFlags("forget-host", "[--server URL] <server>", errOut)
	server := serverFlag(flags)
	if err := parse(flags, args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return errUsage
	}
	name, err := chooseServer(*server)
	if err != nil {
		return err
	}
	dir, err := configDir()
	if err != nil {
		return err
	}
	removed, err := remote.NewKnownHosts(dir, name).Forget(flags.Arg(0))
	if err != nil {
		return err
	}
	if removed {
		fmt.Fprintf(out, "The host key of %s is forgotten; the next connection asks about it again.\n", flags.Arg(0))
	} else {
		fmt.Fprintf(out, "No host key is kept for %s.\n", flags.Arg(0))
	}
	return nil
}

// sshOptions are shellsetu ssh's flags.
type sshOptions struct {
	server       *string
	user         *string
	identity     *string
	password     *bool
	pty          *bool
	acceptNewKey *bool
	verbose      *bool
	// port is the port chosen with -p (0: none): a listed server's, instead of its own, or an address's.
	port          int
	target        string
	command       string
	stdinTerminal bool
}

func sshFlags(errOut io.Writer) (*flag.FlagSet, *sshOptions) {
	flags := newFlags("ssh", "[options] <server> [-- command...]", errOut)
	options := &sshOptions{
		server:       serverFlag(flags),
		user:         flags.String("l", remote.DefaultUser, "the user to log in as (also user@server)"),
		identity:     flags.String("identity", "", "log in with this private key of your own (and <key>-cert.pub when there is one) instead of a certificate from the server"),
		password:     flags.Bool("password", false, "log in with a password and whatever else the server asks (typed here, not shown)"),
		pty:          flags.Bool("t", false, "give the command a terminal (a shell always has one)"),
		acceptNewKey: flags.Bool("accept-new-host-key", false, "trust a server's host key the first time without asking (a changed key is still refused)"),
		verbose:      flags.Bool("v", false, "say each connection step"),
	}
	flags.Func("p", "the port to connect to, instead of the server's own (also server:port)", func(text string) error {
		port, ok := sshaddr.ParsePort(text)
		if !ok {
			return errors.New("a port is a whole number from 1 to 65535")
		}
		options.port = port
		return nil
	})
	return flags, options
}

// parseSSH reads `[options] <server> [options] [-- command...]`: options may also follow the server.
func parseSSH(flags *flag.FlagSet, options *sshOptions, args []string) error {
	if err := parse(flags, args); err != nil {
		return err
	}
	rest := flags.Args()
	if len(rest) == 0 {
		flags.Usage()
		return errUsage
	}
	options.target, rest = rest[0], rest[1:]
	if len(rest) > 0 && rest[0] != "--" && strings.HasPrefix(rest[0], "-") {
		if err := parse(flags, rest); err != nil {
			return err
		}
		rest = flags.Args()
	}
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	options.command = strings.Join(rest, " ")
	if user, host, ok := strings.Cut(options.target, "@"); ok && user != "" {
		*options.user, options.target = user, host
	}
	return nil
}

func runSSH(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags, options := sshFlags(errOut)
	if err := parseSSH(flags, options, args); err != nil {
		return err
	}
	terminal := newTerminal(os.Stdin, out, errOut)
	options.stdinTerminal = terminal.interactive()
	if options.command == "" && !options.stdinTerminal {
		return errors.New("a shell needs a terminal; give a command to run instead: shellsetu ssh <server> -- <command>")
	}
	name, err := chooseServer(*options.server)
	if err != nil {
		return err
	}
	account, err := openAccount(ctx, name, relayclient.KindCLI)
	if err != nil {
		return err
	}
	if *options.identity != "" {
		if account.Identity, err = remote.LoadIdentity(*options.identity, terminal.passphrase); err != nil {
			return err
		}
	}
	target, err := account.FindOn(ctx, options.target, options.port)
	if err != nil {
		return err
	}
	return terminal.session(ctx, account, target, options)
}

// request is the connection shellsetu ssh asks for.
func (o *sshOptions) request(target relayclient.Target, t *terminal) remote.Request {
	request := remote.Request{
		Target: target, User: *o.user, Password: *o.password,
		HostKeys: t.hostKeyPolicy(*o.acceptNewKey),
		Command:  o.command, Pty: *o.pty && o.stdinTerminal,
		Banner: func(text string) { fmt.Fprint(t.errOut, clitext.Printable(text)) },
	}
	if *o.verbose {
		request.Step = func(step sshclient.Step) { fmt.Fprintf(t.errOut, "shellsetu: %s\n", stepText(step)) }
	}
	return request
}

// stepText says a connection step in words.
func stepText(step sshclient.Step) string {
	switch step {
	case sshclient.StepRelay:
		return "connecting to the relay"
	case sshclient.StepHandshake:
		return "SSH handshake"
	case sshclient.StepHostKey:
		return "checking the server's host key"
	case sshclient.StepAuth:
		return "logging in"
	case sshclient.StepShell:
		return "starting the session"
	}
	return string(step)
}
