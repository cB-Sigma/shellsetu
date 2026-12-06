package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/cli/clitext"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
)

func runLogin(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags := newFlags("login", "[--server URL] [--device] [--trust-server] [--agent]", errOut)
	server := serverFlag(flags)
	device := flags.Bool("device", false, "sign in on another device (device code), for a machine without a browser; only where the server allows it")
	noBrowser := flags.Bool("no-browser", false, "print the sign-in address instead of opening the browser")
	trustServer := flags.Bool("trust-server", false, "at the first sign-in to a server, trust it without being asked (where there is no terminal to ask on)")
	agent := flags.Bool("agent", false, "sign in with the server's agent app, for shellsetu mcp (only where the server has one: OIDC_AGENT_CLIENT_ID)")
	if err := parse(flags, args); err != nil {
		return err
	}
	name, err := chooseServer(*server)
	if err != nil {
		return err
	}
	dir, err := configDir()
	if err != nil {
		return err
	}
	parsed, _ := relayclient.ParseServer(name)
	// An organisation's list of relays is checked before the relay is asked anything.
	if _, err := signin.ListedRelay(dir, name); err != nil {
		return err
	}
	client := relayclient.HTTPClient()
	relay := &relayclient.Client{Server: parsed, HTTP: client, UserAgent: userAgent()}
	config, err := relay.Config(ctx)
	if err != nil {
		return err
	}
	if err := signInPossible(config.SignIn); err != nil {
		return err
	}
	settings, key, err := loginSettings(config, parsed, *agent)
	if err != nil {
		return err
	}
	if *device && !config.CLI.Device {
		return errors.New("this server does not allow the device sign-in (its administrator has not set OIDC_CLI_DEVICE=on); sign in without --device")
	}
	if err := confirmServer(dir, key, settings, *trustServer, errOut); err != nil {
		return err
	}
	endpoints, err := signin.Discover(ctx, client, settings.Issuer)
	if err != nil {
		return err
	}
	flow := &signin.Flow{
		Server: key, Settings: settings, Endpoints: endpoints, HTTP: client,
		Say: func(text string) { fmt.Fprintln(errOut, text) },
	}
	if !*noBrowser {
		flow.OpenBrowser = openBrowser
	}
	session, err := signIn(ctx, flow, *device)
	if err != nil {
		return err
	}
	return keepSignIn(dir, name, key, settings, session, out)
}

// loginSettings are the sign-in settings of the person's command-line client, or with agent of the server's agent
// app, and the key the sign-in is kept and trusted under.
func loginSettings(config relayclient.Config, server *url.URL, agent bool) (signin.Settings, string, error) {
	name := relayclient.Name(server)
	if !agent {
		settings, err := relayclient.CLISignIn(config, server)
		return settings, name, err
	}
	settings, err := relayclient.AgentSignIn(config, server)
	return settings, signin.AgentKey(name), err
}

// keepSignIn stores the sign-in, and trusts the server as it was confirmed (under key: the server's name, or for the
// agent app its agent key).
func keepSignIn(dir, name, key string, settings signin.Settings, session *signin.Session, out io.Writer) error {
	where, err := signin.NewStore(dir).Save(session)
	if err != nil {
		return err
	}
	if err := signin.SaveTrust(dir, key, signin.TrustOf(settings)); err != nil {
		return err
	}
	if err := rememberServer(dir, name); err != nil {
		return err
	}
	as := ""
	if key != name {
		as = " with the agent app"
	}
	fmt.Fprintf(out, "Signed in to %s%s as %s. The sign-in is kept in %s.\n", name, as, clitext.Printable(session.User), where)
	return nil
}

// confirmServer: a server signed in to before must still say what was trusted then; one signed in to for the first
// time is shown (its address and the sign-in service it sends you to) and must be confirmed on the terminal, or with
// --trust-server.
func confirmServer(dir, name string, settings signin.Settings, trustServer bool, errOut io.Writer) error {
	err := signin.CheckTrust(dir, name, settings)
	if !errors.Is(err, signin.ErrSignedOut) {
		return err
	}
	if listed, err := signin.CheckRelays(dir, name, settings); listed || err != nil {
		// The organisation's relays file vouches for the server: nothing to confirm.
		return err
	}
	issuer := settings.Issuer
	if parsed, parseErr := url.Parse(issuer); parseErr == nil && parsed.Host != "" {
		issuer = parsed.Host
	}
	fmt.Fprintf(errOut, "You are signing in to the ShellSetu server at %s for the first time.\nIt sends you to the sign-in service at %s.\nContinue only if you expected both.\n",
		settings.Resource, clitext.Printable(issuer))
	if trustServer {
		return nil
	}
	terminal := newTerminal(os.Stdin, io.Discard, errOut)
	if !terminal.interactive() {
		return errors.New("a first sign-in to a server is confirmed on a terminal; without one, check the server and use --trust-server")
	}
	answer, err := terminal.readLine("Trust this server and sign in? [y/N] ")
	if err != nil || !strings.EqualFold(strings.TrimSpace(answer), "y") {
		return errors.New("not signed in: the server was not trusted")
	}
	return nil
}

func signIn(ctx context.Context, flow *signin.Flow, device bool) (*signin.Session, error) {
	if device {
		return flow.Device(ctx)
	}
	return flow.Loopback(ctx)
}

// signInPossible says why a server's sign-in settings cannot be used, if they cannot.
func signInPossible(settings signin.Settings) error {
	switch settings.State {
	case "on":
	case "off":
		return errors.New("this server asks for no sign-in: `shellsetu ls` and `shellsetu ssh --identity <key>` work without one")
	case "misconfigured":
		return errors.New("sign-in is not set up completely on this server; ask its administrator")
	default:
		return errors.New("this server cannot reach its sign-in service right now; try again shortly")
	}
	if settings.Issuer == "" || settings.ClientID == "" {
		return errors.New("this server does not tell its sign-in issuer (it is older than this client); update the server")
	}
	return nil
}

func runLogout(_ context.Context, args []string, out, errOut io.Writer) error {
	flags := newFlags("logout", "[--server URL] [--forget-server]", errOut)
	server := serverFlag(flags)
	forget := flags.Bool("forget-server", false, "also forget what was trusted about the server at the first sign-in")
	if err := parse(flags, args); err != nil {
		return err
	}
	name, err := chooseServer(*server)
	if err != nil {
		return err
	}
	dir, err := configDir()
	if err != nil {
		return err
	}
	removed, err := forgetSignIns(dir, name)
	if err != nil {
		return err
	}
	if *forget {
		if err := forgetTrusts(dir, name); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s is no longer trusted: the next sign-in there asks again.\n", name)
	}
	if removed {
		fmt.Fprintf(out, "Signed out of %s: the saved sign-in is removed from this computer.\n", name)
	} else {
		fmt.Fprintf(out, "You were not signed in to %s on this computer.\n", name)
	}
	return nil
}

// forgetSignIns removes the person's sign-in at the server and the agent app's; it reports whether there was any.
func forgetSignIns(dir, name string) (bool, error) {
	store := signin.NewStore(dir)
	removed, err := store.Delete(name)
	if err != nil {
		return false, err
	}
	agent, err := store.Delete(signin.AgentKey(name))
	return removed || agent, err
}

// forgetTrusts forgets what was trusted about the server, for the person's sign-in and the agent app's.
func forgetTrusts(dir, name string) error {
	for _, key := range []string{name, signin.AgentKey(name)} {
		if _, err := signin.ForgetTrust(dir, key); err != nil {
			return err
		}
	}
	return nil
}

// openBrowser opens address in the system's browser, without a shell in between.
func openBrowser(address string) error {
	// Discover and the flow allow nothing else; this is the last check before the system's opener sees it.
	if err := signin.SecureAddress(address, address); err != nil {
		return fmt.Errorf("only an https address is opened: %w", err)
	}
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", address)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	default:
		command = exec.Command("xdg-open", address)
	}
	if err := command.Start(); err != nil {
		return err
	}
	go func() { _ = command.Wait() }()
	return nil
}
