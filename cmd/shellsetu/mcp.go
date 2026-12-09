package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/cli/mcpserver"
	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/remote"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// mcpSettings are shellsetu mcp's settings: from --config (a JSON file), then the flags given on the command line.
type mcpSettings struct {
	Server            string   `json:"server"`
	Allow             []string `json:"allow"`
	ReadOnly          bool     `json:"readOnly"`
	User              string   `json:"user"`
	AcceptNewHostKeys bool     `json:"acceptNewHostKeys"`
	// Identity is a private key file (with its certificate next to it, if any) the agent logs in with instead of a
	// certificate the relay signs: where the relay signs none for agents, the only way. The agent is then whoever the
	// key logs in as (docs/GUIDE.md, "Agents").
	Identity string `json:"identity"`
}

// listFlag is a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func runMCP(ctx context.Context, args []string, _, errOut io.Writer) error {
	if len(args) > 0 && args[0] == "serve" {
		return runMCPServe(ctx, args[1:], errOut)
	}
	flags := newFlags("mcp", "[--server URL] --allow <patterns> [--read-only] [--user name] [--identity file] [--config file]", errOut)
	server := serverFlag(flags)
	var allow listFlag
	flags.Var(&allow, "allow", "servers agents may use: names or IDs, with * and ? as wildcards, separated by commas or given again (default: none)")
	readOnly := flags.Bool("read-only", false, "refuse write_file, and run_command except a few read-only commands (a convenience, not a security boundary)")
	user := flags.String("user", remote.DefaultUser, "the user to log in to servers as")
	acceptNew := flags.Bool("accept-new-host-keys", false, "trust the host key of a server not seen before (default: only keys trusted with shellsetu ssh)")
	identity := flags.String("identity", "", "a private key file to log in with (not passphrase-protected); the agent is then whoever that key logs in as")
	configFile := flags.String("config", "", "a JSON file with server, allow, readOnly, user, identity and acceptNewHostKeys; flags given override it")
	if err := parse(flags, args); err != nil {
		return err
	}
	settings, err := readMCPSettings(*configFile)
	if err != nil {
		return err
	}
	flags.Visit(func(given *flag.Flag) {
		switch given.Name {
		case "server":
			settings.Server = *server
		case "allow":
			settings.Allow = allow
		case "read-only":
			settings.ReadOnly = *readOnly
		case "user":
			settings.User = *user
		case "accept-new-host-keys":
			settings.AcceptNewHostKeys = *acceptNew
		case "identity":
			settings.Identity = *identity
		}
	})
	return serveMCP(ctx, settings, errOut)
}

func readMCPSettings(file string) (mcpSettings, error) {
	settings := mcpSettings{User: remote.DefaultUser}
	if file == "" {
		return settings, nil
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return settings, fmt.Errorf("the settings file %s cannot be read: %w", file, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return settings, fmt.Errorf("the settings file %s is not valid: %w", file, err)
	}
	return settings, nil
}

func serveMCP(ctx context.Context, settings mcpSettings, errOut io.Writer) error {
	name, err := chooseServer(settings.Server)
	if err != nil {
		return err
	}
	patterns, err := mcpserver.ParsePatterns(settings.Allow)
	if err != nil {
		return err
	}
	own, err := mcpIdentity(settings.Identity)
	if err != nil {
		return err
	}
	fmt.Fprintf(errOut, "shellsetu mcp %s: server %s, agents may use %s, read-only %t, logging in as %s\n",
		version, name, allowedText(patterns), settings.ReadOnly, settings.User)
	return mcpserver.Run(ctx, mcpserver.Options{
		Open: func(ctx context.Context) (*remote.Account, error) {
			account, err := openAccount(ctx, name, relayclient.KindAgent)
			if err == nil {
				account.Identity = own
			}
			return account, err
		},
		Server:            name,
		Guard:             mcpserver.Guard{Allow: patterns, ReadOnly: settings.ReadOnly},
		User:              settings.User,
		Version:           version,
		AcceptNewHostKeys: settings.AcceptNewHostKeys,
		Log:               errOut,
	})
}

// mcpIdentity reads the agent's own key, when one is given; there is no terminal to ask for a passphrase on.
func mcpIdentity(file string) (*sshclient.Identity, error) {
	if file == "" {
		return nil, nil
	}
	return remote.LoadIdentity(file, func() (string, error) {
		return "", errors.New("shellsetu mcp cannot ask for a passphrase: give it a key without one, kept where only you can read it")
	})
}

func allowedText(patterns []string) string {
	if len(patterns) == 0 {
		return "no servers (use --allow)"
	}
	return strings.Join(patterns, ", ")
}
