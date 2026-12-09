package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"

	"github.com/cb-sigma/shellsetu/internal/cli/mcphttp"
)

// mcpServeEnv are the environment variables `shellsetu mcp serve` reads for the flags not given on the command line
// (docs/GUIDE.md, "The remote MCP service"): what a container's settings are.
var mcpServeEnv = map[string]string{
	"http": "SHELLSETU_MCP_LISTEN", "relay": "SHELLSETU_MCP_RELAY", "resource": "SHELLSETU_MCP_RESOURCE",
	"authorization-server": "SHELLSETU_MCP_AUTHORIZATION_SERVER", "name": "SHELLSETU_MCP_NAME",
	"tls-cert": "SHELLSETU_MCP_TLS_CERT", "tls-key": "SHELLSETU_MCP_TLS_KEY", "behind-tls": "SHELLSETU_MCP_BEHIND_TLS",
	"max-sessions": "SHELLSETU_MCP_MAX_SESSIONS", "max-sessions-per-agent": "SHELLSETU_MCP_MAX_SESSIONS_PER_AGENT",
	"max-concurrent-calls": "SHELLSETU_MCP_MAX_CONCURRENT_CALLS", "max-body": "SHELLSETU_MCP_MAX_BODY", "idle-timeout": "SHELLSETU_MCP_IDLE_TIMEOUT", "session-timeout": "SHELLSETU_MCP_SESSION_TIMEOUT",
	"read-only": "SHELLSETU_MCP_READ_ONLY", "gateway": "SHELLSETU_MCP_GATEWAY", "known-hosts": "SHELLSETU_MCP_KNOWN_HOSTS", "accept-new-host-keys": "SHELLSETU_MCP_ACCEPT_NEW_HOST_KEYS",
}

// runMCPServe is `shellsetu mcp serve --http <addr>`: the remote MCP service for the relay's own agents (WAG), a
// service of its own (internal/cli/mcphttp).
func runMCPServe(ctx context.Context, args []string, errOut io.Writer) error {
	flags := newFlags("mcp serve", "--http <host:port> --relay URL --resource URL [options]", errOut)
	var s mcphttp.Settings
	flags.StringVar(&s.Listen, "http", "", "serve MCP over streamable HTTP on this address (required)")
	flags.StringVar(&s.Relay, "relay", "", "the relay, as this service reaches it (default: SHELLSETU_SERVER)")
	flags.StringVar(&s.Resource, "resource", "", "this service's canonical URL, e.g. https://mcp.example.com/mcp: one of a registration's resources at the relay")
	flags.StringVar(&s.AuthorizationServer, "authorization-server", "", "the relay's issuer identifier, https://<PUBLIC_HOST> (default: the relay's origin)")
	flags.BoolVar(&s.Gateway, "gateway", false, "take a wag-gateway's tokens (the relay in gateway mode): --authorization-server is the gateway's issuer")
	flags.StringVar(&s.ResourceName, "name", "", "the service's name in its metadata (default: ShellSetu)")
	flags.StringVar(&s.TLSCert, "tls-cert", "", "serve TLS with this certificate (PEM) ...")
	flags.StringVar(&s.TLSKey, "tls-key", "", "... and this key")
	flags.BoolVar(&s.BehindTLS, "behind-tls", false, "a proxy in front terminates TLS: serve plain HTTP on a non-loopback address")
	flags.IntVar(&s.MaxSessions, "max-sessions", mcphttp.DefaultMaxSessions, "MCP sessions at once, in all")
	flags.IntVar(&s.MaxSessionsPerAgent, "max-sessions-per-agent", mcphttp.DefaultMaxSessionsPerAgent, "MCP sessions at once for one agent")
	flags.IntVar(&s.MaxConcurrentCalls, "max-concurrent-calls", mcphttp.DefaultMaxConcurrentCalls, "tool calls in flight at once in one MCP session")
	flags.Int64Var(&s.MaxBody, "max-body", mcphttp.DefaultMaxBody, "the largest request body, in bytes")
	flags.DurationVar(&s.IdleTimeout, "idle-timeout", mcphttp.DefaultIdleTimeout, "close a session without requests for this long")
	flags.DurationVar(&s.SessionTimeout, "session-timeout", mcphttp.DefaultSessionTimeout, "close any session this old")
	flags.BoolVar(&s.ReadOnly, "read-only", false, "refuse write_file, and run_command except a few read-only commands (as shellsetu mcp --read-only)")
	flags.StringVar(&s.KnownHostsFile, "known-hosts", "", "a known hosts file of shellsetu's (read once, never written) whose host keys are trusted")
	flags.BoolVar(&s.AcceptNewHostKeys, "accept-new-host-keys", false, "trust a server's host key the first time this process sees it (kept in memory only)")
	if err := parse(flags, args); err != nil {
		return err
	}
	if err := fromEnvironment(flags, mcpServeEnv); err != nil {
		return err
	}
	if s.Relay == "" {
		s.Relay = os.Getenv("SHELLSETU_SERVER")
	}
	if s.Listen == "" || s.Relay == "" || s.Resource == "" {
		flags.Usage()
		return errUsage
	}
	s = s.WithDefaults()
	if err := s.Check(); err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(errOut, &slog.HandlerOptions{Level: slog.LevelInfo}))
	service, err := mcphttp.New(s, mcphttp.Options{Logger: logger, Version: version})
	if err != nil {
		return err
	}
	return service.Serve(ctx)
}

// fromEnvironment sets each flag not given on the command line from its environment variable, when that is set and
// not empty.
func fromEnvironment(flags *flag.FlagSet, env map[string]string) error {
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for name, variable := range env {
		value, ok := os.LookupEnv(variable)
		if !ok || value == "" || given[name] {
			continue
		}
		if err := flags.Set(name, value); err != nil {
			return errors.New(variable + ": " + err.Error())
		}
	}
	return nil
}
