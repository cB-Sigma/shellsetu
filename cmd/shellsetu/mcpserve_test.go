package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// `shellsetu mcp serve` reads its settings from flags and, for those not given, the environment; what cannot be
// served is refused before anything listens.
func TestMCPServeReadsTheEnvironmentAndRefusesPlainHTTPAbroad(t *testing.T) {
	t.Setenv("SHELLSETU_MCP_RELAY", "https://ssh.example.com")
	t.Setenv("SHELLSETU_MCP_RESOURCE", "https://mcp.example.com/mcp")
	t.Setenv("SHELLSETU_MCP_LISTEN", "0.0.0.0:0")
	var errOut bytes.Buffer
	// Bounded, and on a free port: were the refusal gone, it would serve and end here, not hang.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := run(ctx, []string{"mcp", "serve"}, &bytes.Buffer{}, &errOut)
	if err == nil || !strings.Contains(err.Error(), "serves plain HTTP") {
		t.Errorf("plain HTTP abroad, from the environment: %v", err)
	}
	t.Setenv("SHELLSETU_MCP_MAX_SESSIONS", "many")
	if err := run(context.Background(), []string{"mcp", "serve", "--behind-tls"}, &bytes.Buffer{}, &errOut); err == nil ||
		!strings.Contains(err.Error(), "SHELLSETU_MCP_MAX_SESSIONS") {
		t.Errorf("a number that is none: %v", err)
	}
	t.Setenv("SHELLSETU_MCP_MAX_SESSIONS", "")
	if err := run(context.Background(), []string{"mcp", "serve", "--http", "127.0.0.1:0", "--resource", "https://mcp.example.com/mcp/"}, &bytes.Buffer{}, &errOut); err == nil ||
		!strings.Contains(err.Error(), "--resource") {
		t.Errorf("a resource with a trailing slash, the flag winning over the environment: %v", err)
	}
}

func TestMCPServeNeedsItsAddressRelayAndResource(t *testing.T) {
	for _, variable := range []string{"SHELLSETU_MCP_RELAY", "SHELLSETU_MCP_RESOURCE", "SHELLSETU_MCP_LISTEN", "SHELLSETU_SERVER"} {
		t.Setenv(variable, "")
	}
	err := run(context.Background(), []string{"mcp", "serve", "--http", "127.0.0.1:0"}, &bytes.Buffer{}, &bytes.Buffer{})
	if !errors.Is(err, errUsage) {
		t.Errorf("%v", err)
	}
}
