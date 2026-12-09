package logcontract

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/config"
)

// TestEveryGatewayRefusalIsInTheTroubleshooting: each reason a gateway token is refused for, and each gateway mode log
// line, is in the GUIDE's gateway troubleshooting.
func TestEveryGatewayRefusalIsInTheTroubleshooting(t *testing.T) {
	section := guideSection(t, "Troubleshooting gateway mode")
	reasons := namedStrings(t, repoRoot+"/internal/agentauth", regexp.MustCompile(`^gateway(Malformed|KeyUnknown|KeysDown|Signature|ClaimsBad|Audience|Expired|Shape|AgentNotMapped|PersonUnlinked)$`))
	if len(reasons) != 10 {
		t.Fatalf("found %d reasons: is the scan looking at the code?", len(reasons))
	}
	for _, reason := range reasons {
		if !strings.Contains(section, "`"+reason+"`") {
			t.Errorf("the troubleshooting does not explain `%s`", reason)
		}
	}
	for _, message := range logLinesOf(t, "## WAG through wag-gateway") {
		if !strings.Contains(section, "`"+message+"`") {
			t.Errorf("the troubleshooting does not explain the log line %q", message)
		}
	}
}

// TestTheGatewayExampleIsWhatTheRelayAndTheServiceTake: the GUIDE's gateway settings and WAG_GATEWAY_CONFIG load as
// written (with sign-in and PUBLIC_HOST), the MCP service's command line is one it serves, and the gateway's side
// names the same issuer, resource, registration and user.
func TestTheGatewayExampleIsWhatTheRelayAndTheServiceTake(t *testing.T) {
	settings := settingsOf(blockWith(t, codeBlocks(guideSection(t, "Turn gateway mode on at the relay"), "sh"), "WAG_ACCESS=gateway"))
	file := filepath.Join(t.TempDir(), "gateway.json")
	if err := os.WriteFile(file, []byte(codeBlocks(guideSection(t, "The gateway's agents and people"), "json")[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	settings["WAG_GATEWAY_CONFIG"], settings["OIDC_ISSUER"], settings["OIDC_CLIENT_ID"], settings["PUBLIC_HOST"] = file,
		"https://login.example.com/tenant/v2.0", "page", "ssh.example.com"
	cfg, warnings := config.Load(func(key string) string { return settings[key] })
	if len(warnings) != 0 || cfg.Gateway == nil {
		t.Fatalf("the gateway example does not load: %q", warnings)
	}
	g := cfg.Gateway
	if len(g.Agents) != 1 || len(g.People) != 1 || len(g.Audiences) != 1 {
		t.Fatalf("gateway mode as loaded: %+v", g)
	}
	service := serviceSettings(t, blockWith(t, codeBlocks(guideSection(t, "The remote MCP service with the gateway"), "sh"), "mcp serve"))
	if !service.Gateway || service.AuthorizationServer != g.Issuer || service.Resource != g.Audiences[0] {
		t.Errorf("the service's command line: %+v", service)
	}
	if err := service.WithDefaults().Check(); err != nil {
		t.Errorf("the service's command line: %v", err)
	}
	gateway := codeBlocks(guideSection(t, "The gateway's side"), "yaml")[0]
	for _, want := range []string{"issuer: " + g.Issuer, "subject: prefixed", "- name: " + g.Agents[0].Registration, "agent_id: [" + g.Agents[0].AgentID + "]",
		"- name: " + g.People[0].User, "resources: [" + g.Audiences[0] + "]", "ssh_resource: " + g.Audiences[0], "ssh_principals: " + g.Agents[0].Principal} {
		if !strings.Contains(gateway, want) {
			t.Errorf("the gateway's side does not say %q", want)
		}
	}
}
