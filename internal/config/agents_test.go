package config

import (
	"strings"
	"testing"
	"time"
)

const testAgentClient = "agent-client"

// agentEnv is sign-in with the command-line client and AGENT_ACCESS=on, plus extra.
func agentEnv(extra map[string]string) func(string) string {
	settings := map[string]string{keyCLIClientID: testCLIClient, keyAgentAccess: "on"}
	for k, v := range extra {
		settings[k] = v
	}
	return cliEnv(settings)
}

func TestAgentAccessIsOffUnlessAskedFor(t *testing.T) {
	cfg, warnings := Load(cliEnv(nil))
	if cfg.Agents != nil || len(warnings) != 0 {
		t.Errorf("agents %+v, warnings %v", cfg.Agents, warnings)
	}
	cfg, warnings = Load(cliEnv(map[string]string{keyAgentTargets: "*"}))
	if cfg.Agents != nil || !strings.Contains(strings.Join(warnings, "\n"), "AGENT_ACCESS is not on") {
		t.Errorf("targets without access: agents %+v, warnings %v", cfg.Agents, warnings)
	}
	cfg, warnings = Load(cliEnv(map[string]string{keyAgentAccess: "yes"}))
	if cfg.Agents != nil || len(warnings) != 1 {
		t.Errorf("AGENT_ACCESS=yes: agents %+v, warnings %v", cfg.Agents, warnings)
	}
}

func TestAgentDefaults(t *testing.T) {
	cfg, warnings := Load(agentEnv(map[string]string{"RELAY_MAX_SESSIONS": "40"}))
	agents := cfg.Agents
	if agents == nil || len(warnings) != 0 {
		t.Fatalf("agents %+v, warnings %v", agents, warnings)
	}
	if agents.MaxSession != 15*time.Minute || agents.MaxPerPerson != 4 || agents.MaxSessions != 10 || agents.TicketsPerMinute != 30 ||
		agents.CertificatesPerMinute != 6 || !agents.RequireAccessPolicy || len(agents.Targets) != 0 || len(agents.Networks) != 0 {
		t.Errorf("agents %+v", agents)
	}
	cfg, _ = Load(agentEnv(map[string]string{"RELAY_MAX_SESSIONS": "2"}))
	if cfg.Agents.MaxSessions != 1 {
		t.Errorf("a quarter of 2 sessions: %d", cfg.Agents.MaxSessions)
	}
}

func TestAgentSettingsAreRead(t *testing.T) {
	cfg, warnings := Load(agentEnv(map[string]string{
		keyAgentTargets: "web-1, server:*", keyAgentNetworks: "10.1.0.0/24", keyAgentMaxSession: "2m", keyAgentPerPerson: "2",
		keyAgentMaxSessions: "5", keyAgentTickets: "10", keyAgentCertificates: "3", keyAgentRequirePolicy: "false",
	}))
	agents := cfg.Agents
	if agents == nil || len(warnings) != 0 {
		t.Fatalf("agents %+v, warnings %v", agents, warnings)
	}
	if strings.Join(agents.Targets, "|") != "web-1|server:*" || agents.Networks[0].String() != "10.1.0.0/24" || agents.MaxSession != 2*time.Minute ||
		agents.MaxPerPerson != 2 || agents.MaxSessions != 5 || agents.TicketsPerMinute != 10 || agents.CertificatesPerMinute != 3 || agents.RequireAccessPolicy {
		t.Errorf("agents %+v", agents)
	}
}

// S8, S16: any agent setting that cannot be used leaves agents off, with a warning; it never widens.
func TestUnusableAgentSettingsTurnAgentsOff(t *testing.T) {
	cases := map[string]map[string]string{
		"a session limit that is no duration": {keyAgentMaxSession: "abc"},
		"a session limit of zero":             {keyAgentMaxSession: "0"},
		"a session limit over 8h":             {keyAgentMaxSession: "9h"},
		"a session limit under 1m":            {keyAgentMaxSession: "30s"},
		"a pattern that is not one":           {keyAgentTargets: "web-1,["},
		"a network that is not one":           {keyAgentNetworks: "10.1.0.0/33"},
		"a loopback network":                  {keyAgentNetworks: "127.0.0.1"},
		"every address":                       {keyAgentNetworks: "0.0.0.0/0"},
		"link-local":                          {keyAgentNetworks: "fe80::/64"},
		"outside SSH_ALLOWED_NETWORKS":        {keyAllowedNetworks: "10.1.0.0/16", keyAgentNetworks: "10.1.0.0/24,10.9.0.0/24"},
		"a count of zero":                     {keyAgentPerPerson: "0"},
		"a count that is no number":           {keyAgentTickets: "lots"},
		"a policy switch that is no switch":   {keyAgentRequirePolicy: "maybe"},
		"a role without the agent app":        {keyAgentRole: "Agent"},
		"the agent app is the CLI client":     {keyAgentClient: testCLIClient},
		"the agent app is the page's client":  {keyAgentClient: strings.ToUpper(testPageClient)},
		"the agent app without the CLI":       {keyAgentClient: testAgentClient, keyCLIClientID: ""},
	}
	for name, extra := range cases {
		cfg, warnings := Load(agentEnv(extra))
		if cfg.Agents != nil || !strings.Contains(strings.Join(warnings, "\n"), agentsOff) {
			t.Errorf("%s: agents %+v, warnings %v", name, cfg.Agents, warnings)
		}
	}
	cfg, _ := Load(agentEnv(map[string]string{keyAllowedNetworks: "10.1.0.0/16", keyAgentNetworks: "10.1.0.0/24"}))
	if cfg.Agents == nil {
		t.Error("networks inside SSH_ALLOWED_NETWORKS were refused")
	}
}

// S11: without sign-in AGENT_ACCESS=on is warned about and does nothing.
func TestAgentsNeedSignIn(t *testing.T) {
	cfg, warnings := Load(func(key string) string {
		return map[string]string{keyAgentAccess: "on", "SSH_TARGETS": "c=10.1.0.5"}[key]
	})
	if cfg.Agents != nil || !strings.Contains(strings.Join(warnings, "\n"), "needs sign-in") {
		t.Errorf("agents %+v, warnings %v", cfg.Agents, warnings)
	}
}

func TestTheAgentAppSharesTheCLIAudience(t *testing.T) {
	cfg, warnings := Load(agentEnv(map[string]string{keyAgentClient: testAgentClient, keyAgentRole: "Agent"}))
	cli := cfg.Access.CLI
	if cli == nil || cli.AgentClientID != testAgentClient || cli.AgentRole != "Agent" || cfg.Agents == nil || len(warnings) != 0 {
		t.Fatalf("cli %+v, agents %+v, warnings %v", cli, cfg.Agents, warnings)
	}
	// S21: an audience equal to the agent app's client is refused, and with it the command-line sign-in.
	cfg, warnings = Load(agentEnv(map[string]string{
		testIssuer: entraIssuer, keyCLIAudience: entraAPI, keyAgentClient: strings.ToUpper(entraAPI),
	}))
	if cfg.Access.CLI != nil || cfg.Agents != nil || !strings.Contains(strings.Join(warnings, "\n"), "nor the agent client's") {
		t.Errorf("an audience that is the agent app: cli %+v, agents %+v, warnings %v", cfg.Access.CLI, cfg.Agents, warnings)
	}
	cfg, _ = Load(agentEnv(map[string]string{testIssuer: entraIssuer, keyCLIAudience: entraAPI, keyAgentClient: entraAPIUpper}))
	if cli := cfg.Access.CLI; cli == nil || cli.AgentClientID != strings.ToLower(entraAPIUpper) {
		t.Errorf("an Entra agent app's GUID: cli %+v", cli)
	}
}

func TestTheOldestSignInSetting(t *testing.T) {
	cfg, warnings := Load(cliEnv(map[string]string{keyMaxAuthAge: "12h"}))
	if cfg.Access.SignIn.MaxAuthAge != 12*time.Hour || len(warnings) != 0 {
		t.Errorf("max auth age %v, warnings %v", cfg.Access.SignIn.MaxAuthAge, warnings)
	}
	for _, value := range []string{"soon", "30s", "1000h"} {
		cfg, _ = Load(cliEnv(map[string]string{keyMaxAuthAge: value}))
		if cfg.Access.Mode != AccessBroken {
			t.Errorf("%s: mode %v", value, cfg.Access.Mode)
		}
	}
}

// Correctness review SHOULD-2: an agent app that is the page's or the command-line client's is warned about even with
// agent access off, and only the agent app's sign-in is off: the command-line client's works.
func TestAnAgentAppThatIsAnotherClientIsWarnedAbout(t *testing.T) {
	for _, client := range []string{testCLIClient, testPageClient} {
		cfg, warnings := Load(cliEnv(map[string]string{keyCLIClientID: testCLIClient, keyAgentClient: client}))
		cli := cfg.Access.CLI
		if cli == nil || cli.ClientID != testCLIClient || cli.AgentClientID != "" || !strings.Contains(strings.Join(warnings, "\n"), "the agent app's sign-in is off") {
			t.Errorf("%s: cli %+v, warnings %v", client, cli, warnings)
		}
	}
}
