package config

import (
	"crypto/elliptic"
	"encoding/json"
	"strings"
	"testing"
)

const (
	testGateway         = "https://gateway.example.com"
	testGatewayResource = "https://mcp.example.com/mcp"
)

// gatewayDocument is a good WAG_GATEWAY_CONFIG.
func gatewayDocument() map[string]any {
	return map[string]any{
		"agents": []any{map[string]any{"name": "deploy", "registration": "managed", "agent_id": "agent-1", "principal": "agent-deploy",
			"targets": []string{"web-*"}}},
		"people": []any{map[string]any{"user": "ada", "relay_user": "ada@example.com"}},
	}
}

// gatewayEnv is sign-in, PUBLIC_HOST, agent access and WAG_ACCESS=gateway with a good gateway, plus extra (an
// empty value removes a setting).
func gatewayEnv(t *testing.T, document map[string]any, extra map[string]string) func(string) string {
	t.Helper()
	contents, _ := json.Marshal(document)
	settings := map[string]string{keyWAGAccess: wagAccessGateway, keyAgentAccess: "on", keyAgentTargets: "web-*",
		keyGatewayIssuer: testGateway, keyGatewayJWKS: testGateway + "/jwks.json", keyGatewayAudience: testGatewayResource,
		keyGatewayConfig: writeWAGFile(t, "gateway.json", contents, 0o644)}
	for k, v := range extra {
		settings[k] = v
	}
	return cliEnv(settings)
}

// gatewayWarning loads env and answers gateway mode, WAG, ID-JAG and the warnings joined.
func gatewayWarning(env func(string) string) (*WAGGateway, Config, string) {
	cfg, warnings := Load(env)
	return cfg.Gateway, cfg, strings.Join(warnings, "\n")
}

func TestGatewayModeIsRead(t *testing.T) {
	g, cfg, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), nil))
	if g == nil || warnings != "" || cfg.WAG != nil || cfg.IDJAG != nil {
		t.Fatalf("%+v %q", g, warnings)
	}
	if g.Issuer != testGateway || g.RelayIssuer != "https://ssh.example.com" || strings.Join(g.Audiences, ",") != testGatewayResource ||
		g.Agents[0].Name != "deploy" || g.People[0].RelayUser != "ada@example.com" || g.LoginKey.Source != "" || g.SSHSign {
		t.Errorf("%+v", g)
	}
	if g, _, warnings := gatewayWarning(cliEnv(map[string]string{keyGatewayIssuer: testGateway})); g != nil || !strings.Contains(warnings, "is not gateway") {
		t.Errorf("WAG_GATEWAY_* without gateway mode: %+v %q", g, warnings)
	}
}

func TestGatewayModeIsExclusive(t *testing.T) {
	for _, key := range []string{keyWAGConfig, keyIDJAGConfig, keyRelaySigningKey} {
		g, cfg, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), map[string]string{key: "/somewhere"}))
		if g != nil || cfg.WAG != nil || cfg.IDJAG != nil || !strings.Contains(warnings, key+" is set: gateway mode is exclusive") {
			t.Errorf("%s: %+v %q", key, g, warnings)
		}
	}
	g, _, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), map[string]string{keyWAGTokenLifetime: "10m"}))
	if g == nil || !strings.Contains(warnings, "WAG_TOKEN_LIFETIME does nothing in gateway mode") {
		t.Errorf("an ignored setting: %+v %q", g, warnings)
	}
}

func TestBadGatewaySettingsLeaveItOff(t *testing.T) {
	cases := map[string]struct {
		extra    map[string]string
		document func(map[string]any)
		want     string
	}{
		"an http issuer":           {map[string]string{keyGatewayIssuer: "http://gateway.example.com"}, nil, "is not an https URL"},
		"the relay as gateway":     {map[string]string{keyGatewayIssuer: "https://ssh.example.com"}, nil, "the relay's own issuer identifier"},
		"an http key set":          {map[string]string{keyGatewayJWKS: "http://gateway.example.com/jwks.json"}, nil, "is not an https URL"},
		"no audience":              {map[string]string{keyGatewayAudience: ""}, nil, "WAG_GATEWAY_AUDIENCE is not set"},
		"the relay as audience":    {map[string]string{keyGatewayAudience: "https://ssh.example.com"}, nil, "fronts the relay"},
		"only commas":              {map[string]string{keyGatewayAudience: ","}, nil, "names no audience"},
		"only commas and spaces":   {map[string]string{keyGatewayAudience: " , ,  "}, nil, "names no audience"},
		"an empty audience among":  {map[string]string{keyGatewayAudience: testGatewayResource + ", ,"}, nil, "fronts the relay"},
		"no agent access":          {map[string]string{keyAgentAccess: ""}, nil, "needs AGENT_ACCESS=on"},
		"ssh sign of another word": {map[string]string{keyGatewaySSHSign: "yes"}, nil, "is not on or off"},
		"an unknown member":        {nil, func(d map[string]any) { d["registrations"] = []any{} }, `is not one JSON object of "agents" and "people"`},
		"nobody":                   {nil, func(d map[string]any) { d["agents"], d["people"] = []any{}, []any{} }, "maps no agent and no person"},
		"a person to an agent": {nil, func(d map[string]any) {
			d["people"] = []any{map[string]any{"user": "ada", "relay_user": "wag:deploy"}}
		}, "no person's user name"},
		"a gateway user twice": {nil, func(d map[string]any) {
			d["people"] = []any{map[string]any{"user": "ada", "relay_user": "a"}, map[string]any{"user": "ada", "relay_user": "b"}}
		}, "twice"},
		"an agent without registration": {nil, func(d map[string]any) {
			d["agents"] = []any{map[string]any{"name": "deploy", "agent_id": "agent-1", "principal": "agent-deploy", "targets": []string{"web-*"}}}
		}, "without the gateway registration"},
		"an agent outside AGENT_TARGETS": {nil, func(d map[string]any) {
			d["agents"] = []any{map[string]any{"name": "deploy", "registration": "managed", "agent_id": "agent-1", "principal": "agent-deploy",
				"targets": []string{"db-1"}}}
		}, "db-1"},
		"an unknown person member": {nil, func(d map[string]any) {
			d["people"] = []any{map[string]any{"user": "ada", "relay_user": "a", "admin": true}}
		}, "is not an object of user"},
	}
	for name, c := range cases {
		document := gatewayDocument()
		if c.document != nil {
			c.document(document)
		}
		g, _, warnings := gatewayWarning(gatewayEnv(t, document, c.extra))
		if g != nil || !strings.Contains(warnings, c.want) || !strings.Contains(warnings, "WAG through the gateway is off") {
			t.Errorf("%s: %+v %q", name, g, warnings)
		}
	}
}

func TestTheGatewaySignsOnlyForPeopleWithPrincipals(t *testing.T) {
	sign := map[string]string{keyGatewaySSHSign: "on"}
	if g, _, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), sign)); g != nil || !strings.Contains(warnings, "without principals") {
		t.Errorf("a person without principals: %+v %q", g, warnings)
	}
	document := gatewayDocument()
	document["people"] = []any{map[string]any{"user": "ada", "relay_user": "ada@example.com", "principals": []string{"ops"}}}
	if g, _, warnings := gatewayWarning(gatewayEnv(t, document, sign)); g == nil || !g.SSHSign || warnings != "" {
		t.Errorf("with principals: %+v %q", g, warnings)
	}
}

func TestTheLoginKeyIsNeededOnlyForLoginTokens(t *testing.T) {
	vault := map[string]string{keyCertIssuer: IssuerVault, keyVaultAddr: "https://vault.example.com", keyVaultRole: "people", keyVaultSignPath: "ssh/sign/people",
		keyWAGIssuerAudience: "gateway-agents", keyWAGVaultMount: "jwt-agents", keyWAGVaultRole: "agents", keyWAGVaultSignPath: "ssh-agents/sign/agents",
		keyIDJAGIssuerAudience: "gateway-people", keyIDJAGVaultMount: "jwt-clients", keyIDJAGVaultRole: "people", keyIDJAGVaultSignPath: "ssh-clients/sign/people"}
	g, _, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), vault))
	if g == nil || g.AgentCertificates != nil || !strings.Contains(warnings, "WAG_GATEWAY_LOGIN_KEY is not set") {
		t.Errorf("vault without a login key: %+v %q", g, warnings)
	}
	vault[keyGatewayLoginKey] = "file:" + signingKeyFile(t, elliptic.P256(), 0o600)
	g, _, warnings = gatewayWarning(gatewayEnv(t, gatewayDocument(), vault))
	if g == nil || warnings != "" || g.LoginKey.Private == nil || g.AgentCertificates.VaultMount != "jwt-agents" || g.PersonCertificates.VaultMount != "jwt-clients" {
		t.Fatalf("vault with a login key: %+v %q", g, warnings)
	}
	for name, change := range map[string]map[string]string{
		"one audience for both":   {keyIDJAGIssuerAudience: "gateway-agents"},
		"the gateway as audience": {keyWAGIssuerAudience: testGateway},
		"one mount for both":      {keyIDJAGVaultMount: "jwt-agents"},
		"a login key of no use":   {keyGatewayLoginKey: "file:/nowhere"},
	} {
		settings := map[string]string{}
		for k, v := range vault {
			settings[k] = v
		}
		for k, v := range change {
			settings[k] = v
		}
		if g, _, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), settings)); g != nil {
			t.Errorf("%s: %+v %q", name, g, warnings)
		}
	}
	local := map[string]string{keyGatewayLoginKey: "file:" + signingKeyFile(t, elliptic.P256(), 0o600)}
	if g, _, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), local)); g == nil || !strings.Contains(warnings, "does nothing without CERT_ISSUER") {
		t.Errorf("a login key without Vault: %+v %q", g, warnings)
	}
}

func TestMoreGatewaySettingsThatLeaveItOff(t *testing.T) {
	cases := map[string]struct {
		extra map[string]string
		want  string
	}{
		"a non-canonical audience": {map[string]string{keyGatewayAudience: "https://MCP.example.com/mcp/"}, "fronts the relay"},
		"no sign-in":               {map[string]string{testIssuer: ""}, "needs sign-in"},
		"no PUBLIC_HOST":           {map[string]string{testPublicHost: ""}, "needs PUBLIC_HOST"},
		"the sign-in's issuer":     {map[string]string{keyGatewayIssuer: "https://login.example.com/tenant/v2.0"}, "OIDC_ISSUER"},
		"an unknown extension":     {map[string]string{keyGatewaySSHSign: "on", keyGatewaySSHExt: "permit-everything"}, "names something other than"},
		"a CA key that is not one": {map[string]string{keyGatewaySSHSign: "on", keyGatewaySSHCA: "not a key"}, "authorized_keys form"},
	}
	document := gatewayDocument()
	document["people"] = []any{map[string]any{"user": "ada", "relay_user": "ada@example.com", "principals": []string{"ops"}}}
	for name, c := range cases {
		g, _, warnings := gatewayWarning(gatewayEnv(t, document, c.extra))
		if g != nil || !strings.Contains(warnings, c.want) {
			t.Errorf("%s: %+v %q", name, g, warnings)
		}
	}
	lookalike := gatewayDocument()
	lookalike["people"] = []any{map[string]any{"user": "\uff57ag:deploy", "relay_user": "ada@example.com"}}
	if g, _, warnings := gatewayWarning(gatewayEnv(t, lookalike, nil)); g != nil || !strings.Contains(warnings, "reads as an agent") {
		t.Errorf("a gateway user that reads as an agent: %+v %q", g, warnings)
	}
	contents, _ := json.Marshal(gatewayDocument())
	trailing := gatewayEnv(t, gatewayDocument(), map[string]string{keyGatewayConfig: writeWAGFile(t, "trailing.json", append(contents, []byte(` {}`)...), 0o644)})
	if g, _, warnings := gatewayWarning(trailing); g != nil || !strings.Contains(warnings, `is not one JSON object`) {
		t.Errorf("data after the object: %+v %q", g, warnings)
	}
}

func TestGatewayModeIsAskedForInAnyCase(t *testing.T) {
	if g, _, warnings := gatewayWarning(gatewayEnv(t, gatewayDocument(), map[string]string{keyWAGAccess: "Gateway"})); g == nil || warnings != "" {
		t.Errorf("WAG_ACCESS=Gateway: %+v %q", g, warnings)
	}
}

func TestEachCertificatePathNeedsOnlyItsOwnLoginSettings(t *testing.T) {
	vault := map[string]string{keyCertIssuer: IssuerVault, keyVaultAddr: "https://vault.example.com", keyVaultRole: "people", keyVaultSignPath: "ssh/sign/people",
		keyGatewayLoginKey: "file:" + signingKeyFile(t, elliptic.P256(), 0o600)}
	agentsOnly, peopleOnly := gatewayDocument(), gatewayDocument()
	delete(agentsOnly, "people")
	delete(peopleOnly, "agents")
	agents := map[string]string{keyWAGIssuerAudience: "gateway-agents", keyWAGVaultMount: "jwt-agents", keyWAGVaultRole: "agents", keyWAGVaultSignPath: "ssh-agents/sign/agents"}
	people := map[string]string{keyIDJAGIssuerAudience: "gateway-people", keyIDJAGVaultMount: "jwt-clients", keyIDJAGVaultRole: "people", keyIDJAGVaultSignPath: "ssh-clients/sign/people"}
	for name, c := range map[string]struct {
		document map[string]any
		settings map[string]string
	}{"agents only": {agentsOnly, agents}, "people only": {peopleOnly, people}} {
		settings := map[string]string{}
		for _, part := range []map[string]string{vault, c.settings} {
			for k, v := range part {
				settings[k] = v
			}
		}
		g, _, warnings := gatewayWarning(gatewayEnv(t, c.document, settings))
		if g == nil || warnings != "" {
			t.Errorf("%s: %+v %q", name, g, warnings)
		}
	}
}

func TestGatewayAgentsDifferingOnlyByTenantAreTwoAgents(t *testing.T) {
	entry := func(name, tenant string) map[string]any {
		agent := map[string]any{"name": name, "registration": "managed", "agent_id": "agent-1", "principal": "agent-" + name, "targets": []string{"web-*"}}
		if tenant != "" {
			agent["tenant"] = tenant
		}
		return agent
	}
	cases := map[string]struct {
		agents []any
		clash  bool
	}{
		"two tenants":                {[]any{entry("corp", "t-corp"), entry("lab", "t-lab")}, false},
		"one tenant twice":           {[]any{entry("corp", "t-corp"), entry("lab", "t-corp")}, true},
		"a tenant and any tenant":    {[]any{entry("corp", "t-corp"), entry("lab", "")}, true},
		"another agent_id, same ten": {[]any{entry("corp", "t-corp"), map[string]any{"name": "lab", "registration": "managed", "agent_id": "agent-2", "tenant": "t-corp", "principal": "agent-lab", "targets": []string{"web-*"}}}, false},
		"another registration":       {[]any{entry("corp", ""), map[string]any{"name": "lab", "registration": "other", "agent_id": "agent-1", "principal": "agent-lab", "targets": []string{"web-*"}}}, false},
	}
	for name, c := range cases {
		document := gatewayDocument()
		document["agents"] = c.agents
		g, _, warnings := gatewayWarning(gatewayEnv(t, document, nil))
		if clashed := strings.Contains(warnings, "that can match the same agent"); clashed != c.clash || (g == nil) != c.clash {
			t.Errorf("%s: %+v %q", name, g, warnings)
		}
	}
}
