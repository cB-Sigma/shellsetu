package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// agentEntry is a valid agent of testRegistration, with changes (a nil value removes a member).
func agentEntry(changes map[string]any) map[string]any {
	entry := map[string]any{"name": "deploy", "registration": "agents", "agent_id": "agent-1", "workspace": "wrkspc_1",
		"principal": "agent-deploy", "targets": []string{"web-1", "web-*"}}
	for k, v := range changes {
		if v == nil {
			delete(entry, k)
			continue
		}
		entry[k] = v
	}
	return entry
}

// wagAgentsFile writes a WAG_CONFIG with testRegistration and agents.
func wagAgentsFile(t *testing.T, agents ...any) string {
	t.Helper()
	contents, _ := json.Marshal(map[string]any{"registrations": []any{testRegistration(t)}, "agents": agents})
	return writeWAGFile(t, "wag.json", contents, 0o644)
}

func TestWAGAgentsAreRead(t *testing.T) {
	second := agentEntry(map[string]any{"name": "backup", "agent_id": "agent-2", "principal": "agent-backup", "tenant": "tenant-1"})
	w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: wagAgentsFile(t, agentEntry(nil), second)}))
	if w == nil || warnings != "" || len(w.Agents) != 2 {
		t.Fatalf("%+v %q", w, warnings)
	}
	if a := w.Agents[0]; a.Name != "deploy" || a.Registration != "agents" || a.AgentID != "agent-1" || a.Workspace != "wrkspc_1" ||
		a.Principal != "agent-deploy" || strings.Join(a.Targets, ",") != "web-1,web-*" {
		t.Errorf("%+v", a)
	}
}

func TestWAGAgentsThatMustBeRefused(t *testing.T) {
	cases := map[string]struct {
		agents []any
		want   string
	}{
		"unknown registration":     {[]any{agentEntry(map[string]any{"registration": "other"})}, "which is not listed"},
		"two of a name":            {[]any{agentEntry(nil), agentEntry(map[string]any{"agent_id": "agent-2", "principal": "agent-two"})}, `two agents named "deploy"`},
		"one grant, two agents":    {[]any{agentEntry(nil), agentEntry(map[string]any{"name": "other", "agent_id": nil, "subject": "wimse://x/agent-1"})}, "can match the same agent"},
		"registration only":        {[]any{agentEntry(map[string]any{"agent_id": nil})}, "neither agent_id nor subject"},
		"another tenant":           {[]any{agentEntry(map[string]any{"tenant": "tenant-2"})}, "not its registration's pinned tenant"},
		"an address":               {[]any{agentEntry(map[string]any{"principal": "deploy@example.com"})}, "is not an SSH user name"},
		"root":                     {[]any{agentEntry(map[string]any{"principal": "root"})}, "system or administrative account"},
		"no targets":               {[]any{agentEntry(map[string]any{"targets": []string{}})}, "with no targets"},
		"beyond AGENT_TARGETS":     {[]any{agentEntry(map[string]any{"targets": []string{"db-1"}})}, `target "db-1"`},
		"an addr: target":          {[]any{agentEntry(map[string]any{"targets": []string{"addr:192.0.2.1:22"}})}, "addr:"},
		"a name that is no label":  {[]any{agentEntry(map[string]any{"name": "Deploy"})}, "lowercase letters"},
		"an unknown member":        {[]any{agentEntry(map[string]any{"role": "admin"})}, "is not an object of"},
		"a member in another case": {[]any{agentEntry(map[string]any{"Principal": "agent-x"})}, "is not an object of"},
	}
	for name, c := range cases {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: wagAgentsFile(t, c.agents...)})); w != nil || !strings.Contains(warnings, c.want) {
			t.Errorf("%s: %+v, want %q in %q", name, w, c.want, warnings)
		}
	}
}

func TestWAGNeedsAgentAccess(t *testing.T) {
	if w, warnings := wagWarning(wagEnv(t, map[string]string{keyAgentAccess: "", keyAgentTargets: ""})); w != nil || !strings.Contains(warnings, "needs AGENT_ACCESS=on") {
		t.Errorf("%+v %q", w, warnings)
	}
}

func TestAnAgentsPrincipalIsNoPersons(t *testing.T) {
	local := Access{LocalCA: &LocalCA{Principals: []string{"deploy"}, UserPrincipal: true, DenyUsers: []string{"agent-ok"}}}
	for principal, want := range map[string]bool{"deploy": true, "agent-x": true, "agent-ok": false} {
		if got := personPrincipal(principal, local); got != want {
			t.Errorf("local CA, %s: %v, want %v", principal, got, want)
		}
	}
	fixed := Access{LocalCA: &LocalCA{Principals: []string{"deploy"}}}
	if personPrincipal("agent-x", fixed) || !personPrincipal("deploy", fixed) {
		t.Error("the local CA's fixed principals are not told apart")
	}
	if !personPrincipal("ops", Access{Vault: &Vault{Principals: "dev, ops"}}) || personPrincipal("agent-x", Access{Vault: &Vault{Principals: "dev, ops"}}) {
		t.Error("VAULT_PRINCIPALS are not told apart")
	}
	if !personPrincipal("ops", Access{StepCA: &StepCA{Principals: []string{"ops"}}}) {
		t.Error("STEP_CA_PRINCIPALS are not told apart")
	}
}

// readWAGCertificates reads the agents' certificate path from settings for access, with the problems found.
func readWAGCertificates(settings map[string]string, access Access) (*WAGCertificates, []string) {
	l := &loader{getenv: func(key string) string { return settings[key] }}
	problems := &problemList{}
	return l.wagCertificates(access, problems), problems.found
}

// peopleOnVault is a Vault access whose people sign in on jwt and sign on ssh/sign/people.
var peopleOnVault = Access{CertIssuer: IssuerVault, Vault: &Vault{JWTMount: "jwt", SSHSignPath: "ssh/sign/people"}}

// goodAgentsOnVault are usable settings for the agents' own Vault path.
var goodAgentsOnVault = map[string]string{keyWAGIssuerAudience: "vault-agents", keyWAGVaultMount: "/jwt-agents/", keyWAGVaultRole: "agents",
	keyWAGVaultSignPath: "ssh-agents/sign/agents/"}

// withSetting is a copy of settings with key set to value.
func withSetting(settings map[string]string, key, value string) map[string]string {
	changed := map[string]string{key: value}
	for k, v := range settings {
		if k != key {
			changed[k] = v
		}
	}
	return changed
}

func TestTheAgentsCertificatePathIsRead(t *testing.T) {
	if c, problems := readWAGCertificates(nil, peopleOnVault); c == nil || len(problems) != 4 {
		t.Errorf("vault without settings: %+v %v", c, problems)
	}
	c, problems := readWAGCertificates(goodAgentsOnVault, peopleOnVault)
	if len(problems) != 0 || c.IssuerAudience != "vault-agents" || c.VaultMount != "jwt-agents" || c.VaultRole != "agents" || c.VaultSignPath != "ssh-agents/sign/agents" {
		t.Errorf("vault: %+v %v", c, problems)
	}
	if c, problems := readWAGCertificates(map[string]string{keyWAGIssuerAudience: "stepca-agents"}, Access{CertIssuer: IssuerStepCA}); c == nil || len(problems) != 0 {
		t.Errorf("step-ca: %+v %v", c, problems)
	}
	if c, problems := readWAGCertificates(nil, Access{CertIssuer: IssuerLocal}); c != nil || len(problems) != 0 {
		t.Errorf("the relay's own CA: %+v %v", c, problems)
	}
}

func TestTheAgentsCertificatePathIsNeverThePeoples(t *testing.T) {
	for name, change := range map[string]struct{ key, value, want string }{
		"the people's mount":     {keyWAGVaultMount, "jwt/", "is VAULT_JWT_MOUNT"},
		"the people's sign path": {keyWAGVaultSignPath, "/ssh/sign/people", "is VAULT_SSH_SIGN_PATH"},
		"a path that climbs":     {keyWAGVaultSignPath, "ssh/../sign", "is not a path"},
		"a dot segment":          {keyWAGVaultSignPath, "ssh/./sign/people", "no \".\" or empty segments"},
		"an empty segment":       {keyWAGVaultMount, "jwt//agents", "is not a path"},
		"a role that is no name": {keyWAGVaultRole, "agents role", "is not a role name"},
	} {
		if _, problems := readWAGCertificates(withSetting(goodAgentsOnVault, change.key, change.value), peopleOnVault); len(problems) != 1 || !strings.Contains(problems[0], change.want) {
			t.Errorf("%s: %v", name, problems)
		}
	}
	dotted := Access{CertIssuer: IssuerVault, Vault: &Vault{JWTMount: "jwt", SSHSignPath: "ssh-agents/./sign/agents"}}
	if _, problems := readWAGCertificates(goodAgentsOnVault, dotted); len(problems) != 1 || !strings.Contains(problems[0], "is VAULT_SSH_SIGN_PATH") {
		t.Errorf("the people's path written with a dot: %v", problems)
	}
}

func TestTheAgentsLoginAudienceIsTheirsAlone(t *testing.T) {
	registration, _ := json.Marshal(map[string]any{"id": "agents", "policy": map[string]any{"resources": []string{"https://ssh.example.com/mcp"}}})
	w := &WAG{Issuer: "https://ssh.example.com", TokenEndpoint: "https://ssh.example.com" + WAGTokenPath, Registrations: []json.RawMessage{registration}}
	cfg := Config{Access: Access{SignIn: SignIn{ClientID: "page", Audience: "people"}, CLI: &CLISignIn{ClientID: "cli", Resource: "https://ssh.example.com", AgentClientID: "agent-app"}}}
	for _, audience := range []string{"https://ssh.example.com/mcp", "https://ssh.example.com", "page", "people", "cli", "agent-app", w.TokenEndpoint} {
		w.Certificates = &WAGCertificates{IssuerAudience: audience}
		if problem := issuerAudienceProblem(w, cfg); !strings.Contains(problem, "an audience other tokens have") {
			t.Errorf("%s: %q", audience, problem)
		}
	}
	w.Certificates = &WAGCertificates{IssuerAudience: "shellsetu-agents"}
	if problem := issuerAudienceProblem(w, cfg); problem != "" {
		t.Errorf("its own: %q", problem)
	}
}

func TestAnAgentsPrincipalMayBeNoPersonsFixedPrincipal(t *testing.T) {
	registration := []json.RawMessage{json.RawMessage(`{"id": "agents"}`)}
	agents := &Agents{Targets: []string{"web-*"}}
	for name, access := range map[string]Access{
		"LOCAL_CA_PRINCIPALS":  {LocalCA: &LocalCA{Principals: []string{"deploy"}}},
		"VAULT_SSH_PRINCIPALS": {Vault: &Vault{Principals: "ops, deploy"}},
		"STEP_CA_PRINCIPALS":   {StepCA: &StepCA{Principals: []string{"deploy"}}},
	} {
		entry, _ := json.Marshal(agentEntry(map[string]any{"principal": "deploy"}))
		if _, problem := wagAgents([]json.RawMessage{entry}, registration, Config{Access: access, Agents: agents}); !strings.Contains(problem, "a person's certificate can carry") {
			t.Errorf("%s: %q", name, problem)
		}
	}
}

func TestTheRelaysOwnResourcesAreListedOnes(t *testing.T) {
	w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGRelayResources: "https://ssh.example.com/mcp"}))
	if w == nil || warnings != "" || strings.Join(w.RelayResources, ",") != "https://ssh.example.com/mcp" {
		t.Fatalf("%+v %q", w, warnings)
	}
	if w, _ := wagWarning(wagEnv(t, nil)); w == nil || len(w.RelayResources) != 0 {
		t.Errorf("unset: %+v", w)
	}
	for value, want := range map[string]string{
		"https://api.example.com/mcp":  "no registration",
		"https://ssh.example.com/mcp/": "not a canonical https URL",
		"http://ssh.example.com/mcp":   "not a canonical https URL",
		"https://SSH.example.com/mcp":  "not a canonical https URL",
	} {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGRelayResources: value})); w != nil || !strings.Contains(warnings, want) {
			t.Errorf("%s: %+v %q", value, w, warnings)
		}
	}
}
