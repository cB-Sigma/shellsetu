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
	if !personPrincipal("ops", Access{Vault: &Vault{Principals: "dev,ops"}}) || personPrincipal("agent-x", Access{Vault: &Vault{Principals: "dev,ops"}}) {
		t.Error("VAULT_PRINCIPALS are not told apart")
	}
	if !personPrincipal("ops", Access{StepCA: &StepCA{Principals: []string{"ops"}}}) {
		t.Error("STEP_CA_PRINCIPALS are not told apart")
	}
}

func TestTheAgentsCertificatePathIsRead(t *testing.T) {
	read := func(settings map[string]string, access Access) (*WAGCertificates, []string) {
		l := &loader{getenv: func(key string) string { return settings[key] }}
		problems := &problemList{}
		return l.wagCertificates(access, problems), problems.found
	}
	vault := Access{CertIssuer: IssuerVault, Vault: &Vault{JWTMount: "jwt", SSHSignPath: "ssh/sign/people"}}
	if c, problems := read(nil, vault); c == nil || len(problems) != 3 {
		t.Errorf("vault without settings: %+v %v", c, problems)
	}
	c, problems := read(map[string]string{keyWAGIssuerAudience: "vault-agents", keyWAGVaultMount: "jwt-agents", keyWAGVaultRole: "agents"}, vault)
	if len(problems) != 0 || c.IssuerAudience != "vault-agents" || c.VaultMount != "jwt-agents" || c.VaultRole != "agents" || c.VaultSignPath != "ssh/sign/people" {
		t.Errorf("vault: %+v %v", c, problems)
	}
	if _, problems := read(map[string]string{keyWAGIssuerAudience: "a", keyWAGVaultMount: "jwt", keyWAGVaultRole: "agents"}, vault); len(problems) != 1 ||
		!strings.Contains(problems[0], "is VAULT_JWT_MOUNT") {
		t.Errorf("the people's mount: %v", problems)
	}
	if c, problems := read(map[string]string{keyWAGIssuerAudience: "stepca-agents"}, Access{CertIssuer: IssuerStepCA}); c == nil || len(problems) != 0 {
		t.Errorf("step-ca: %+v %v", c, problems)
	}
	if c, problems := read(nil, Access{CertIssuer: IssuerLocal}); c != nil || len(problems) != 0 {
		t.Errorf("the relay's own CA: %+v %v", c, problems)
	}
}
