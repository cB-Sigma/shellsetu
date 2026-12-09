package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/certs/policy"
)

// WAGAgent maps the agents a registration's grants name to one agent of the relay's: its own name, the SSH principal
// its certificates carry, and the servers it may reach (docs/GUIDE.md, "AI agents with WAG"). A grant must match
// exactly one entry; never a person's account.
type WAGAgent struct {
	// Name is the agent's name at the relay, unique: its access tokens' subject is "wag:<name>".
	Name string `json:"name"`
	// Registration is the WAG_CONFIG registration whose grants it matches.
	Registration string `json:"registration"`
	// AgentID and Subject match the grant's agent_id and sub; at least one is set.
	AgentID string `json:"agent_id"`
	Subject string `json:"subject"`
	// Workspace, when set, must be the grant's workspace.
	Workspace string `json:"workspace"`
	// Tenant, when set, must be the registration's pinned tenant.
	Tenant string `json:"tenant"`
	// Principal is the one SSH principal its certificates carry.
	Principal string `json:"principal"`
	// Targets are the IDs, or path.Match patterns, of the listed servers it may reach, each within AGENT_TARGETS.
	Targets []string `json:"targets"`
}

// The settings of the agents' certificate path.
const (
	keyWAGIssuerAudience = "WAG_ISSUER_AUDIENCE"
	keyWAGVaultMount     = "WAG_VAULT_JWT_MOUNT"
	keyWAGVaultRole      = "WAG_VAULT_JWT_ROLE"
	keyWAGVaultSignPath  = "WAG_VAULT_SSH_SIGN_PATH"
	// wagAgentsMember is WAG_CONFIG's optional second member.
	wagAgentsMember = "agents"
)

// wagMembers are WAG_CONFIG's members, spelled exactly.
var wagMembers = map[string]bool{wagRegistrationsMember: true, wagAgentsMember: true}

// wagAgentMembers are an agent entry's members, spelled exactly.
var wagAgentMembers = map[string]bool{"name": true, "registration": true, "agent_id": true, "subject": true, "workspace": true,
	"tenant": true, "principal": true, "targets": true}

// agentName is a DNS label: lowercase letters, digits and hyphens, at most 63, starting and ending with a letter or
// digit.
var agentName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// WAGCertificates is how agents' certificates are signed when the certificate issuer is not the relay's own CA: the
// relay logs in for the agent with a short token of its own, for this audience (WAG_ISSUER_AUDIENCE), on Vault's
// agent role (WAG_VAULT_*), or step-ca's agent provisioner.
type WAGCertificates struct {
	IssuerAudience string
	VaultMount     string
	VaultRole      string
	VaultSignPath  string
}

// registrationInfo is what the mapping needs of a registration: its id and pinned tenant.
type registrationInfo struct {
	ID     string `json:"id"`
	Tenant *struct {
		Value string `json:"value"`
	} `json:"tenant"`
}

// wagAgents reads WAG_CONFIG's agents for registrations and checks each against the others, AGENT_TARGETS and the
// person policy of the certificate issuer.
func wagAgents(raw []json.RawMessage, registrations []json.RawMessage, cfg Config) ([]WAGAgent, string) {
	pins := registrationPins(registrations)
	agents := make([]WAGAgent, 0, len(raw))
	for _, entry := range raw {
		agent, problem := decodeAgent(entry)
		if problem == "" {
			problem = agentProblem(agent, pins, cfg)
		}
		if problem == "" {
			problem = clashProblem(agent, agents)
		}
		if problem != "" {
			return nil, problem
		}
		agents = append(agents, agent)
	}
	return agents, ""
}

// registrationPins maps each registration's id to its pinned tenant ("" when it pins none).
func registrationPins(registrations []json.RawMessage) map[string]string {
	pins := map[string]string{}
	for _, raw := range registrations {
		var info registrationInfo
		_ = json.Unmarshal(raw, &info)
		pins[info.ID] = ""
		if info.Tenant != nil {
			pins[info.ID] = info.Tenant.Value
		}
	}
	return pins
}

// decodeAgent reads one entry strictly: its members spelled exactly, once each, none unknown.
func decodeAgent(entry json.RawMessage) (WAGAgent, string) {
	var agent WAGAgent
	decoder := json.NewDecoder(bytes.NewReader(entry))
	decoder.DisallowUnknownFields()
	if !exactMembers(entry, wagAgentMembers) || decoder.Decode(&agent) != nil {
		return WAGAgent{}, "has an agent that is not an object of name, registration, agent_id, subject, workspace, tenant, principal and targets"
	}
	return agent, ""
}

// agentProblem says why agent cannot be used on its own; empty when it can.
func agentProblem(agent WAGAgent, pins map[string]string, cfg Config) string {
	pinned, known := pins[agent.Registration]
	switch {
	case !agentName.MatchString(agent.Name):
		return fmt.Sprintf("has an agent named %q: a name is lowercase letters, digits and hyphens", agent.Name)
	case !known:
		return fmt.Sprintf("has agent %q for registration %q, which is not listed", agent.Name, agent.Registration)
	case agent.AgentID == "" && agent.Subject == "":
		return fmt.Sprintf("has agent %q that matches neither agent_id nor subject: it would be every agent of its registration", agent.Name)
	case agent.Tenant != "" && agent.Tenant != pinned:
		return fmt.Sprintf("has agent %q whose tenant is not its registration's pinned tenant", agent.Name)
	}
	if problem := principalProblem(agent, cfg); problem != "" {
		return problem
	}
	return targetsProblem(agent, cfg.Agents)
}

// principalProblem: an agent's principal is an SSH user name that no person's certificate can carry.
func principalProblem(agent WAGAgent, cfg Config) string {
	principal := agent.Principal
	switch {
	case strings.Contains(principal, "@") || !policy.ValidPrincipal(principal):
		return fmt.Sprintf("has agent %q whose principal %q is not an SSH user name", agent.Name, principal)
	case slices.Contains(policy.DeniedUsers, principal):
		return fmt.Sprintf("has agent %q whose principal %q is a system or administrative account", agent.Name, principal)
	case personPrincipal(principal, cfg.Access):
		return fmt.Sprintf("has agent %q whose principal %q a person's certificate can carry: an agent is never a person's account", agent.Name, principal)
	}
	return ""
}

// personPrincipal reports whether the certificate issuer's person policy can grant principal to a person: a fixed
// principal of the relay's settings, or, where people's own sign-in names become principals, any name that is not
// denied to them (LOCAL_CA_USER_DENY).
func personPrincipal(principal string, access Access) bool {
	switch {
	case access.LocalCA != nil:
		local := access.LocalCA
		return slices.Contains(local.Principals, principal) || (local.UserPrincipal && !slices.Contains(local.DenyUsers, principal))
	case access.Vault != nil && slices.Contains(strings.Split(access.Vault.Principals, ","), principal):
		return true
	case access.StepCA != nil:
		return slices.Contains(access.StepCA.Principals, principal)
	}
	return false
}

// targetsProblem: an agent reaches at least one listed server, and each of its targets is one AGENT_TARGETS allows.
func targetsProblem(agent WAGAgent, agents *Agents) string {
	if len(agent.Targets) == 0 {
		return fmt.Sprintf("has agent %q with no targets", agent.Name)
	}
	for _, target := range agent.Targets {
		if _, err := path.Match(target, ""); err != nil || strings.HasPrefix(target, "addr:") || !allowedBy(agents.Targets, target) {
			return fmt.Sprintf("has agent %q with target %q, which AGENT_TARGETS does not allow", agent.Name, target)
		}
	}
	return ""
}

// allowedBy: target is one of patterns, or matched by one.
func allowedBy(patterns []string, target string) bool {
	for _, pattern := range patterns {
		if matched, err := path.Match(pattern, target); pattern == target || (err == nil && matched) {
			return true
		}
	}
	return false
}

// clashProblem: agent's name is new, and no grant can match both it and one of earlier.
func clashProblem(agent WAGAgent, earlier []WAGAgent) string {
	for _, other := range earlier {
		if other.Name == agent.Name {
			return fmt.Sprintf("has two agents named %q", agent.Name)
		}
		if other.Registration == agent.Registration && overlaps(other.AgentID, agent.AgentID) && overlaps(other.Subject, agent.Subject) &&
			overlaps(other.Workspace, agent.Workspace) {
			return fmt.Sprintf("has agents %q and %q that can match the same agent", other.Name, agent.Name)
		}
	}
	return ""
}

// overlaps: two values of a match can both hold for one grant (either is unset, or they are equal).
func overlaps(a, b string) bool { return a == "" || b == "" || a == b }

// exactMembers reports whether contents is a JSON object whose members are among allowed, spelled exactly, each once.
func exactMembers(contents []byte, allowed map[string]bool) bool {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || !allowed[name] || seen[name] {
			return false
		}
		seen[name] = true
		var skipped json.RawMessage
		if decoder.Decode(&skipped) != nil {
			return false
		}
	}
	return true
}

// wagCertificates reads the agents' certificate path for the certificate issuer: an audience for the relay's own
// login tokens with Vault, OpenBao or step-ca, and Vault's agent mount and role. Nil with the relay's own CA or none.
func (l *loader) wagCertificates(access Access, problems *problemList) *WAGCertificates {
	switch access.CertIssuer {
	case IssuerVault, IssuerOpenBao, IssuerStepCA:
	default:
		return nil
	}
	certs := &WAGCertificates{IssuerAudience: l.required(keyWAGIssuerAudience, problems)}
	if access.CertIssuer == IssuerStepCA {
		return certs
	}
	certs.VaultMount = l.required(keyWAGVaultMount, problems)
	certs.VaultRole = l.required(keyWAGVaultRole, problems)
	certs.VaultSignPath = l.text(keyWAGVaultSignPath)
	if certs.VaultSignPath == "" && access.Vault != nil {
		certs.VaultSignPath = access.Vault.SSHSignPath
	}
	if access.Vault != nil && certs.VaultMount == access.Vault.JWTMount {
		problems.add("%s is VAULT_JWT_MOUNT: agents log in on a JWT mount of their own, which trusts the relay's keys", keyWAGVaultMount)
	}
	return certs
}
