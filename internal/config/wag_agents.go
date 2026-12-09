package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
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
	keyWAGRelayResources = "WAG_RELAY_RESOURCES"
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
	case access.Vault != nil && slices.Contains(trimmedList(access.Vault.Principals), principal):
		return true
	case access.StepCA != nil:
		return slices.Contains(access.StepCA.Principals, principal)
	}
	return false
}

// trimmedList is a comma-separated list, each item trimmed of spaces.
func trimmedList(list string) []string {
	items := strings.Split(list, ",")
	for i, item := range items {
		items[i] = strings.TrimSpace(item)
	}
	return items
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
			overlaps(other.Workspace, agent.Workspace) && overlaps(other.Tenant, agent.Tenant) {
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
// login tokens with Vault, OpenBao or step-ca, and Vault's agent mount, role and sign path, each its own, never the
// people's. Nil with the relay's own CA or none.
func (l *loader) wagCertificates(access Access, problems *problemList) *WAGCertificates {
	return l.issuerLogin(access, loginKeys{keyWAGIssuerAudience, keyWAGVaultMount, keyWAGVaultRole, keyWAGVaultSignPath}, problems)
}

// loginKeys are the settings of a certificate path on which the relay logs in with a token of its own: the
// audience, and Vault's or OpenBao's JWT mount, role and SSH sign path.
type loginKeys struct {
	audience, mount, role, signPath string
}

// issuerLogin reads such a path for the certificate issuer: the audience with Vault, OpenBao or step-ca, and Vault's
// mount, role and sign path, never the people's. Nil with the relay's own CA or none.
func (l *loader) issuerLogin(access Access, keys loginKeys, problems *problemList) *WAGCertificates {
	switch access.CertIssuer {
	case IssuerVault, IssuerOpenBao, IssuerStepCA:
	default:
		return nil
	}
	certs := &WAGCertificates{IssuerAudience: l.required(keys.audience, problems)}
	if access.CertIssuer == IssuerStepCA {
		return certs
	}
	certs.VaultMount = l.cleanPath(keys.mount, problems)
	certs.VaultRole = l.required(keys.role, problems)
	certs.VaultSignPath = l.cleanPath(keys.signPath, problems)
	if certs.VaultRole != "" && !claimName.MatchString(certs.VaultRole) {
		problems.add(keys.role+"=%q is not a role name", certs.VaultRole)
	}
	if access.Vault != nil {
		notThePeoples(certs, access.Vault, keys, problems)
	}
	return certs
}

// cleanPath reads a required Vault path as l.path does, and refuses one with "." or empty segments: it is compared
// with the people's paths, and Vault would take "ssh/./sign/people" for "ssh/sign/people".
func (l *loader) cleanPath(key string, problems *problemList) string {
	value := l.path(key, "", problems)
	if value != "" && path.Clean(value) != value {
		problems.add("%s=%q is not a path such as ssh/sign/role: no \".\" or empty segments", key, value)
		return ""
	}
	return value
}

// notThePeoples: the path's JWT mount and SSH sign path are not the people's, compared cleaned.
func notThePeoples(certs *WAGCertificates, people *Vault, keys loginKeys, problems *problemList) {
	if certs.VaultMount != "" && certs.VaultMount == path.Clean(people.JWTMount) {
		problems.add("%s is VAULT_JWT_MOUNT: this path logs in on a JWT mount of its own, which trusts the relay's keys", keys.mount)
	}
	if certs.VaultSignPath != "" && certs.VaultSignPath == path.Clean(people.SSHSignPath) {
		problems.add("%s is VAULT_SSH_SIGN_PATH: this path's certificates are signed by an SSH role of its own", keys.signPath)
	}
}

// issuerAudienceProblem: the audience of the relay's login tokens is no audience any other token of the relay's or of
// the people's sign-in has, so that neither an agent's access token nor a person's token logs in on the agents' role.
func issuerAudienceProblem(w *WAG, cfg Config) string {
	if w.Certificates == nil || w.Certificates.IssuerAudience == "" {
		return ""
	}
	taken := append(ListedResources(w.Registrations), w.Issuer, w.TokenEndpoint, cfg.Access.SignIn.ClientID, cfg.Access.SignIn.Audience)
	if cli := cfg.Access.CLI; cli != nil {
		taken = append(taken, cli.ClientID, cli.Resource, cli.AgentClientID)
	}
	if slices.Contains(taken, w.Certificates.IssuerAudience) {
		return fmt.Sprintf("%s=%q is an audience other tokens have (a listed resource, the relay, or the sign-in's client or audience): "+
			"give the agents' login tokens one of their own", keyWAGIssuerAudience, w.Certificates.IssuerAudience)
	}
	return ""
}

// ListedResources are the resources the registrations' policies list.
func ListedResources(registrations []json.RawMessage) []string {
	var resources []string
	for _, listed := range RegistrationResources(registrations) {
		resources = append(resources, listed...)
	}
	return resources
}

// RegistrationResources are the resources each registration's policy lists, by its id.
func RegistrationResources(registrations []json.RawMessage) map[string][]string {
	resources := map[string][]string{}
	for _, raw := range registrations {
		var registration struct {
			ID     string `json:"id"`
			Policy struct {
				Resources []string `json:"resources"`
			} `json:"policy"`
		}
		_ = json.Unmarshal(raw, &registration)
		resources[registration.ID] = append(resources[registration.ID], registration.Policy.Resources...)
	}
	return resources
}

// relayResources reads WAG_RELAY_RESOURCES: canonical https URLs, separated by commas, each a resource a registration
// lists. Unset: none.
func (l *loader) relayResources(registrations []json.RawMessage, problems *problemList) []string {
	value := l.text(keyWAGRelayResources)
	if value == "" {
		return nil
	}
	listed := ListedResources(registrations)
	var resources []string
	for _, resource := range strings.Split(value, ",") {
		resource = strings.TrimSpace(resource)
		switch {
		case !canonicalHTTPS(resource):
			problems.add("%s has %q, which is not a canonical https URL (no query, fragment or trailing slash)", keyWAGRelayResources, resource)
		case !slices.Contains(listed, resource):
			problems.add("%s has %q, which no registration in %s lists among its resources", keyWAGRelayResources, resource, keyWAGConfig)
		default:
			resources = append(resources, resource)
		}
	}
	return resources
}

// canonicalHTTPS: an https URL written as RFC 8707 and MCP write a resource: a lowercase host, no user, query,
// fragment or trailing slash.
func canonicalHTTPS(resource string) bool {
	parsed, err := url.Parse(resource)
	return err == nil && parsed.String() == resource && parsed.Scheme == "https" && parsed.Host != "" && parsed.Host == strings.ToLower(parsed.Host) &&
		parsed.User == nil && parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" && !strings.HasSuffix(parsed.Path, "/")
}
