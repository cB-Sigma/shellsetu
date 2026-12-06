package config

import (
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

// Agents is the relay's policy for sessions of AI agents (docs/GUIDE.md, "Agents"): which servers an agent may reach through
// the relay, for how long, how often, and how many at once. It is the outer bound: an access service may only narrow
// it. Off (nil) unless AGENT_ACCESS=on with sign-in; any agent setting that cannot be read leaves it off, never wider.
type Agents struct {
	// Targets are the IDs, or path.Match patterns, of the listed servers agents may reach (AGENT_TARGETS), matched
	// against the ID asked for only. Empty: none. Never applied to addr: targets.
	Targets []string
	// Networks bound agents' addresses (AGENT_ALLOWED_NETWORKS): the only rule for addr: targets and, when set, the
	// addresses the relay dials for a listed server. Empty: no addr: targets, and listed ones dialled as for people.
	Networks []netip.Prefix
	// MaxSession is how long an agent session lasts at most (AGENT_MAX_SESSION, default 15m, 1m to 8h).
	MaxSession time.Duration
	// MaxPerPerson and MaxSessions bound the agent sessions at once, of one person and of this relay
	// (AGENT_MAX_SESSIONS_PER_PERSON, default 4; AGENT_MAX_SESSIONS, default a quarter of RELAY_MAX_SESSIONS).
	MaxPerPerson int
	MaxSessions  int
	// TicketsPerMinute and CertificatesPerMinute bound one person's agent tickets and certificates
	// (AGENT_TICKETS_PER_MINUTE, default 30; AGENT_CERTIFICATES_PER_MINUTE, default 6).
	TicketsPerMinute      int
	CertificatesPerMinute int
	// RequireAccessPolicy: with an access service, agents are refused unless it states a policy for them
	// (AGENT_REQUIRE_ACCESS_POLICY, default true). Without one it changes nothing.
	RequireAccessPolicy bool
}

// The agent settings' names.
const (
	keyAgentAccess        = "AGENT_ACCESS"
	keyAgentTargets       = "AGENT_TARGETS"
	keyAgentNetworks      = "AGENT_ALLOWED_NETWORKS"
	keyAgentMaxSession    = "AGENT_MAX_SESSION"
	keyAgentPerPerson     = "AGENT_MAX_SESSIONS_PER_PERSON"
	keyAgentMaxSessions   = "AGENT_MAX_SESSIONS"
	keyAgentTickets       = "AGENT_TICKETS_PER_MINUTE"
	keyAgentCertificates  = "AGENT_CERTIFICATES_PER_MINUTE"
	keyAgentRequirePolicy = "AGENT_REQUIRE_ACCESS_POLICY"
	// agentsOff ends the warnings that leave agent access off.
	agentsOff = ": agent access is off until it is fixed"
)

// Defaults and bounds of the agent settings.
const (
	DefaultAgentMaxSession = 15 * time.Minute
	minAgentSession        = time.Minute
	maxAgentSession        = 8 * time.Hour
	maxAgentTargets        = 256
)

// agentKeys are the settings that mean nothing without AGENT_ACCESS=on.
var agentKeys = []string{
	keyAgentTargets, keyAgentNetworks, keyAgentMaxSession, keyAgentPerPerson, keyAgentMaxSessions, keyAgentTickets,
	keyAgentCertificates, keyAgentRequirePolicy,
}

// agentProblems collects why the agent settings cannot be used; one is enough to leave agents off.
type agentProblems struct{ found []string }

func (p *agentProblems) add(format string, args ...any) {
	p.found = append(p.found, fmt.Sprintf(format, args...))
}

// agents reads the AGENT_* settings for cfg (whose sign-in, CLI sign-in and personal connections are read already).
func (l *loader) agents(cfg Config) *Agents {
	if !l.agentsAsked() {
		return nil
	}
	if cfg.Access.Mode != AccessOn {
		l.warn(keyAgentAccess + "=on needs sign-in (OIDC_*): without one nobody can be told apart from an agent" + agentsOff)
		return nil
	}
	problems := &agentProblems{}
	l.agentSignIn(cfg.Access.CLI, problems)
	agents := &Agents{
		Targets:               l.agentTargets(problems),
		Networks:              l.agentNetworks(cfg.Personal, problems),
		MaxSession:            l.agentMaxSession(problems),
		MaxPerPerson:          l.agentCount(keyAgentPerPerson, 4, problems),
		MaxSessions:           l.agentCount(keyAgentMaxSessions, max(1, cfg.RelayMaxSessions/4), problems),
		TicketsPerMinute:      l.agentCount(keyAgentTickets, 30, problems),
		CertificatesPerMinute: l.agentCount(keyAgentCertificates, 6, problems),
		RequireAccessPolicy:   l.agentSwitch(keyAgentRequirePolicy, true, problems),
	}
	if len(problems.found) > 0 {
		for _, problem := range problems.found {
			l.warn(problem + agentsOff)
		}
		return nil
	}
	return agents
}

// agentsAsked reads AGENT_ACCESS: true only for on. Anything else is off, warned about when it is not off or unset,
// and the other agent settings are warned about when set without it.
func (l *loader) agentsAsked() bool {
	switch value := strings.ToLower(l.text(keyAgentAccess)); value {
	case "on":
		return true
	case "", "off":
	default:
		l.warn(keyAgentAccess + "=" + value + " is not on or off: agent access is off")
		return false
	}
	if l.anySet(agentKeys) {
		l.warn("AGENT_* settings are set but " + keyAgentAccess + " is not on: they do nothing, and agent sessions are refused")
	}
	return false
}

// agentSignIn: an agent app that is configured must be usable, and OIDC_AGENT_ROLE means nothing without it.
func (l *loader) agentSignIn(cli *CLISignIn, problems *agentProblems) {
	switch {
	case l.agentProblem != "":
		problems.add("%s cannot be used (above)", keyAgentClient)
	case l.text(keyAgentRole) != "" && l.text(keyAgentClient) == "":
		problems.add("%s is set without %s", keyAgentRole, keyAgentClient)
	case l.text(keyAgentClient) != "" && (cli == nil || cli.AgentClientID == ""):
		problems.add("%s needs the command-line sign-in (OIDC_CLI_CLIENT_ID and its settings), whose audience agent tokens share", keyAgentClient)
	}
}

// agentTargets reads AGENT_TARGETS: IDs or path.Match patterns, comma-separated. A pattern that cannot be read
// voids the setting.
func (l *loader) agentTargets(problems *agentProblems) []string {
	var targets []string
	for _, entry := range strings.Split(l.text(keyAgentTargets), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, err := path.Match(entry, ""); err != nil || len(entry) > 128 {
			problems.add("%s entry %q is not an ID or a pattern (* ? [...])", keyAgentTargets, entry)
			return nil
		}
		targets = append(targets, entry)
	}
	if len(targets) > maxAgentTargets {
		problems.add("%s names more than %d entries", keyAgentTargets, maxAgentTargets)
		return nil
	}
	return targets
}

// agentNetworks reads AGENT_ALLOWED_NETWORKS as SSH_ALLOWED_NETWORKS is read, and also refuses a network that
// reaches what the relay never dials (loopback, link-local, multicast, unspecified) and, where SSH_ALLOWED_NETWORKS
// is set, one that is not inside it.
func (l *loader) agentNetworks(personal Personal, problems *agentProblems) []netip.Prefix {
	value := l.text(keyAgentNetworks)
	if value == "" {
		return nil
	}
	networks, problem := allowedNetworks(value)
	if problem != "" {
		problems.add("%s %s", keyAgentNetworks, problem)
		return nil
	}
	for _, network := range networks {
		if reason := agentNetworkProblem(network, personal); reason != "" {
			problems.add("%s entry %s %s", keyAgentNetworks, network, reason)
			return nil
		}
	}
	return networks
}

// neverDialledNetworks are what the relay never dials (internal/http neverDialled), as networks.
var neverDialledNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/32"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

func agentNetworkProblem(network netip.Prefix, personal Personal) string {
	for _, never := range neverDialledNetworks {
		if network.Overlaps(never) {
			return "reaches addresses the relay never dials (" + never.String() + ")"
		}
	}
	if personal.Mode == PersonalRestricted && !insideAny(network, personal.Networks) {
		return "is not inside " + keyAllowedNetworks
	}
	return ""
}

// insideAny: network lies wholly inside one of networks.
func insideAny(network netip.Prefix, networks []netip.Prefix) bool {
	for _, outer := range networks {
		if outer.Bits() <= network.Bits() && outer.Contains(network.Addr()) {
			return true
		}
	}
	return false
}

func (l *loader) agentMaxSession(problems *agentProblems) time.Duration {
	value := l.text(keyAgentMaxSession)
	if value == "" {
		return DefaultAgentMaxSession
	}
	limit, err := time.ParseDuration(value)
	if err != nil || limit < minAgentSession || limit > maxAgentSession {
		problems.add("%s=%q is not a duration from 1m to 8h", keyAgentMaxSession, value)
		return 0
	}
	return limit
}

// agentCount reads a positive whole number.
func (l *loader) agentCount(key string, fallback int, problems *agentProblems) int {
	value := l.text(key)
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 100000 {
		problems.add("%s=%q is not a whole number from 1", key, value)
		return 0
	}
	return n
}

// agentSwitch reads true/false (or on/off).
func (l *loader) agentSwitch(key string, fallback bool, problems *agentProblems) bool {
	switch value := strings.ToLower(l.text(key)); value {
	case "":
		return fallback
	case "true", "on":
		return true
	case "false", "off":
		return false
	default:
		problems.add("%s=%q is not true or false", key, value)
		return fallback
	}
}
