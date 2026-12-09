// Package config loads runtime configuration from environment variables.
//
// Every setting has a default, so the service starts with no environment at all: a new application is deployed
// before anyone has set its secrets. Without SSH_TARGETS the relay simply has no servers to offer. Sign-in (access.go)
// is off until one of its settings is set; set incompletely, the relay refuses every session and says why.
package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cb-sigma/shellsetu/internal/privacy"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
)

// Config holds all runtime settings.
type Config struct {
	// Port the HTTP server listens on (PORT, default 8080).
	Port int
	// LogLevel is debug, info, warn or error (LOG_LEVEL, default info).
	LogLevel slog.Level
	// ShutdownTimeout is how long in-flight requests get to finish on SIGTERM (SHUTDOWN_TIMEOUT_S, default 10).
	ShutdownTimeout time.Duration
	// SSHTargets are the servers the relay may connect to, each on its own port, 22 unless the entry names another
	// (SSH_TARGETS). Empty: the relay refuses every connection.
	SSHTargets []SSHTarget
	// RelayMaxSessions caps the SSH sessions relayed at once (RELAY_MAX_SESSIONS, default 64).
	RelayMaxSessions int
	// PublicHost is the one host name the service answers under (PUBLIC_HOST), lowercase, as browsers send it in the
	// Host header: "ssh.example.com", or "127.0.0.1:8080" locally. Empty: any host name is answered.
	PublicHost string
	// Access is the sign-in, certificate and access-service configuration (see Access). Its zero value is the trial:
	// no sign-in.
	Access Access
	// Personal says whether people may connect to addresses that are not listed servers (SSH_ALLOWED_NETWORKS).
	Personal Personal
	// ClientAddressLog is how much of a client address the relay's log lines and session events carry
	// (LOG_CLIENT_ADDRESS: full, truncated or off; default full). The access service always gets the whole address.
	ClientAddressLog privacy.ClientAddress
	// Webhook is where session events go (EVENTS_WEBHOOK_URL, EVENTS_WEBHOOK_SECRET); nil sends none.
	Webhook *Webhook
	// LogSearchURL is the template of the page's "Show logs" link (LOG_SEARCH_URL); empty shows none.
	LogSearchURL string
	// Assist is the AI suggestions' configuration (AI_PROVIDER and the other AI_* settings); nil when they are off.
	Assist *Assist
	// Agents is the relay's policy for AI agents' sessions (AGENT_*; agents.go); nil: agent sessions are refused.
	Agents *Agents
	// WAG is the relay's authorization server for agents that present a Workload Authorization Grant (WAG_*;
	// wag.go); nil: none, its routes do not exist.
	WAG *WAG
	// IDJAG is the relay's token endpoint for agents acting for a person (IDJAG_CONFIG); nil when off.
	IDJAG *IDJAG
	// Gateway is WAG through an external wag-gateway (WAG_ACCESS=gateway); nil when off. Exclusive: never with WAG or
	// IDJAG.
	Gateway *WAGGateway
	// Policy is the external policy decision point (POLICY_*); nil when off.
	Policy *Policy
	// Keychain is where the page keeps people's keychains (KEYCHAIN_DRIVER) and when a browser keychain locks
	// itself (KEYCHAIN_AUTOLOCK_MIN).
	Keychain Keychain
}

// SSHTarget is one server the relay may reach: the name people pick it by and the address the relay dials.
type SSHTarget struct {
	// Name identifies the server in the web app and in the relay's URL (lowercase letters, digits, "-" and ".").
	Name string
	// Host is an IP address or a DNS name, without a port or brackets.
	Host string
	// Port is the port the relay dials: 22 unless the entry names another (1 to 65535).
	Port int
}

// Load reads configuration through getenv (os.Getenv in production, a map in tests). It never fails: invalid values
// fall back to their defaults and are returned as warnings for the caller to log.
func Load(getenv func(string) string) (Config, []string) {
	l := loader{getenv: getenv}
	cfg := Config{
		Port:             l.int("PORT", 8080),
		LogLevel:         l.level("LOG_LEVEL", slog.LevelInfo),
		ShutdownTimeout:  time.Duration(l.int("SHUTDOWN_TIMEOUT_S", 10)) * time.Second,
		SSHTargets:       l.sshTargets(keySSHTargets),
		RelayMaxSessions: l.int("RELAY_MAX_SESSIONS", 64),
		PublicHost:       l.publicHost("PUBLIC_HOST"),
		Access:           l.access(),
	}
	cfg.Personal = l.personal(cfg.Access.Mode)
	cfg.Access.CLI = l.cliSignIn(cfg.Access.Mode, cfg.Access.SignIn, cfg.PublicHost)
	cfg.Agents = l.agents(cfg)
	cfg.WAG = l.wag(cfg)
	cfg.IDJAG = l.idjag(cfg)
	cfg.Gateway = l.gateway(cfg)
	cfg.Policy = l.policy(cfg)
	cfg.ClientAddressLog = l.clientAddressLog()
	cfg.Webhook = l.webhook()
	cfg.LogSearchURL = l.logSearchURL()
	cfg.Assist = l.assist()
	cfg.Keychain = l.keychainDriver(cfg.Access)
	cfg.Keychain.Driver = l.resolvedDriver(cfg.Keychain.Driver, cfg.Access)
	return cfg, l.warnings
}

// keySSHTargets names the configured servers.
const keySSHTargets = "SSH_TARGETS"

type loader struct {
	getenv   func(string) string
	warnings []string
	// agentProblem says why the agent app's sign-in cannot be used (cli.go); agent access is then off (agents.go).
	agentProblem string
}

func (l *loader) int(key string, fallback int) int {
	v := strings.TrimSpace(l.getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not a non-negative integer; using %d", key, v, fallback))
		return fallback
	}
	return n
}

func (l *loader) level(key string, fallback slog.Level) slog.Level {
	v := strings.TrimSpace(l.getenv(key))
	if v == "" {
		return fallback
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(v)); err != nil {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not debug, info, warn or error; using %s", key, v, fallback))
		return fallback
	}
	return level
}

// publicHostName is a DNS name or IPv4 address, optionally with a port: what a Host header holds.
var publicHostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)

// publicHost reads a bare host name ("ssh.example.com", or "localhost:8080" for local use), lowercased. Anything else
// (a URL, a path, spaces) is ignored with a warning, which leaves the host check off rather than refusing everyone.
func (l *loader) publicHost(key string) string {
	v := strings.ToLower(strings.TrimSpace(l.getenv(key)))
	if v == "" {
		return ""
	}
	if !publicHostName.MatchString(v) {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not a host name (optionally host:port, no scheme or path); ignored", key, v))
		return ""
	}
	return v
}

var (
	targetName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	targetHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	// numericHost is a host of digits and dots only: an IPv4 address, or something that looks like one.
	numericHost = regexp.MustCompile(`^[0-9.]+$`)
)

// notAnIPv4 reports whether host looks like an IPv4 address but is none netip reads ("010.0.0.5", "10.0.5",
// "10.0.0.256"): a resolver may read it as a name, or as octal, and dial something nobody meant.
func notAnIPv4(host string) bool {
	if !numericHost.MatchString(host) {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

// sshTargets reads "name=host,name=host:port". An entry that isn't a valid name and a host, optionally with a port of
// 1 to 65535 (an IPv6 address with a port in brackets: name=[2001:db8::1]:2222), is left out with a warning, so one
// typing mistake never opens the relay to an address or a port nobody meant.
func (l *loader) sshTargets(key string) []SSHTarget {
	var targets []SSHTarget
	seen := map[string]bool{}
	for _, entry := range strings.Split(l.getenv(key), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, address, ok := strings.Cut(entry, "=")
		name = strings.TrimSpace(name)
		host, port, validHost := targetAddress(strings.TrimSpace(address))
		switch {
		case !ok || !targetName.MatchString(name) || !validHost:
			l.warnings = append(l.warnings, fmt.Sprintf("%s entry %q is not name=host or name=host:port (a port of 1 to 65535; "+
				"an IPv6 address with a port in brackets, name=[2001:db8::1]:2222); left out", key, entry))
		case notAnIPv4(host):
			l.warnings = append(l.warnings, fmt.Sprintf("%s entry %q has a host that looks like an IPv4 address but is none "+
				"(no leading zeros, four numbers of 0 to 255); left out", key, entry))
		case seen[name]:
			l.warnings = append(l.warnings, fmt.Sprintf("%s names %q twice; the first is kept", key, name))
		default:
			seen[name] = true
			targets = append(targets, SSHTarget{Name: name, Host: host, Port: port})
		}
	}
	return targets
}

// targetAddress reads an SSH_TARGETS address: a host (an IP address or a DNS name) on port 22, "host:port" (an IPv4
// address or a DNS name), or "[IPv6]:port". The port is read by sshaddr.ParsePort: 1 to 65535, in plain decimal.
func targetAddress(text string) (host string, port int, ok bool) {
	if strings.HasPrefix(text, "[") {
		inner, portText, found := strings.Cut(text[1:], "]:")
		port, ok = sshaddr.ParsePort(portText)
		ip := net.ParseIP(inner)
		return inner, port, found && ok && ip != nil && strings.Contains(inner, ":")
	}
	if strings.Count(text, ":") == 1 {
		name, portText, _ := strings.Cut(text, ":")
		port, ok = sshaddr.ParsePort(portText)
		return name, port, ok && targetHost.MatchString(name)
	}
	return text, sshaddr.DefaultPort, net.ParseIP(text) != nil || targetHost.MatchString(text)
}
