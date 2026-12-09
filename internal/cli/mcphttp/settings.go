// Package mcphttp is `shellsetu mcp serve --http`: the remote MCP service for the relay's own agents (WAG). It is a
// service of its own, never part of the relay: an agent reaches it over MCP's streamable HTTP with the access token
// the relay gave it for this service's resource, and the service acts for that agent at the relay exactly as the
// command-line client does (a key made in memory, a certificate the relay signs for the agent, a ticket per
// connection), with the same tools and guards as `shellsetu mcp` on standard input and output. The relay stays a
// carrier of encrypted SSH.
//
// The service checks every request's token itself (the relay's key set, the type, the issuer, this service's resource
// as the only audience, the time and the agent's claims) and answers 401 with where its protected resource metadata
// is (RFC 9728) when it cannot be used. It then presents the same token to the relay, which issued it and checks it
// again, with the agent's mapping. That is not the token passthrough MCP forbids: the token was issued by the relay,
// for a resource the relay itself lists for the agent's registration, to be used at the relay's agent API; this
// service is one of the relay's resources, not a third party handing on a token meant for itself.
package mcphttp

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
)

// Settings are the service's settings (flags of `shellsetu mcp serve --http`, docs/GUIDE.md).
type Settings struct {
	// Relay is where the relay is reached (--relay): its API, its key set and its metadata.
	Relay string
	// Resource is this service's resource identifier (--resource): canonical, https (http only on loopback), and one of
	// the resources a registration lists at the relay. Tokens must name it, and only it, as their audience. Its path
	// is where MCP is served.
	Resource string
	// AuthorizationServer is the issuer of the tokens (--authorization-server): the relay's issuer identifier,
	// https://PUBLIC_HOST. Empty: the relay's own origin.
	AuthorizationServer string
	// Gateway takes a wag-gateway's tokens (--gateway): AuthorizationServer is then the gateway's issuer identifier,
	// required, whose RFC 8414 metadata names its keys; the relay runs in gateway mode.
	Gateway bool
	// ResourceName names the service in its metadata (--name).
	ResourceName string
	// Listen is the address to listen on (--http).
	Listen string
	// TLSCert and TLSKey serve TLS (--tls-cert, --tls-key); BehindTLS says a proxy in front terminates TLS
	// (--behind-tls). Without either, only a loopback address is served.
	TLSCert, TLSKey string
	BehindTLS       bool
	// MaxSessions and MaxSessionsPerAgent bound the MCP sessions at once, in all and for one agent.
	MaxSessions, MaxSessionsPerAgent int
	// MaxConcurrentCalls bounds the tool calls in flight at once in one session; more are refused.
	MaxConcurrentCalls int
	// MaxBody bounds a request's body.
	MaxBody int64
	// IdleTimeout closes a session without requests for that long; SessionTimeout closes any session that old.
	IdleTimeout, SessionTimeout time.Duration
	// ReadOnly is as `shellsetu mcp --read-only`.
	ReadOnly bool
	// KnownHostsFile is a known hosts file (this client's own form) to trust, read once and never written;
	// AcceptNewHostKeys trusts a server's key the first time this process sees it (kept in memory only).
	KnownHostsFile    string
	AcceptNewHostKeys bool
}

// The defaults of the limits.
const (
	DefaultMaxSessions         = 64
	DefaultMaxSessionsPerAgent = 4
	DefaultMaxConcurrentCalls  = 4
	// DefaultMaxBody holds write_file's largest content (1 MiB) written as JSON, where each byte may take six.
	DefaultMaxBody        = 8 << 20
	DefaultIdleTimeout    = 10 * time.Minute
	DefaultSessionTimeout = time.Hour
	defaultResourceName   = "ShellSetu"
)

// WithDefaults is s with the limits it leaves at zero set to their defaults, and the authorization server, when
// unset, the relay's origin.
func (s Settings) WithDefaults() Settings {
	if s.MaxSessions == 0 {
		s.MaxSessions = DefaultMaxSessions
	}
	if s.MaxSessionsPerAgent == 0 {
		s.MaxSessionsPerAgent = DefaultMaxSessionsPerAgent
	}
	if s.MaxConcurrentCalls == 0 {
		s.MaxConcurrentCalls = DefaultMaxConcurrentCalls
	}
	if s.MaxBody == 0 {
		s.MaxBody = DefaultMaxBody
	}
	if s.IdleTimeout == 0 {
		s.IdleTimeout = DefaultIdleTimeout
	}
	if s.SessionTimeout == 0 {
		s.SessionTimeout = DefaultSessionTimeout
	}
	if s.ResourceName == "" {
		s.ResourceName = defaultResourceName
	}
	// The relay as an origin, once: "ssh.example.com" (as SHELLSETU_SERVER often is) is https://ssh.example.com.
	if relay, err := relayclient.ParseServer(s.Relay); err == nil {
		s.Relay = relayclient.Origin(relay)
	}
	if s.AuthorizationServer == "" && !s.Gateway {
		s.AuthorizationServer = s.Relay
	}
	return s
}

// Check says what in s cannot be served; nil when all of it can.
func (s Settings) Check() error {
	if _, err := relayclient.ParseServer(s.Relay); err != nil {
		return fmt.Errorf("--relay: %w", err)
	}
	if err := checkResource(s.Resource); err != nil {
		return err
	}
	if err := s.checkAuthorizationServer(); err != nil {
		return err
	}
	if err := s.checkListen(); err != nil {
		return err
	}
	if s.MaxSessions < 1 || s.MaxSessionsPerAgent < 1 || s.MaxSessionsPerAgent > s.MaxSessions || s.MaxConcurrentCalls < 1 || s.MaxBody < 1<<10 {
		return errors.New("the limits must be positive, --max-sessions-per-agent at most --max-sessions, and --max-body at least 1024")
	}
	if s.IdleTimeout < time.Second || s.SessionTimeout < s.IdleTimeout {
		return errors.New("--idle-timeout must be at least a second, and --session-timeout at least --idle-timeout")
	}
	return nil
}

// checkResource: the resource is canonical (as RFC 8707 and MCP write it): https, or http on loopback, a host, no
// user, query or fragment, and no trailing slash in a path.
func checkResource(resource string) error {
	parsed, err := url.Parse(resource)
	if err != nil || parsed.String() != resource || !secureOrLoopback(parsed) || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.ForceQuery || strings.HasSuffix(parsed.Path, "/") || parsed.Host != strings.ToLower(parsed.Host) {
		return errors.New("--resource must be this service's canonical URL, such as https://mcp.example.com/mcp: https (http only on " +
			"loopback), lowercase host, no query, fragment or trailing slash")
	}
	if parsed.Path == wellKnown || strings.HasPrefix(parsed.Path, wellKnown+"/") {
		return errors.New("--resource may not be under /.well-known/, where the service's metadata is")
	}
	return nil
}

// secureOrLoopback: https, or http to a loopback address or localhost.
func secureOrLoopback(parsed *url.URL) bool {
	switch {
	case parsed.Host == "":
		return false
	case parsed.Scheme == "https":
		return true
	}
	return parsed.Scheme == "http" && loopback(parsed.Hostname())
}

// loopback: localhost or a loopback address.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkListen: plain http only on a loopback address, unless TLS is served here or by a proxy in front.
func (s Settings) checkListen() error {
	host, _, err := net.SplitHostPort(s.Listen)
	if err != nil {
		return fmt.Errorf("--http must be host:port: %w", err)
	}
	if (s.TLSCert == "") != (s.TLSKey == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	if s.TLSCert == "" && !s.BehindTLS && !loopback(host) {
		return errors.New("--http on an address that is not loopback serves plain HTTP: give --tls-cert and --tls-key, or --behind-tls " +
			"when a proxy in front terminates TLS")
	}
	return nil
}

// mcpPath is where MCP is served: the resource's path, "/" for none.
func (s Settings) mcpPath() string {
	parsed, _ := url.Parse(s.Resource)
	if parsed.Path == "" {
		return "/"
	}
	return parsed.Path
}

// metadataPath is where the protected resource metadata is (RFC 9728 §3.1): the well-known path, with the
// resource's path after it when it has one.
func (s Settings) metadataPath() string {
	parsed, _ := url.Parse(s.Resource)
	return wellKnownMetadata + parsed.Path
}

// metadataURL is the metadata's address, for the WWW-Authenticate challenge.
func (s Settings) metadataURL() string {
	parsed, _ := url.Parse(s.Resource)
	return parsed.Scheme + "://" + parsed.Host + s.metadataPath()
}

// wellKnown and wellKnownMetadata are RFC 8615's prefix and RFC 9728's well-known path.
const (
	wellKnown         = "/.well-known"
	wellKnownMetadata = wellKnown + "/oauth-protected-resource"
)

// checkAuthorizationServer: the relay's issuer identifier, https://<PUBLIC_HOST>; with --gateway the gateway's, which
// may have a path; https either way (http only on loopback), no query or fragment.
func (s Settings) checkAuthorizationServer() error {
	issuer, err := url.Parse(s.AuthorizationServer)
	usable := err == nil && s.AuthorizationServer != "" && secureOrLoopback(issuer) && issuer.RawQuery == "" && issuer.Fragment == "" && issuer.User == nil
	switch {
	case s.Gateway && !usable:
		return errors.New("--gateway needs --authorization-server: the gateway's issuer identifier, an https URL")
	case !s.Gateway && (!usable || issuer.Path != ""):
		return errors.New("--authorization-server must be the relay's issuer identifier, https://<PUBLIC_HOST>")
	}
	return nil
}
