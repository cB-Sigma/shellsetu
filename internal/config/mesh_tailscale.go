package config

import (
	"net/netip"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/cb-sigma/shellsetu/internal/mesh"
)

// Tailscale is how the relay reads the LocalAPI of the tailscaled beside it (docs/GUIDE.md, "Mesh access check
// (Tailscale)"). There is no API token: whoever can open the socket may ask WhoIs.
type Tailscale struct {
	// Socket is the LocalAPI's unix socket, e.g. /var/run/tailscale/tailscaled.sock (TAILSCALE_LOCALAPI_SOCKET).
	Socket string
	// Capability is the app capability the tailnet policy grants people towards the relay's node, naming the
	// servers they may reach, e.g. example.com/cap/shellsetu (TAILSCALE_CAPABILITY).
	Capability string
	// TargetTags are the tags whose nodes are the servers listed (TAILSCALE_TARGET_TAGS): discovery, in place of
	// SSH_TARGETS. Empty: no discovery.
	TargetTags []string
}

// MeshTailscale is the Tailscale mesh.
const MeshTailscale = "tailscale"

const (
	keyTailscaleSocket     = "TAILSCALE_LOCALAPI_SOCKET"
	keyTailscaleCapability = "TAILSCALE_CAPABILITY"
	keyTailscaleTags       = "TAILSCALE_TARGET_TAGS"
	// maxTargetTags bounds TAILSCALE_TARGET_TAGS.
	maxTargetTags = 100
	// maxSocketPath is what a unix socket's path may hold (sun_path is 108 bytes on Linux, with its NUL).
	maxSocketPath = 107
)

var (
	// tailscaleKeys switch the Tailscale check on.
	tailscaleKeys = []string{keyTailscaleSocket, keyTailscaleCapability, keyTailscaleTags}
)

// tailscale reads Tailscale's settings, both of which a Tailscale check needs.
func (l *loader) tailscale(problems *problemList) Tailscale {
	return Tailscale{Socket: l.tailscaleSocket(problems), Capability: l.tailscaleCapability(problems), TargetTags: l.targetTags(problems)}
}

// targetTags reads TAILSCALE_TARGET_TAGS: comma-separated tags (tag:prod).
func (l *loader) targetTags(problems *problemList) []string {
	value := l.text(keyTailscaleTags)
	if value == "" {
		return nil
	}
	var tags []string
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if !mesh.ValidTag(entry) {
			problems.add("%s entry %q is not a tag such as tag:prod", keyTailscaleTags, entry)
			return nil
		}
		tags = append(tags, entry)
	}
	if len(tags) > maxTargetTags {
		problems.add("%s names more than %d tags", keyTailscaleTags, maxTargetTags)
		return nil
	}
	return tags
}

// tailscaleSocket reads TAILSCALE_LOCALAPI_SOCKET: an absolute, clean path that fits a unix socket. Whether the
// socket is there is not checked: tailscaled may start after the relay, and until it answers nothing is allowed.
func (l *loader) tailscaleSocket(problems *problemList) string {
	value := l.required(keyTailscaleSocket, problems)
	if value == "" {
		return ""
	}
	if !filepath.IsAbs(value) || filepath.Clean(value) != value || len(value) > maxSocketPath || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		problems.add("%s=%q is not an absolute path of a unix socket (such as /var/run/tailscale/tailscaled.sock, at most %d bytes)", keyTailscaleSocket, value, maxSocketPath)
		return ""
	}
	return value
}

// tailscaleCapability reads TAILSCALE_CAPABILITY: <domain>/cap/<name>, on a domain that is not Tailscale's own
// (mesh.CapabilityProblem, the rule the gate holds to as well).
func (l *loader) tailscaleCapability(problems *problemList) string {
	value := l.required(keyTailscaleCapability, problems)
	if value == "" {
		return ""
	}
	if problem := mesh.CapabilityProblem(value); problem != "" {
		problems.add("%s=%q %s", keyTailscaleCapability, value, problem)
		return ""
	}
	return value
}

// tailscaleRanges are the addresses Tailscale's nodes can reach the relay from: those Tailscale gives them (IPv4
// CGNAT, and its IPv6 ULA prefix), and loopback, from which a tailscaled in userspace networking hands the relay every
// tailnet connection.
var tailscaleRanges = []struct {
	prefix netip.Prefix
	what   string
}{
	{netip.MustParsePrefix("100.64.0.0/10"), "Tailscale's addresses"},
	{netip.MustParsePrefix("fd7a:115c:a1e0::/48"), "Tailscale's addresses"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
}

// tailscaleProxies refuses TRUSTED_PROXIES entries that overlap tailscaleRanges while the Tailscale check is on: any
// node there could then name another's address in X-Forwarded-For and pass for that device. NetBird only warns about
// the tailnet overlap; with Tailscale, whose address is the whole device proof, it is a broken configuration. Loopback
// is refused too: with tailscaled in userspace networking every tailnet connection comes from loopback, and nothing on
// the relay's side tells such a connection from a local proxy's.
func tailscaleProxies(trusted []netip.Prefix, problems *problemList) {
	for _, prefix := range trusted {
		for _, refused := range tailscaleRanges {
			if prefix.Overlaps(refused.prefix) {
				problems.add("TRUSTED_PROXIES entry %s overlaps %s (%s): with %s set, a tailnet node could name another's address in "+
					"X-Forwarded-For; put the proxy in front on an address of its own, outside the tailnet and loopback", prefix, refused.what, refused.prefix, keyTailscaleSocket)
				return
			}
		}
	}
}
