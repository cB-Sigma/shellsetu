package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// Mesh is the optional mesh access check (docs/GUIDE.md, "Mesh access check (NetBird)"): after the relay has decided as it
// always does, the mesh is asked whether the person's device may reach the server, and a "no" removes the access.
// It never adds any. It needs the sign-in: any of its settings joins the sign-in group, and set incompletely or
// invalidly it makes the configuration AccessBroken.
type Mesh struct {
	// Provider is MeshNetBird or MeshTailscale.
	Provider string
	// NetBird is the NetBird management API the relay reads.
	NetBird NetBird
	// Tailscale is the tailscaled LocalAPI the relay reads (mesh_tailscale.go).
	Tailscale Tailscale
	// IdentityClaim is the sign-in claim compared with the mesh's owner e-mail (MESH_IDENTITY_CLAIM, default email).
	IdentityClaim string
	// RequireEmailVerified: a token's identity counts only when it says "email_verified": true
	// (MESH_REQUIRE_EMAIL_VERIFIED; by default when the identity claim is email and the issuer is not Entra ID,
	// which never sends that claim).
	RequireEmailVerified bool
	// CacheTTL is how old a cached answer may be for the host list only (MESH_CACHE_TTL, default 30s, 0 to 120s).
	CacheTTL time.Duration
	// RecheckEvery is how often running sessions are asked about again (MESH_RECHECK_EVERY, default 60s, 10s to 300s).
	RecheckEvery time.Duration
	// SilenceLimit is how long a running session lasts without a mesh answer (MESH_SILENCE_LIMIT, default the larger
	// of 2m and twice RecheckEvery plus 30s, the longest a round may take; from that least to 30m, so that one round
	// without an answer, however slow, never ends a session).
	SilenceLimit time.Duration
	// RatePerMinute is the relay's own budget of requests to the mesh API (MESH_API_RATE, default 100/min).
	RatePerMinute int
}

// NetBird is how the relay reads NetBird's management API.
type NetBird struct {
	// APIURL is the management API's origin, e.g. https://api.netbird.io (NETBIRD_API_URL); no path.
	APIURL string
	// Token is a service user's personal access token (NETBIRD_API_TOKEN), sent only to APIURL.
	Token Secret
	// Device is DevicePeer (the client address must be the person's own peer) or DeviceUser (any of the person's
	// peers; weaker) (NETBIRD_DEVICE, default peer).
	Device string
	// ServerGroups are the NetBird group IDs whose peers are servers (NETBIRD_SERVER_GROUPS); required.
	ServerGroups []string
	// TargetGroups are the NetBird group IDs whose peers are the servers listed (NETBIRD_TARGET_GROUPS): discovery,
	// in place of SSH_TARGETS. Empty: no discovery.
	TargetGroups []string
}

// Discovery reports whether the servers are found in the mesh (NETBIRD_TARGET_GROUPS or TAILSCALE_TARGET_TAGS).
func (m *Mesh) Discovery() bool {
	return m != nil && (len(m.NetBird.TargetGroups) > 0 || len(m.Tailscale.TargetTags) > 0)
}

// The mesh providers and NetBird's device modes.
const (
	MeshNetBird = "netbird"
	DevicePeer  = "peer"
	DeviceUser  = "user"
)

// The mesh settings' names.
const (
	keyNetBirdURL     = "NETBIRD_API_URL"
	keyNetBirdToken   = "NETBIRD_API_TOKEN"
	keyNetBirdDevice  = "NETBIRD_DEVICE"
	keyNetBirdGroups  = "NETBIRD_SERVER_GROUPS"
	keyNetBirdTargets = "NETBIRD_TARGET_GROUPS"
	keyIdentityClaim  = "MESH_IDENTITY_CLAIM"
	keyMeshCacheTTL   = "MESH_CACHE_TTL"
	keyMeshRecheck    = "MESH_RECHECK_EVERY"
	keyMeshSilence    = "MESH_SILENCE_LIMIT"
	keyMeshRate       = "MESH_API_RATE"
	keyEmailVerified  = "MESH_REQUIRE_EMAIL_VERIFIED"
	minNetBirdToken   = 20
	maxServerGroups   = 100
	defaultMeshRate   = 100
	maxMeshRate       = 1200
	maxSilenceLimit   = 30 * time.Minute
	defaultRecheck    = 60 * time.Second
	defaultMeshCache  = 30 * time.Second
	notADurationRange = "%s=%q is not a duration from %s to %s (such as 30s or 2m)"
)

var (
	// netBirdKeys and meshKeys switch the mesh check on, and with it the sign-in.
	netBirdKeys = []string{keyNetBirdURL, keyNetBirdToken, keyNetBirdDevice, keyNetBirdGroups, keyNetBirdTargets}
	meshKeys    = append(append([]string{keyIdentityClaim, keyEmailVerified, keyMeshCacheTTL, keyMeshRecheck, keyMeshSilence, keyMeshRate}, netBirdKeys...), tailscaleKeys...)
	// groupID is a NetBird group ID (an xid such as ch8i4ug6lnn4g9hqv7m0, or what a self-hosted server uses).
	groupID  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	meshRate = regexp.MustCompile(`^([0-9]{1,5})/min$`)
)

// netBirdRange is the network NetBird gives its peers their addresses in (CGNAT, RFC 6598).
var netBirdRange = netip.MustParsePrefix("100.64.0.0/10")

// mesh reads the mesh settings; nil when none is set. Called only once one of them has switched the sign-in on.
// issuer is the sign-in's (OIDC_ISSUER), on which the default of MESH_REQUIRE_EMAIL_VERIFIED depends.
func (l *loader) mesh(issuer string, trusted []netip.Prefix, problems *problemList) *Mesh {
	if !l.anySet(meshKeys) {
		return nil
	}
	settings := &Mesh{
		IdentityClaim: l.text(keyIdentityClaim),
		CacheTTL:      l.duration(keyMeshCacheTTL, defaultMeshCache, 0, 120*time.Second, problems),
		RecheckEvery:  l.duration(keyMeshRecheck, defaultRecheck, 10*time.Second, 300*time.Second, problems),
		RatePerMinute: l.meshRate(problems),
	}
	l.meshProvider(settings, problems)
	l.oneSource(settings, problems)
	least := mesh.MinSilenceLimit(settings.RecheckEvery)
	settings.SilenceLimit = l.duration(keyMeshSilence, mesh.SilenceLimitFor(settings.RecheckEvery), least, maxSilenceLimit, problems)
	if settings.IdentityClaim == "" {
		settings.IdentityClaim = claimEmail
	}
	if !claimName.MatchString(settings.IdentityClaim) {
		problems.add(keyIdentityClaim+"=%q is not a claim name", settings.IdentityClaim)
	}
	entra := isEntraIssuer(issuer)
	settings.RequireEmailVerified = l.emailVerified(settings.IdentityClaim == claimEmail && !entra, problems)
	if entra && settings.IdentityClaim == claimEmail {
		l.warnings = append(l.warnings, keyIdentityClaim+"=email with Entra ID: Entra sends no email_verified and its email claim is an attribute "+
			"administrators (and, for guests, other tenants) can set; prefer a claim you control, such as upn or preferred_username (docs/GUIDE.md, \"Mesh access check\")")
	}
	if settings.Provider == MeshTailscale {
		tailscaleProxies(trusted, problems)
		return settings
	}
	for _, prefix := range trusted {
		if prefix.Overlaps(netBirdRange) {
			l.warnings = append(l.warnings, fmt.Sprintf("TRUSTED_PROXIES entry %s overlaps NetBird's addresses (%s, or your NetBird network's range): with the mesh "+
				"check on, people's devices must reach the relay only through the proxy, or a device can name another's address in X-Forwarded-For",
				prefix, netBirdRange))
			break
		}
	}
	return settings
}

// meshProvider reads the one mesh that is set: NetBird or Tailscale, never both and never none.
func (l *loader) meshProvider(settings *Mesh, problems *problemList) {
	netBird, tailscale := l.anySet(netBirdKeys), l.anySet(tailscaleKeys)
	switch {
	case netBird && tailscale:
		problems.add("%s and %s are both set: the relay asks one mesh, choose NetBird or Tailscale", l.firstSet(netBirdKeys), l.firstSet(tailscaleKeys))
	case tailscale:
		settings.Provider, settings.Tailscale = MeshTailscale, l.tailscale(problems)
	case netBird:
		settings.Provider, settings.NetBird = MeshNetBird, l.netBird(problems)
	default:
		problems.add("%s is set without a mesh: set %s or %s and its settings", l.firstSet(meshKeys), keyNetBirdURL, keyTailscaleSocket)
	}
}

// oneSource: the servers come from one source. Discovery together with the access service or SSH_TARGETS (even one
// whose entries are all invalid) is a broken configuration: which list would hold is not the operator's to guess.
func (l *loader) oneSource(settings *Mesh, problems *problemList) {
	if !settings.Discovery() {
		return
	}
	key := keyNetBirdTargets
	if settings.Provider == MeshTailscale {
		key = keyTailscaleTags
	}
	if l.anySet(accessServiceKeys) {
		problems.add("%s and %s are both set: the servers come from one source, the mesh or the access service", key, l.firstSet(accessServiceKeys))
	}
	if l.text(keySSHTargets) != "" {
		problems.add("%s and %s are both set: the servers come from one source, the mesh or %s", key, keySSHTargets, keySSHTargets)
	}
}

// emailVerified reads MESH_REQUIRE_EMAIL_VERIFIED: true or false; unset is fallback.
func (l *loader) emailVerified(fallback bool, problems *problemList) bool {
	switch value := l.text(keyEmailVerified); value {
	case "":
		return fallback
	case "true":
		return true
	case "false":
		return false
	default:
		problems.add(keyEmailVerified+"=%q is not true or false", value)
		return true
	}
}

// isEntraIssuer: the sign-in issuer is Entra ID's, version 2.0 or 1.0 (sts.windows.net).
func isEntraIssuer(issuer string) bool {
	if oidc.IsEntra(issuer) {
		return true
	}
	parsed, err := url.Parse(issuer)
	return err == nil && parsed.Scheme == "https" && parsed.Host == "sts.windows.net"
}

// firstSet is the first of keys that is set.
func (l *loader) firstSet(keys []string) string {
	for _, key := range keys {
		if l.text(key) != "" {
			return key
		}
	}
	return ""
}

// netBird reads NetBird's settings, all of which a NetBird check needs (the device mode has a default).
func (l *loader) netBird(problems *problemList) NetBird {
	netBird := NetBird{
		APIURL: l.meshOrigin(problems),
		Token:  l.netBirdToken(problems),
		Device: l.text(keyNetBirdDevice),
	}
	if netBird.Device == "" {
		netBird.Device = DevicePeer
	}
	if netBird.Device != DevicePeer && netBird.Device != DeviceUser {
		problems.add(keyNetBirdDevice+"=%q is not %s or %s", netBird.Device, DevicePeer, DeviceUser)
	}
	netBird.ServerGroups = l.groupIDs(keyNetBirdGroups, true, problems)
	netBird.TargetGroups = l.groupIDs(keyNetBirdTargets, false, problems)
	return netBird
}

// meshOrigin reads NETBIRD_API_URL: an https origin (http for localhost and 127.0.0.1 only), without a path, user,
// query or fragment. The relay builds every request's URL from it and sends its token nowhere else.
func (l *loader) meshOrigin(problems *problemList) string {
	value := l.required(keyNetBirdURL, problems)
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if !validServiceURL(value) || err != nil || strings.Trim(parsed.Path, "/") != "" || parsed.RawPath != "" {
		problems.add("%s=%q is not an https origin such as https://api.netbird.io (no path, query or fragment)", keyNetBirdURL, value)
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

// netBirdToken reads NETBIRD_API_TOKEN. The value is never part of a problem.
func (l *loader) netBirdToken(problems *problemList) Secret {
	token := l.required(keyNetBirdToken, problems)
	if token == "" {
		return Secret{}
	}
	if len(token) < minNetBirdToken || len(token) > tokenLimit || !tokenShape.MatchString(token) {
		problems.add("%s must be visible ASCII without spaces, %d to %d characters", keyNetBirdToken, minNetBirdToken, tokenLimit)
		return Secret{}
	}
	return NewSecret(token)
}

// groupIDs reads NETBIRD_SERVER_GROUPS (required) or NETBIRD_TARGET_GROUPS: comma-separated group IDs, never names.
func (l *loader) groupIDs(key string, required bool, problems *problemList) []string {
	value := l.text(key)
	if required {
		value = l.required(key, problems)
	}
	if value == "" {
		return nil
	}
	var groups []string
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if !groupID.MatchString(entry) {
			problems.add("%s entry %q is not a NetBird group ID (letters, digits, '_' and '-'; IDs, never names)", key, entry)
			return nil
		}
		groups = append(groups, entry)
	}
	if len(groups) > maxServerGroups {
		problems.add("%s names more than %d groups", key, maxServerGroups)
		return nil
	}
	return groups
}

// duration reads a Go duration between low and high; unset is fallback. Anything else is a problem.
func (l *loader) duration(key string, fallback, low, high time.Duration, problems *problemList) time.Duration {
	value := l.text(key)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < low || parsed > high {
		problems.add(notADurationRange, key, value, low, high)
		return fallback
	}
	return parsed
}

// meshRate reads MESH_API_RATE: "<n>/min", 1 to 1200.
func (l *loader) meshRate(problems *problemList) int {
	value := l.text(keyMeshRate)
	if value == "" {
		return defaultMeshRate
	}
	match := meshRate.FindStringSubmatch(value)
	if match == nil {
		problems.add(keyMeshRate+"=%q is not a rate such as 100/min", value)
		return defaultMeshRate
	}
	rate, _ := strconv.Atoi(match[1])
	if rate < 1 || rate > maxMeshRate {
		problems.add("%s=%q must be from 1/min to %d/min", keyMeshRate, value, maxMeshRate)
		return defaultMeshRate
	}
	return rate
}
