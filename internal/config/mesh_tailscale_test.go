package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// withTailscale is a complete sign-in with a complete Tailscale check.
func withTailscale() map[string]string {
	return map[string]string{
		"OIDC_ISSUER":               "https://login.example/tenant/v2.0",
		"OIDC_CLIENT_ID":            "page-client",
		"TAILSCALE_LOCALAPI_SOCKET": "/var/run/tailscale/tailscaled.sock",
		"TAILSCALE_CAPABILITY":      "example.com/cap/shellsetu",
	}
}

func TestACompleteTailscaleMesh(t *testing.T) {
	cfg, warnings := Load(env(withTailscale()))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 {
		t.Fatalf("mode = %v, warnings = %q, problems = %q", cfg.Access.Mode, warnings, cfg.Access.Problems)
	}
	want := &Mesh{
		Provider:      MeshTailscale,
		Tailscale:     Tailscale{Socket: "/var/run/tailscale/tailscaled.sock", Capability: "example.com/cap/shellsetu"},
		IdentityClaim: "email", RequireEmailVerified: true, CacheTTL: 30 * time.Second, RecheckEvery: time.Minute, SilenceLimit: 150 * time.Second, RatePerMinute: 100,
	}
	if !reflect.DeepEqual(cfg.Access.Mesh, want) {
		t.Errorf("mesh = %+v\nwant %+v", cfg.Access.Mesh, want)
	}

	values := withTailscale()
	values["TAILSCALE_LOCALAPI_SOCKET"] = "/tmp/ts.sock"
	values["TAILSCALE_CAPABILITY"] = "ops.example.co.uk/cap/web-ssh.v1"
	values["MESH_IDENTITY_CLAIM"] = "upn"
	values["MESH_RECHECK_EVERY"] = "10s"
	values["MESH_SILENCE_LIMIT"] = "50s"
	cfg, warnings = Load(env(values))
	mesh := cfg.Access.Mesh
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || mesh.Provider != MeshTailscale || mesh.Tailscale.Socket != "/tmp/ts.sock" ||
		mesh.Tailscale.Capability != "ops.example.co.uk/cap/web-ssh.v1" || mesh.IdentityClaim != "upn" || mesh.RecheckEvery != 10*time.Second ||
		mesh.SilenceLimit != 50*time.Second || mesh.NetBird.APIURL != "" {
		t.Errorf("mode = %v, problems = %q, mesh = %+v", cfg.Access.Mode, cfg.Access.Problems, mesh)
	}
}

// TestPartialOrInvalidTailscaleSettingsBreakTheSignIn: anything short of one complete, valid mesh is a broken
// configuration (the relay refuses everything), never a relay without the check.
func TestPartialOrInvalidTailscaleSettingsBreakTheSignIn(t *testing.T) {
	cases := map[string]struct {
		change map[string]string
		drop   []string
		want   string
	}{
		"without sign-in":           {drop: []string{"OIDC_ISSUER", "OIDC_CLIENT_ID"}, want: "OIDC_ISSUER is not set"},
		"no socket":                 {drop: []string{"TAILSCALE_LOCALAPI_SOCKET"}, want: "TAILSCALE_LOCALAPI_SOCKET is not set"},
		"no capability":             {drop: []string{"TAILSCALE_CAPABILITY"}, want: "TAILSCALE_CAPABILITY is not set"},
		"MESH_* only":               {drop: []string{"TAILSCALE_LOCALAPI_SOCKET", "TAILSCALE_CAPABILITY"}, change: map[string]string{"MESH_SILENCE_LIMIT": "5m"}, want: "MESH_SILENCE_LIMIT is set without a mesh"},
		"NetBird as well":           {change: map[string]string{"NETBIRD_API_URL": "https://api.netbird.io"}, want: "NETBIRD_API_URL and TAILSCALE_LOCALAPI_SOCKET are both set"},
		"a NetBird token as well":   {change: map[string]string{"NETBIRD_API_TOKEN": "nbp_0123456789abcdefghijklmnopqrstuvwxyz"}, want: "are both set"},
		"a NetBird mode as well":    {change: map[string]string{"NETBIRD_DEVICE": "peer"}, want: "are both set"},
		"tags and SSH_TARGETS":      {change: map[string]string{"TAILSCALE_TARGET_TAGS": "tag:prod", "SSH_TARGETS": "a=100.64.0.1"}, want: "TAILSCALE_TARGET_TAGS and SSH_TARGETS are both set"},
		"a relative socket":         {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "tailscaled.sock"}, want: "TAILSCALE_LOCALAPI_SOCKET="},
		"an unclean socket path":    {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "/var/run/../run/tailscale/tailscaled.sock"}, want: "TAILSCALE_LOCALAPI_SOCKET="},
		"a trailing slash":          {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "/var/run/tailscale/"}, want: "TAILSCALE_LOCALAPI_SOCKET="},
		"a URL for a socket":        {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "http://127.0.0.1:41112"}, want: "TAILSCALE_LOCALAPI_SOCKET="},
		"too long a socket path":    {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "/" + strings.Repeat("a", 107)}, want: "TAILSCALE_LOCALAPI_SOCKET="},
		"a control character":       {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "/run/ts\n.sock"}, want: "TAILSCALE_LOCALAPI_SOCKET="},
		"a capability without /cap": {change: map[string]string{"TAILSCALE_CAPABILITY": "example.com/shellsetu"}, want: "TAILSCALE_CAPABILITY="},
		"a capability, no domain":   {change: map[string]string{"TAILSCALE_CAPABILITY": "shellsetu/cap/ssh"}, want: "TAILSCALE_CAPABILITY="},
		"a capability, no name":     {change: map[string]string{"TAILSCALE_CAPABILITY": "example.com/cap/"}, want: "TAILSCALE_CAPABILITY="},
		"a capability in capitals":  {change: map[string]string{"TAILSCALE_CAPABILITY": "Example.com/cap/shellsetu"}, want: "TAILSCALE_CAPABILITY="},
		"a capability with a space": {change: map[string]string{"TAILSCALE_CAPABILITY": "example.com/cap/shell setu"}, want: "TAILSCALE_CAPABILITY="},
		"a capability with https":   {change: map[string]string{"TAILSCALE_CAPABILITY": "https://example.com/cap/shellsetu"}, want: "TAILSCALE_CAPABILITY="},
		"Tailscale's own domain":    {change: map[string]string{"TAILSCALE_CAPABILITY": "tailscale.com/cap/shellsetu"}, want: "reserves"},
		"Tailscale's subdomain":     {change: map[string]string{"TAILSCALE_CAPABILITY": "x.tailscale.io/cap/shellsetu"}, want: "reserves"},
		"proxies over the tailnet":  {change: map[string]string{"TRUSTED_PROXIES": "100.64.0.0/10"}, want: "TRUSTED_PROXIES entry 100.64.0.0/10 overlaps Tailscale's addresses"},
		"one tailnet node a proxy":  {change: map[string]string{"TRUSTED_PROXIES": "10.0.0.0/8,100.101.102.103"}, want: "overlaps Tailscale's addresses"},
		"a wide proxy network":      {change: map[string]string{"TRUSTED_PROXIES": "64.0.0.0/2"}, want: "overlaps Tailscale's addresses"},
		"the tailnet's IPv6":        {change: map[string]string{"TRUSTED_PROXIES": "fd7a:115c:a1e0::/64"}, want: "overlaps Tailscale's addresses"},
		"a loopback proxy":          {change: map[string]string{"TRUSTED_PROXIES": "127.0.0.1"}, want: "TRUSTED_PROXIES entry 127.0.0.1/32 overlaps loopback"},
		"a loopback network":        {change: map[string]string{"TRUSTED_PROXIES": "10.0.0.0/8,127.0.0.0/8"}, want: "overlaps loopback"},
		"the IPv6 loopback":         {change: map[string]string{"TRUSTED_PROXIES": "::1"}, want: "overlaps loopback"},
		"a mapped loopback":         {change: map[string]string{"TRUSTED_PROXIES": "::ffff:127.0.0.1"}, want: "overlaps loopback"},
		"a bad claim":               {change: map[string]string{"MESH_IDENTITY_CLAIM": "e mail"}, want: "MESH_IDENTITY_CLAIM="},
		"a quick recheck":           {change: map[string]string{"MESH_RECHECK_EVERY": "1s"}, want: "MESH_RECHECK_EVERY="},
	}
	for name, c := range cases {
		values := without(withTailscale(), c.drop...)
		for key, value := range c.change {
			values[key] = value
		}
		cfg, _ := Load(env(values))
		if cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(cfg.Access.Problems, "\n"), c.want) {
			t.Errorf("%s: mode = %v, problems = %q; want broken with %q", name, cfg.Access.Mode, cfg.Access.Problems, c.want)
		}
	}
}

// TestProxiesOutsideTheTailnetAreFine: a proxy named by an address outside Tailscale's ranges keeps the check on.
func TestProxiesOutsideTheTailnetAreFine(t *testing.T) {
	values := withTailscale()
	values["TRUSTED_PROXIES"] = "10.42.0.0/16,192.168.1.7,fd00::/16"
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 {
		t.Errorf("mode = %v, problems = %q, warnings = %q", cfg.Access.Mode, cfg.Access.Problems, warnings)
	}
}

// TestAMappedProxyNetworkIsWarnedAbout: an IPv4-mapped IPv6 network in TRUSTED_PROXIES matches no client address
// (they are compared as IPv4).
func TestAMappedProxyNetworkIsWarnedAbout(t *testing.T) {
	values := withTailscale()
	values["TRUSTED_PROXIES"] = "::ffff:100.64.0.0/106"
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessOn || !strings.Contains(strings.Join(warnings, "\n"), "IPv4-mapped") {
		t.Errorf("mode = %v, problems = %q, warnings = %q", cfg.Access.Mode, cfg.Access.Problems, warnings)
	}
}

// TestBothMeshesComplete: a complete NetBird and a complete Tailscale together are still broken.
func TestBothMeshesComplete(t *testing.T) {
	values := withMesh()
	for key, value := range withTailscale() {
		values[key] = value
	}
	cfg, _ := Load(env(values))
	if cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(cfg.Access.Problems, "\n"), "are both set") {
		t.Errorf("mode = %v, problems = %q", cfg.Access.Mode, cfg.Access.Problems)
	}
	if strings.Contains(strings.Join(cfg.Access.Problems, "\n"), testNetBirdToken) {
		t.Error("a problem holds the token")
	}
}
