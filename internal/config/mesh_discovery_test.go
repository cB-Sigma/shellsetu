package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestDiscoveryIsReadWithItsGate: NETBIRD_TARGET_GROUPS and TAILSCALE_TARGET_TAGS, each with its complete gate and
// no other source, switch discovery on.
func TestDiscoveryIsReadWithItsGate(t *testing.T) {
	values := withMesh()
	values["NETBIRD_TARGET_GROUPS"] = " ch8i4ug6lnn4g9hqv7m2 ,ch8i4ug6lnn4g9hqv7m3"
	cfg, warnings := Load(env(values))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || !cfg.Access.Mesh.Discovery() {
		t.Fatalf("NetBird: mode = %v, warnings = %q, problems = %q", cfg.Access.Mode, warnings, cfg.Access.Problems)
	}
	if got := cfg.Access.Mesh.NetBird.TargetGroups; !reflect.DeepEqual(got, []string{"ch8i4ug6lnn4g9hqv7m2", "ch8i4ug6lnn4g9hqv7m3"}) {
		t.Errorf("target groups = %q", got)
	}

	values = withTailscale()
	values["TAILSCALE_TARGET_TAGS"] = "tag:prod, tag:staging-2"
	cfg, warnings = Load(env(values))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || !cfg.Access.Mesh.Discovery() {
		t.Fatalf("Tailscale: mode = %v, warnings = %q, problems = %q", cfg.Access.Mode, warnings, cfg.Access.Problems)
	}
	if got := cfg.Access.Mesh.Tailscale.TargetTags; !reflect.DeepEqual(got, []string{"tag:prod", "tag:staging-2"}) {
		t.Errorf("target tags = %q", got)
	}

	if cfg, _ := Load(env(withMesh())); cfg.Access.Mesh.Discovery() {
		t.Error("a gate alone discovers")
	}
	var none *Mesh
	if none.Discovery() {
		t.Error("no mesh discovers")
	}
}

// TestBrokenDiscovery: discovery without its own gate, with another source, or with values of the wrong shape is a
// broken configuration (the relay refuses everything with 503 misconfigured), never a wider one.
func TestBrokenDiscovery(t *testing.T) {
	netBird := func(change map[string]string, drop ...string) map[string]string {
		values := without(withMesh(), drop...)
		values["NETBIRD_TARGET_GROUPS"] = "ch8i4ug6lnn4g9hqv7m2"
		for key, value := range change {
			values[key] = value
		}
		return values
	}
	tailscale := func(change map[string]string, drop ...string) map[string]string {
		values := without(withTailscale(), drop...)
		values["TAILSCALE_TARGET_TAGS"] = "tag:prod"
		for key, value := range change {
			values[key] = value
		}
		return values
	}
	cases := map[string]struct {
		values map[string]string
		want   string
	}{
		"groups alone":                {map[string]string{"NETBIRD_TARGET_GROUPS": "ch8i4ug6lnn4g9hqv7m2"}, "NETBIRD_API_URL is not set"},
		"groups with sign-in only":    {netBird(nil, "NETBIRD_API_URL", "NETBIRD_API_TOKEN", "NETBIRD_SERVER_GROUPS"), "NETBIRD_API_URL is not set"},
		"groups without server group": {netBird(nil, "NETBIRD_SERVER_GROUPS"), "NETBIRD_SERVER_GROUPS is not set"},
		"groups with Tailscale's gate": {func() map[string]string {
			values := withTailscale()
			values["NETBIRD_TARGET_GROUPS"] = "ch8i4ug6lnn4g9hqv7m2"
			return values
		}(), "NETBIRD_TARGET_GROUPS and TAILSCALE_LOCALAPI_SOCKET are both set"},
		"groups by name":             {netBird(map[string]string{"NETBIRD_TARGET_GROUPS": "Prod servers"}), `NETBIRD_TARGET_GROUPS entry "Prod servers" is not a NetBird group ID`},
		"groups and the access API":  {netBird(map[string]string{"ACCESS_API_URL": "https://access.example.com"}), "NETBIRD_TARGET_GROUPS and ACCESS_API_URL are both set"},
		"groups and a static token":  {netBird(map[string]string{"ACCESS_API_TOKEN": "t0ken"}), "NETBIRD_TARGET_GROUPS and ACCESS_API_TOKEN are both set"},
		"groups and SSH_TARGETS":     {netBird(map[string]string{"SSH_TARGETS": "box=100.64.0.10"}), "NETBIRD_TARGET_GROUPS and SSH_TARGETS are both set"},
		"groups and bad SSH_TARGETS": {netBird(map[string]string{"SSH_TARGETS": "not a target"}), "NETBIRD_TARGET_GROUPS and SSH_TARGETS are both set"},
		"tags alone":                 {map[string]string{"TAILSCALE_TARGET_TAGS": "tag:prod"}, "TAILSCALE_LOCALAPI_SOCKET is not set"},
		"tags without capability":    {tailscale(nil, "TAILSCALE_CAPABILITY"), "TAILSCALE_CAPABILITY is not set"},
		"tags with NetBird's gate":   {func() map[string]string { v := withMesh(); v["TAILSCALE_TARGET_TAGS"] = "tag:prod"; return v }(), "are both set"},
		"a tag without tag:":         {tailscale(map[string]string{"TAILSCALE_TARGET_TAGS": "prod"}), `TAILSCALE_TARGET_TAGS entry "prod" is not a tag`},
		"an empty tag":               {tailscale(map[string]string{"TAILSCALE_TARGET_TAGS": "tag:prod,,tag:x"}), `TAILSCALE_TARGET_TAGS entry "" is not a tag`},
		"a wildcard tag":             {tailscale(map[string]string{"TAILSCALE_TARGET_TAGS": "tag:*"}), "is not a tag"},
		"too many tags":              {tailscale(map[string]string{"TAILSCALE_TARGET_TAGS": strings.TrimSuffix(strings.Repeat("tag:a,", 101), ",")}), "names more than 100 tags"},
		"tags and the access token":  {tailscale(map[string]string{"ACCESS_API_TOKEN": "static-token-0123456789"}), "TAILSCALE_TARGET_TAGS and ACCESS_API_TOKEN are both set"},
		"tags and SSH_TARGETS":       {tailscale(map[string]string{"SSH_TARGETS": "box=100.64.0.10"}), "TAILSCALE_TARGET_TAGS and SSH_TARGETS are both set"},
	}
	for name, c := range cases {
		cfg, _ := Load(env(c.values))
		if cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(cfg.Access.Problems, "\n"), c.want) {
			t.Errorf("%s: mode = %v, problems = %q; want broken with %q", name, cfg.Access.Mode, cfg.Access.Problems, c.want)
		}
	}
}
