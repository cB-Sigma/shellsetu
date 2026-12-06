package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testNetBirdToken = "nbp_0123456789abcdefghijklmnopqrstuvwxyz"

// withMesh is a complete sign-in with a complete NetBird check.
func withMesh() map[string]string {
	return map[string]string{
		"OIDC_ISSUER":           "https://login.example/tenant/v2.0",
		"OIDC_CLIENT_ID":        "page-client",
		"NETBIRD_API_URL":       "https://api.netbird.io",
		"NETBIRD_API_TOKEN":     testNetBirdToken,
		"NETBIRD_SERVER_GROUPS": "ch8i4ug6lnn4g9hqv7m0, ch8i4ug6lnn4g9hqv7m1",
	}
}

func TestTheMeshIsOffUnlessConfigured(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"nothing":      {},
		"trial":        {"SSH_TARGETS": "a=10.0.0.1", "SSH_ALLOWED_NETWORKS": "100.64.0.0/10"},
		"sign-in only": without(withMesh(), "NETBIRD_API_URL", "NETBIRD_API_TOKEN", "NETBIRD_SERVER_GROUPS"),
		"everything else": func() map[string]string {
			values := complete()
			values["TRUSTED_PROXIES"] = "10.0.0.0/8"
			return values
		}(),
	} {
		cfg, warnings := Load(env(values))
		if cfg.Access.Mesh != nil || cfg.Access.Mode == AccessBroken || len(warnings) != 0 {
			t.Errorf("%s: mesh = %+v, mode = %v, warnings = %q", name, cfg.Access.Mesh, cfg.Access.Mode, warnings)
		}
	}
}

func TestACompleteMesh(t *testing.T) {
	cfg, warnings := Load(env(withMesh()))
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 {
		t.Fatalf("mode = %v, warnings = %q", cfg.Access.Mode, warnings)
	}
	want := &Mesh{
		Provider: MeshNetBird,
		NetBird: NetBird{
			APIURL: "https://api.netbird.io", Token: NewSecret(testNetBirdToken), Device: DevicePeer,
			ServerGroups: []string{"ch8i4ug6lnn4g9hqv7m0", "ch8i4ug6lnn4g9hqv7m1"},
		},
		IdentityClaim: "email", RequireEmailVerified: true, CacheTTL: 30 * time.Second, RecheckEvery: time.Minute, SilenceLimit: 150 * time.Second, RatePerMinute: 100,
	}
	if !reflect.DeepEqual(cfg.Access.Mesh, want) {
		t.Errorf("mesh = %+v\nwant %+v", cfg.Access.Mesh, want)
	}
	if printed := fmt.Sprintf("%v %+v %#v", cfg.Access.Mesh, cfg.Access.Mesh, cfg.Access.Mesh); strings.Contains(printed, testNetBirdToken) {
		t.Errorf("the token prints: %s", printed)
	}

	values := withMesh()
	values["NETBIRD_API_URL"] = "http://127.0.0.1:33073/"
	values["NETBIRD_DEVICE"] = "user"
	values["MESH_IDENTITY_CLAIM"] = "upn"
	values["MESH_CACHE_TTL"] = "0"
	values["MESH_RECHECK_EVERY"] = "10s"
	values["MESH_SILENCE_LIMIT"] = "50s"
	values["MESH_API_RATE"] = "1200/min"
	cfg, warnings = Load(env(values))
	mesh := cfg.Access.Mesh
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || mesh.NetBird.APIURL != "http://127.0.0.1:33073" || mesh.NetBird.Device != DeviceUser ||
		mesh.IdentityClaim != "upn" || mesh.CacheTTL != 0 || mesh.RecheckEvery != 10*time.Second || mesh.SilenceLimit != 50*time.Second || mesh.RatePerMinute != 1200 || mesh.RequireEmailVerified {
		t.Errorf("mode = %v, warnings = %q, mesh = %+v", cfg.Access.Mode, warnings, mesh)
	}
}

// TestPartialOrInvalidMeshSettingsBreakTheSignIn: anything short of a complete, valid mesh is a broken
// configuration (the relay refuses everything), never a relay without the check.
func TestPartialOrInvalidMeshSettingsBreakTheSignIn(t *testing.T) {
	cases := map[string]struct {
		change map[string]string
		drop   []string
		want   string
	}{
		"mesh without sign-in":      {drop: []string{"OIDC_ISSUER", "OIDC_CLIENT_ID"}, want: "OIDC_ISSUER is not set"},
		"no URL":                    {drop: []string{"NETBIRD_API_URL"}, want: "NETBIRD_API_URL is not set"},
		"no token":                  {drop: []string{"NETBIRD_API_TOKEN"}, want: "NETBIRD_API_TOKEN is not set"},
		"no server groups":          {drop: []string{"NETBIRD_SERVER_GROUPS"}, want: "NETBIRD_SERVER_GROUPS is not set"},
		"only a token":              {drop: []string{"NETBIRD_API_URL", "NETBIRD_SERVER_GROUPS"}, want: "NETBIRD_API_URL is not set"},
		"MESH_* without a mesh":     {drop: []string{"NETBIRD_API_URL", "NETBIRD_API_TOKEN", "NETBIRD_SERVER_GROUPS"}, change: map[string]string{"MESH_RECHECK_EVERY": "30s"}, want: "MESH_RECHECK_EVERY is set without a mesh"},
		"plain http":                {change: map[string]string{"NETBIRD_API_URL": "http://netbird.example"}, want: "NETBIRD_API_URL="},
		"a path":                    {change: map[string]string{"NETBIRD_API_URL": "https://netbird.example/api"}, want: "NETBIRD_API_URL="},
		"a user":                    {change: map[string]string{"NETBIRD_API_URL": "https://u:p@netbird.example"}, want: "NETBIRD_API_URL="},
		"a query":                   {change: map[string]string{"NETBIRD_API_URL": "https://netbird.example?x=1"}, want: "NETBIRD_API_URL="},
		"a fragment":                {change: map[string]string{"NETBIRD_API_URL": "https://netbird.example#x"}, want: "NETBIRD_API_URL="},
		"a short token":             {change: map[string]string{"NETBIRD_API_TOKEN": "short"}, want: "NETBIRD_API_TOKEN must be"},
		"a token with a space":      {change: map[string]string{"NETBIRD_API_TOKEN": "nbp_0123456789 abcdefghijklmn"}, want: "NETBIRD_API_TOKEN must be"},
		"an unknown device mode":    {change: map[string]string{"NETBIRD_DEVICE": "any"}, want: "NETBIRD_DEVICE="},
		"a group name":              {change: map[string]string{"NETBIRD_SERVER_GROUPS": "Production servers"}, want: "NETBIRD_SERVER_GROUPS entry"},
		"an empty group":            {change: map[string]string{"NETBIRD_SERVER_GROUPS": "a,,b"}, want: "NETBIRD_SERVER_GROUPS entry"},
		"a bad claim":               {change: map[string]string{"MESH_IDENTITY_CLAIM": "e mail"}, want: "MESH_IDENTITY_CLAIM="},
		"a long cache":              {change: map[string]string{"MESH_CACHE_TTL": "121s"}, want: "MESH_CACHE_TTL="},
		"a negative cache":          {change: map[string]string{"MESH_CACHE_TTL": "-1s"}, want: "MESH_CACHE_TTL="},
		"a cache in seconds":        {change: map[string]string{"MESH_CACHE_TTL": "30"}, want: "MESH_CACHE_TTL="},
		"a quick recheck":           {change: map[string]string{"MESH_RECHECK_EVERY": "9s"}, want: "MESH_RECHECK_EVERY="},
		"a slow recheck":            {change: map[string]string{"MESH_RECHECK_EVERY": "301s"}, want: "MESH_RECHECK_EVERY="},
		"silence under recheck":     {change: map[string]string{"MESH_RECHECK_EVERY": "60s", "MESH_SILENCE_LIMIT": "59s"}, want: "MESH_SILENCE_LIMIT="},
		"silence of one recheck":    {change: map[string]string{"MESH_RECHECK_EVERY": "60s", "MESH_SILENCE_LIMIT": "60s"}, want: "MESH_SILENCE_LIMIT="},
		"silence under two":         {change: map[string]string{"MESH_RECHECK_EVERY": "60s", "MESH_SILENCE_LIMIT": "119s"}, want: "MESH_SILENCE_LIMIT="},
		"email_verified neither":    {change: map[string]string{"MESH_REQUIRE_EMAIL_VERIFIED": "yes"}, want: "MESH_REQUIRE_EMAIL_VERIFIED="},
		"a long silence":            {change: map[string]string{"MESH_SILENCE_LIMIT": "31m"}, want: "MESH_SILENCE_LIMIT="},
		"a rate per second":         {change: map[string]string{"MESH_API_RATE": "2/s"}, want: "MESH_API_RATE="},
		"a zero rate":               {change: map[string]string{"MESH_API_RATE": "0/min"}, want: "MESH_API_RATE="},
		"too high a rate":           {change: map[string]string{"MESH_API_RATE": "5000/min"}, want: "MESH_API_RATE="},
		"Tailscale as well":         {change: map[string]string{"TAILSCALE_LOCALAPI_SOCKET": "/var/run/tailscale/tailscaled.sock"}, want: "are both set"},
		"discovery and SSH_TARGETS": {change: map[string]string{"NETBIRD_TARGET_GROUPS": "ch8i4ug6lnn4g9hqv7m0", "SSH_TARGETS": "a=10.0.0.1"}, want: "NETBIRD_TARGET_GROUPS and SSH_TARGETS are both set"},
	}
	for name, c := range cases {
		values := without(withMesh(), c.drop...)
		for key, value := range c.change {
			values[key] = value
		}
		cfg, warnings := Load(env(values))
		if cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(cfg.Access.Problems, "\n"), c.want) {
			t.Errorf("%s: mode = %v, problems = %q; want broken with %q", name, cfg.Access.Mode, cfg.Access.Problems, c.want)
		}
		if strings.Contains(strings.Join(warnings, "\n"), testNetBirdToken) {
			t.Errorf("%s: a warning holds the token", name)
		}
	}
}

// TestAnyMeshSettingAloneSwitchesSignInOn: one stray mesh setting is a broken sign-in, never silently ignored.
func TestAnyMeshSettingAloneSwitchesSignInOn(t *testing.T) {
	for _, key := range meshKeys {
		cfg, _ := Load(env(map[string]string{key: "x"}))
		if cfg.Access.Mode != AccessBroken {
			t.Errorf("%s alone: mode = %v", key, cfg.Access.Mode)
		}
	}
}

// TestTheSilenceLimitIsAtLeastTwoRounds: by default the larger of two minutes and two recheck intervals plus the
// longest a round may take (30s); set, it may be exactly that, never less.
func TestTheSilenceLimitIsAtLeastTwoRounds(t *testing.T) {
	for every, want := range map[string]time.Duration{"10s": 2 * time.Minute, "45s": 2 * time.Minute, "60s": 150 * time.Second, "90s": 210 * time.Second, "300s": 630 * time.Second} {
		values := withMesh()
		values["MESH_RECHECK_EVERY"] = every
		cfg, warnings := Load(env(values))
		if cfg.Access.Mode != AccessOn || len(warnings) != 0 || cfg.Access.Mesh.SilenceLimit != want {
			t.Errorf("every %s: %v %q %v; want %v", every, cfg.Access.Mode, warnings, cfg.Access.Mesh.SilenceLimit, want)
		}
	}
	values := withMesh()
	values["MESH_RECHECK_EVERY"], values["MESH_SILENCE_LIMIT"] = "60s", "150s"
	if cfg, _ := Load(env(values)); cfg.Access.Mode != AccessOn || cfg.Access.Mesh.SilenceLimit != 150*time.Second {
		t.Errorf("the least exactly: %v %+v", cfg.Access.Mode, cfg.Access.Mesh)
	}
	values["MESH_SILENCE_LIMIT"] = "120s"
	if cfg, warnings := Load(env(values)); cfg.Access.Mode != AccessBroken || !strings.Contains(strings.Join(warnings, "\n"), "from 2m30s to 30m0s") {
		t.Errorf("two rounds without the time a round may take: %v %q", cfg.Access.Mode, warnings)
	}
}

// TestWhenTheVerifiedAddressIsRequired: by default with the email claim, except at Entra ID (which never sends
// email_verified, and is warned about instead); never by default for another claim; as set when set.
func TestWhenTheVerifiedAddressIsRequired(t *testing.T) {
	cases := []struct {
		name, issuer, claim, setting string
		want, warned                 bool
	}{
		{"email", "https://login.example/tenant/v2.0", "", "", true, false},
		{"email at Entra", "https://login.microsoftonline.com/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/v2.0", "", "", false, true},
		{"email at Entra, version 1", "https://sts.windows.net/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/", "email", "", false, true},
		{"upn at Entra", "https://login.microsoftonline.com/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/v2.0", "upn", "", false, false},
		{"preferred_username", "https://login.example/tenant/v2.0", "preferred_username", "", false, false},
		{"set false", "https://login.example/tenant/v2.0", "", "false", false, false},
		{"set true", "https://login.example/tenant/v2.0", "upn", "true", true, false},
	}
	for _, c := range cases {
		values := withMesh()
		values["OIDC_ISSUER"] = c.issuer
		if c.claim != "" {
			values["MESH_IDENTITY_CLAIM"] = c.claim
		}
		if c.setting != "" {
			values["MESH_REQUIRE_EMAIL_VERIFIED"] = c.setting
		}
		cfg, warnings := Load(env(values))
		warned := strings.Contains(strings.Join(warnings, "\n"), "MESH_IDENTITY_CLAIM=email with Entra ID")
		if cfg.Access.Mesh == nil || cfg.Access.Mesh.RequireEmailVerified != c.want || warned != c.warned {
			t.Errorf("%s: %+v, warnings %q", c.name, cfg.Access.Mesh, warnings)
		}
	}
}

// TestTrustedProxiesOverNetBirdsAddressesAreWarnedAbout: a proxy network that overlaps NetBird's addresses is
// allowed (an ingress on the mesh's nodes) but warned about with the mesh on.
func TestTrustedProxiesOverNetBirdsAddressesAreWarnedAbout(t *testing.T) {
	for proxies, want := range map[string]bool{"100.64.0.0/10": true, "100.100.1.7": true, "10.42.0.0/16": false} {
		values := withMesh()
		values["TRUSTED_PROXIES"] = proxies
		_, warnings := Load(env(values))
		if warned := strings.Contains(strings.Join(warnings, "\n"), "overlaps NetBird's addresses"); warned != want {
			t.Errorf("%s: %q", proxies, warnings)
		}
	}
}
