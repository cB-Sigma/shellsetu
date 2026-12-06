package config

import (
	"net/netip"
	"strings"
	"testing"
)

func with(values map[string]string, key, value string) map[string]string {
	values[key] = value
	return values
}

func prefixes(t *testing.T, texts ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(texts))
	for _, text := range texts {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}

func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestPersonalIsOffByDefault: unset or empty means off, with and without sign-in, without a word in the log.
func TestPersonalIsOffByDefault(t *testing.T) {
	for _, value := range []string{"", "  "} {
		for _, base := range []map[string]string{{"SSH_TARGETS": "a=192.0.2.1"}, complete(), without(complete(), "ACCESS_API_URL", "ACCESS_API_SCOPE", "ACCESS_API_CLIENT_ID", "ACCESS_API_CLIENT_SECRET")} {
			cfg, warnings := Load(env(with(base, "SSH_ALLOWED_NETWORKS", value)))
			if cfg.Personal.Mode != PersonalOff || len(cfg.Personal.Networks) != 0 || len(warnings) != 0 {
				t.Errorf("%q: personal = %+v, warnings = %q; want off without a word", value, cfg.Personal, warnings)
			}
		}
	}
	cfg, _ := Load(env(map[string]string{}))
	if cfg.Personal.Mode != PersonalOff || cfg.Personal.Mode.String() != "off" {
		t.Errorf("no environment: personal = %+v", cfg.Personal)
	}
	// Broken sign-in settings: the relay refuses everything, personal connections included.
	for _, value := range []string{"192.0.2.0/24", "0.0.0.0/0"} {
		cfg, _ = Load(env(with(without(complete(), "OIDC_CLIENT_ID"), "SSH_ALLOWED_NETWORKS", value)))
		if cfg.Access.Mode != AccessBroken || cfg.Personal.Mode != PersonalOff {
			t.Errorf("broken sign-in, %q: personal = %+v; want off", value, cfg.Personal)
		}
	}
}

func TestPersonalRestricted(t *testing.T) {
	const value = " 192.0.2.0/24 , 2001:db8::/32,198.51.100.7, 2001:db8::1 ,::ffff:203.0.113.9,"
	want := prefixes(t, "192.0.2.0/24", "2001:db8::/32", "198.51.100.7/32", "2001:db8::1/128", "203.0.113.9/32")
	cfg, warnings := Load(env(with(complete(), "SSH_ALLOWED_NETWORKS", value)))
	if cfg.Personal.Mode != PersonalRestricted || !samePrefixes(cfg.Personal.Networks, want) || len(warnings) != 0 {
		t.Errorf("with sign-in: personal = %+v, warnings = %q", cfg.Personal, warnings)
	}
	// Without sign-in the same list works.
	cfg, warnings = Load(env(map[string]string{"SSH_ALLOWED_NETWORKS": value}))
	if cfg.Personal.Mode != PersonalRestricted || !samePrefixes(cfg.Personal.Networks, want) || len(warnings) != 0 {
		t.Errorf("without sign-in: personal = %+v, warnings = %q", cfg.Personal, warnings)
	}
}

// TestPersonalEverything: /0 networks are legal (how an operator allows every address on purpose) and, without
// sign-in, loudly warned about.
func TestPersonalEverything(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"SSH_ALLOWED_NETWORKS": "0.0.0.0/0,::/0"}))
	if cfg.Personal.Mode != PersonalRestricted || !samePrefixes(cfg.Personal.Networks, prefixes(t, "0.0.0.0/0", "::/0")) {
		t.Errorf("personal = %+v", cfg.Personal)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "ANY address") {
		t.Errorf("warnings = %q", warnings)
	}
	cfg, warnings = Load(env(with(complete(), "SSH_ALLOWED_NETWORKS", "0.0.0.0/0")))
	if cfg.Personal.Mode != PersonalRestricted || len(cfg.Personal.Networks) != 1 || len(warnings) != 0 {
		t.Errorf("with sign-in: personal = %+v, warnings = %q", cfg.Personal, warnings)
	}
}

// TestPersonalInvalidFailsClosed: one entry that cannot be read voids the whole setting, with or without sign-in. It
// never widens and never becomes "any".
func TestPersonalInvalidFailsClosed(t *testing.T) {
	invalid := []string{
		"192.0.2.0/24,example.com",
		"192.0.2.0/33",
		"192.0.2.0/24;198.51.100.0/24",
		"192.0.2.7/24",
		"2001:db8::1/32",
		"fe80::1%eth0",
		"::ffff:192.0.2.0/120",
		"192.0.2.0/24,nope",
		"all",
		"none",
		",",
		"*",
		"192.0.2.1-192.0.2.9",
		"192.0.2.0/24 198.51.100.0/24",
		strings.TrimSuffix(strings.Repeat("192.0.2.1,", 65), ","),
	}
	for _, value := range invalid {
		for _, base := range []map[string]string{{}, complete()} {
			cfg, warnings := Load(env(with(base, "SSH_ALLOWED_NETWORKS", value)))
			if cfg.Personal.Mode != PersonalOff || len(cfg.Personal.Networks) != 0 {
				t.Errorf("%q: personal = %+v; want off", value, cfg.Personal)
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], "SSH_ALLOWED_NETWORKS") || !strings.Contains(warnings[0], "personal connections are off") {
				t.Errorf("%q: warnings = %q", value, warnings)
			}
		}
	}
}

// TestATargetNameIsNeverAnAddressID: the relay tells a personal connection by the "addr:" prefix of its ID, which no
// SSH_TARGETS name can have.
func TestATargetNameIsNeverAnAddressID(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"SSH_TARGETS": "addr:192.0.2.1=192.0.2.1,addr=192.0.2.2,server:x=192.0.2.3"}))
	if len(cfg.SSHTargets) != 1 || cfg.SSHTargets[0].Name != "addr" || len(warnings) != 2 {
		t.Errorf("targets = %+v, warnings = %q", cfg.SSHTargets, warnings)
	}
}
