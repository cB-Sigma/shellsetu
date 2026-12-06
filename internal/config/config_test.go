package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadDefaultsWithNoEnvironment(t *testing.T) {
	cfg, warnings := Load(env(nil))

	if cfg.Port != 8080 {
		t.Errorf("Port = %d, want 8080", cfg.Port)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want info", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Errorf("ShutdownTimeout = %v, want 10s", cfg.ShutdownTimeout)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestLoadReadsEnvironment(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{
		"PORT":               "9000",
		"LOG_LEVEL":          "debug",
		"SHUTDOWN_TIMEOUT_S": "3",
		"RELAY_MAX_SESSIONS": "8",
	}))

	if cfg.Port != 9000 || cfg.LogLevel != slog.LevelDebug {
		t.Errorf("got port %d level %v", cfg.Port, cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 3*time.Second || cfg.RelayMaxSessions != 8 {
		t.Errorf("got shutdown timeout %v, max sessions %d", cfg.ShutdownTimeout, cfg.RelayMaxSessions)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestLoadFallsBackOnInvalidValues(t *testing.T) {
	cfg, warnings := Load(env(map[string]string{"PORT": "eighty", "LOG_LEVEL": "loud"}))

	if cfg.Port != 8080 || cfg.LogLevel != slog.LevelInfo {
		t.Errorf("got port %d level %v, want defaults", cfg.Port, cfg.LogLevel)
	}
	if len(warnings) != 2 {
		t.Errorf("warnings = %v, want 2", warnings)
	}
}

func TestSSHTargets(t *testing.T) {
	env := map[string]string{
		"SSH_TARGETS": " web-1=192.0.2.10, db.internal=db-1.example.internal ,=x,UPPER=1.2.3.4,web-1=10.0.0.1,v6=fd00::1",
	}
	cfg, warnings := Load(func(key string) string { return env[key] })

	want := []SSHTarget{
		{Name: "web-1", Host: "192.0.2.10", Port: 22},
		{Name: "db.internal", Host: "db-1.example.internal", Port: 22},
		{Name: "v6", Host: "fd00::1", Port: 22},
	}
	if len(cfg.SSHTargets) != len(want) {
		t.Fatalf("targets = %+v, want %+v", cfg.SSHTargets, want)
	}
	for i, target := range want {
		if cfg.SSHTargets[i] != target {
			t.Errorf("target %d = %+v, want %+v", i, cfg.SSHTargets[i], target)
		}
	}
	if len(warnings) != 3 {
		t.Errorf("warnings = %q, want one each for the empty name, UPPER and the repeated name", warnings)
	}
}

// TestSSHTargetsWithAPort: an entry names its own port; one whose port cannot be read, or is out of range, is left
// out with a warning, never dialled on some other port.
func TestSSHTargetsWithAPort(t *testing.T) {
	good := map[string]SSHTarget{
		"a=host:22":              {Name: "a", Host: "host", Port: 22},
		"a=10.0.0.1:2222":        {Name: "a", Host: "10.0.0.1", Port: 2222},
		"a=db.example.org:65535": {Name: "a", Host: "db.example.org", Port: 65535},
		"a=[2001:db8::1]:2200":   {Name: "a", Host: "2001:db8::1", Port: 2200},
		"a=[::1]:22":             {Name: "a", Host: "::1", Port: 22},
		"a = 10.0.0.1:1 ":        {Name: "a", Host: "10.0.0.1", Port: 1},
		"a=2001:db8::1":          {Name: "a", Host: "2001:db8::1", Port: 22},
	}
	for entry, want := range good {
		cfg, warnings := Load(env(map[string]string{"SSH_TARGETS": entry}))
		if len(cfg.SSHTargets) != 1 || cfg.SSHTargets[0] != want || len(warnings) != 0 {
			t.Errorf("%q: targets = %+v, warnings = %q; want %+v", entry, cfg.SSHTargets, warnings, want)
		}
	}
	bad := []string{
		"a=host:0", "a=host:65536", "a=host:022", "a=host:+22", "a=host:", "a=host:ssh", "a=host: 22", "a=host:22:22",
		"a=[10.0.0.1]:22", "a=[2001:db8::1]", "a=[2001:db8::1]:", "a=[2001:db8::1]:99999", "a=[fe80::1%eth0]:22",
		"a=[host]:22", "a=:22", "a=host:-1", "a=host :2222",
		// Hosts that look like IPv4 addresses but are none: a resolver could read them as names, or as octal.
		"a=010.0.0.5", "a=010.0.0.5:2222", "a=10.0.5", "a=10.0.0.256", "a=1.2.3.4.5",
	}
	for _, entry := range bad {
		cfg, warnings := Load(env(map[string]string{"SSH_TARGETS": entry + ",b=10.0.0.2"}))
		if len(cfg.SSHTargets) != 1 || cfg.SSHTargets[0].Name != "b" || len(warnings) != 1 || !strings.Contains(warnings[0], "left out") {
			t.Errorf("%q: targets = %+v, warnings = %q; want the entry left out with a warning", entry, cfg.SSHTargets, warnings)
		}
	}
}

func TestNoSSHTargetsByDefault(t *testing.T) {
	cfg, warnings := Load(func(string) string { return "" })
	if len(cfg.SSHTargets) != 0 || cfg.RelayMaxSessions != 64 || len(warnings) != 0 {
		t.Errorf("targets = %+v, max sessions = %d, warnings = %q", cfg.SSHTargets, cfg.RelayMaxSessions, warnings)
	}
}

func TestPublicHost(t *testing.T) {
	for value, want := range map[string]string{
		"ssh.internal.example":   "ssh.internal.example",
		" SSH.Internal.Example ": "ssh.internal.example",
		"127.0.0.1:8080":         "127.0.0.1:8080",
		"localhost:5173":         "localhost:5173",
	} {
		cfg, warnings := Load(env(map[string]string{"PUBLIC_HOST": value}))
		if cfg.PublicHost != want || len(warnings) != 0 {
			t.Errorf("PUBLIC_HOST=%q: got %q, warnings %q; want %q", value, cfg.PublicHost, warnings, want)
		}
	}
	for _, value := range []string{"https://ssh.example", "ssh.example/", "ssh example", "ssh.example:port", "-x", "a,b", "*.example"} {
		cfg, warnings := Load(env(map[string]string{"PUBLIC_HOST": value}))
		if cfg.PublicHost != "" || len(warnings) != 1 {
			t.Errorf("PUBLIC_HOST=%q: got %q, warnings %q; want it ignored with one warning", value, cfg.PublicHost, warnings)
		}
	}
	if cfg, warnings := Load(env(nil)); cfg.PublicHost != "" || len(warnings) != 0 {
		t.Errorf("unset: got %q, warnings %q", cfg.PublicHost, warnings)
	}
}
