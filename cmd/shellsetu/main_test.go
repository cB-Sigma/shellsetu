package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// shellsetu runs the command line and returns its exit status and what it printed.
func shellsetu(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	out, errOut := &syncBuffer{}, &syncBuffer{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status := report(run(ctx, args, out, errOut), errOut)
	return status, out.String(), errOut.String()
}

var userCode = regexp.MustCompile(`enter the code ([A-Z0-9_-]+)\.`)

// approveWhenAsked approves the device sign-in once its code is printed, as the person would on another device.
func approveWhenAsked(world *clitest.World, errOut *syncBuffer) {
	for range 200 {
		if found := userCode.FindStringSubmatch(errOut.String()); found != nil {
			world.Issuer.ApproveDevice(found[1], true)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLoginListRunAndLogout(t *testing.T) {
	world := clitest.New(t, clitest.Options{Device: true})
	out, errOut := &syncBuffer{}, &syncBuffer{}
	go approveWhenAsked(world, errOut)
	err := run(context.Background(), []string{"login", "--server", world.Relay, "--device", "--trust-server"}, out, errOut)
	if err != nil || !strings.Contains(out.String(), "Signed in to "+world.Relay+" as "+world.Issuer.User) {
		t.Fatalf("login: %v\n%s\n%s", err, out, errOut)
	}
	if strings.Contains(out.String()+errOut.String(), "eyJ") {
		t.Error("a token was printed")
	}

	// The server is remembered from the login.
	status, listed, _ := shellsetu(t, "ls")
	if status != 0 || !regexp.MustCompile(`(?m)^web-1\s+peer-1\s+100\.64\.0\.10$`).MatchString(listed) {
		t.Errorf("ls: %d\n%s", status, listed)
	}

	status, printed, said := shellsetu(t, "ssh", "--accept-new-host-key", "web-1", "--", "echo", "hello;", "echo", "oops", ">&2;", "exit", "4")
	if status != 4 || printed != "hello\n" || !strings.Contains(said, "oops\n") {
		t.Errorf("ssh: %d %q %q", status, printed, said)
	}
	if sessions := world.AccessService.Sessions(); len(sessions) != 1 || sessions[0].ClientKind != "cli" || !sessions[0].CertificateVerified {
		t.Errorf("recorded: %+v", sessions)
	}
	if issued := world.Vault.Certificates(); len(issued) != 1 || issued[0].Serial != world.AccessService.Sessions()[0].CertificateSerial {
		t.Errorf("certificates: %+v", issued)
	}

	status, out2, _ := shellsetu(t, "logout")
	if status != 0 || !strings.Contains(out2, "Signed out of "+world.Relay) {
		t.Errorf("logout: %d %s", status, out2)
	}
	status, _, said = shellsetu(t, "ls")
	if status != exitFailure || !strings.Contains(said, "run `shellsetu login` first") {
		t.Errorf("ls after logout: %d %s", status, said)
	}
}

func TestHostKeysAreTrustedOnceAndAChangeIsRefused(t *testing.T) {
	world := clitest.New(t)
	world.SignIn(t)
	t.Setenv("SHELLSETU_SERVER", world.Relay)
	// Standard input is not a terminal here: a new key is refused without the flag.
	status, _, said := shellsetu(t, "ssh", "web-1", "--", "true")
	if status != exitConnection || !strings.Contains(said, "has not seen before") || !strings.Contains(said, "--accept-new-host-key") {
		t.Errorf("a new key: %d %s", status, said)
	}
	if status, _, said := shellsetu(t, "ssh", "--accept-new-host-key", "web-1", "--", "true"); status != 0 {
		t.Fatalf("accepting it: %d %s", status, said)
	}
	if status, _, said := shellsetu(t, "ssh", "web-1", "--", "true"); status != 0 {
		t.Errorf("a trusted key: %d %s", status, said)
	}
	// Another key for the same name: the known hosts file says what was trusted.
	knownHosts, _ := filepath.Glob(filepath.Join(world.Dir, "known_hosts", "*.json"))
	if len(knownHosts) != 1 {
		t.Fatalf("known hosts files: %v", knownHosts)
	}
	text, _ := os.ReadFile(knownHosts[0])
	changed := regexp.MustCompile(`"fingerprint": "SHA256:[^"]+"`).ReplaceAll(text, []byte(`"fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`))
	if err := os.WriteFile(knownHosts[0], changed, 0o600); err != nil {
		t.Fatal(err)
	}
	status, _, said = shellsetu(t, "ssh", "--accept-new-host-key", "web-1", "--", "true")
	if status != exitConnection || !strings.Contains(said, "WARNING: the host key of web-1 has changed") {
		t.Errorf("a changed key: %d %s", status, said)
	}
	if status, out, _ := shellsetu(t, "forget-host", "web-1"); status != 0 || !strings.Contains(out, "forgotten") {
		t.Errorf("forget-host: %d %s", status, out)
	}
	if status, _, said := shellsetu(t, "ssh", "--accept-new-host-key", "web-1", "--", "true"); status != 0 {
		t.Errorf("after forget-host: %d %s", status, said)
	}
}

func TestPlainSentencesForMistakes(t *testing.T) {
	world := clitest.New(t)
	cases := []struct {
		args []string
		want string
		code int
	}{
		{[]string{"ls"}, "No server given: use --server", exitFailure},
		{[]string{"ls", "--server", "http://ssh.example.com"}, "must use https", exitFailure},
		{[]string{"ls", "--server", world.Relay}, "You are not signed in", exitFailure},
		{[]string{"ssh", "--server", world.Relay, "web-1"}, "A shell needs a terminal", exitFailure},
		{[]string{"frobnicate"}, `there is no command "frobnicate"`, exitUsage},
		{[]string{"ssh"}, "Usage: shellsetu ssh", exitUsage},
	}
	for _, c := range cases {
		status, _, said := shellsetu(t, c.args...)
		if status != c.code || !strings.Contains(said, c.want) {
			t.Errorf("%v: %d %q, want %d and %q", c.args, status, said, c.code, c.want)
		}
	}
	if status, out, _ := shellsetu(t, "version"); status != 0 || !strings.HasPrefix(out, "shellsetu dev (go") {
		t.Errorf("version: %d %q", status, out)
	}
}

func TestTheMCPSettingsFileAndFlags(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(file, []byte(`{"server":"https://ssh.example.test","allow":["web-*"],"readOnly":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := readMCPSettings(file)
	if err != nil || settings.Server != "https://ssh.example.test" || !settings.ReadOnly || settings.Allow[0] != "web-*" || settings.User != "root" {
		t.Errorf("settings %+v, %v", settings, err)
	}
	if err := os.WriteFile(file, []byte(`{"allowAll":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMCPSettings(file); err == nil {
		t.Error("an unknown setting was accepted")
	}
}

// Where the relay signs no certificates, a key of the person's own logs in (with its certificate next to it, whose
// serial and fingerprint the ticket names), as "My key" does in the page.
func TestYourOwnKeyWhereTheRelaySignsNoCertificates(t *testing.T) {
	world := clitest.New(t, clitest.Options{NoCertificates: true})
	world.SignIn(t)
	t.Setenv("SHELLSETU_SERVER", world.Relay)
	status, _, said := shellsetu(t, "ssh", "--accept-new-host-key", "web-1", "--", "true")
	if status != exitFailure || !strings.Contains(said, "does not sign certificates; log in with your own key (--identity <file>)") {
		t.Errorf("without a key: %d %s", status, said)
	}
	keys := t.TempDir()
	if err := world.SSHD.WriteCredentials(keys); err != nil {
		t.Fatal(err)
	}
	status, printed, said := shellsetu(t, "ssh", "--accept-new-host-key", "--identity", filepath.Join(keys, "id_ed25519"), "root@web-1", "--", "whoami", ">/dev/null;", "echo", "in")
	if status != 0 || printed != "in\n" {
		t.Fatalf("with --identity: %d %q %s", status, printed, said)
	}
	sessions := world.AccessService.Sessions()
	if len(sessions) != 1 || sessions[0].CertificateSerial == "" || sessions[0].CertificateVerified || sessions[0].ClientKind != "cli" {
		t.Errorf("recorded: %+v", sessions)
	}
	if world.Vault.Counts().Logins != 0 {
		t.Error("Vault was asked")
	}
}
