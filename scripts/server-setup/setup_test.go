// Package serversetup holds the test of setup.sh against a configuration directory of its own (--etc), checked by the
// real sshd -t and sshd -T: the files it writes, that root and the system accounts get the empty principals file by
// default, that a second run changes nothing, that any failure puts everything back, and what it refuses. It reloads
// nothing and creates no account. It skips without sh, ssh-keygen or sshd:
//
//	go test -count=1 -v ./scripts/server-setup/
package serversetup

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshdPath is the sshd binary, or the test skips.
func sshdPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("setup.sh is a POSIX sh script")
	}
	for _, name := range []string{"sh", "ssh-keygen"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("no %s here", name)
		}
	}
	if path, err := exec.LookPath("sshd"); err == nil {
		return path
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err == nil {
		return "/usr/sbin/sshd"
	}
	t.Skip("no sshd here")
	return ""
}

// etcDir is a configuration directory like /etc/ssh: a host key, and an sshd_config that reads sshd_config.d (or not).
func etcDir(t *testing.T, include bool) string {
	t.Helper()
	dir := t.TempDir()
	keygen(t, "-t", "ed25519", "-f", filepath.Join(dir, "host_key"))
	config := "HostKey " + filepath.Join(dir, "host_key") + "\nPidFile " + filepath.Join(dir, "sshd.pid") + "\nUsePAM no\nX11Forwarding no\n"
	if include {
		config = "Include " + filepath.Join(dir, "sshd_config.d") + "/*.conf\n" + config
	}
	write(t, filepath.Join(dir, "sshd_config"), config)
	return dir
}

func keygen(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ssh-keygen", append([]string{"-q", "-N", ""}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// caKey makes a CA key pair and returns the public key's path.
func caKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca")
	keygen(t, "-t", "ed25519", "-C", "test-ca", "-f", path)
	return path + ".pub"
}

func fingerprint(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("ssh-keygen", "-l", "-f", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))[1]
}

func runSetup(t *testing.T, sshd string, args ...string) (string, error) {
	t.Helper()
	out, err := exec.Command("sh", append([]string{"setup.sh", "--sshd", sshd}, args...)...).CombinedOutput()
	t.Logf("setup.sh %s\n%s", strings.Join(args, " "), out)
	return string(out), err
}

// listing is every file under dir with its content, to see that a refused run changed nothing.
func listing(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil {
			b.WriteString(path + "\n")
			if info.Mode().IsRegular() {
				b.WriteString(read(t, path))
			}
		}
		return nil
	})
	return b.String()
}

func effective(t *testing.T, sshd, etc, user, keyword string) string {
	t.Helper()
	out, err := exec.Command(sshd, "-T", "-f", filepath.Join(etc, "sshd_config"), "-C", "user="+user+",host=localhost,addr=127.0.0.1").CombinedOutput()
	if err != nil {
		t.Fatalf("sshd -T: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if value, ok := strings.CutPrefix(line, keyword+" "); ok {
			return value
		}
	}
	return ""
}

func TestSetupTrustsTheCA(t *testing.T) {
	sshd := sshdPath(t)
	etc := etcDir(t, true)
	key := caKey(t)
	args := []string{"--etc", etc, "--file", key, "--fingerprint", fingerprint(t, key), "--no-reload", "--principals-dir"}

	before := listing(t, etc)
	if _, err := runSetup(t, sshd, append(args, "--dry-run")...); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if listing(t, etc) != before {
		t.Fatal("the dry run changed something")
	}

	if _, err := runSetup(t, sshd, args...); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
	checkFilesWritten(t, etc, key)
	checkWhoLogsIn(t, sshd, etc)
	checkSecondRunChangesNothing(t, sshd, etc, args)
	checkKeyReplacement(t, sshd, etc, key)
}

// checkFilesWritten: the CA file holds the key, and the deny drop-in names root and the system accounts.
func checkFilesWritten(t *testing.T, etc, key string) {
	t.Helper()
	if got, want := read(t, filepath.Join(etc, "shellsetu_user_ca.pub")), read(t, key); got != want {
		t.Errorf("the CA file holds %q, want %q", got, want)
	}
	dropin := read(t, filepath.Join(etc, "sshd_config.d", "00-shellsetu-deny.conf"))
	for _, want := range []string{"Match User root,", ",proxy,", ",_apt,", ",dnsmasq,"} {
		if !strings.Contains(dropin, want) {
			t.Errorf("the drop-in lacks %q:\n%s", want, dropin)
		}
	}
}

// checkWhoLogsIn: what sshd -T says for ada and for the denied accounts.
func checkWhoLogsIn(t *testing.T, sshd, etc string) {
	t.Helper()
	noPrincipals := filepath.Join(etc, "shellsetu_no_principals")
	if got := effective(t, sshd, etc, "ada", "trustedusercakeys"); got != filepath.Join(etc, "shellsetu_user_ca.pub") {
		t.Errorf("sshd trusts %q", got)
	}
	if got := effective(t, sshd, etc, "ada", "authorizedprincipalsfile"); got != filepath.Join(etc, "auth_principals")+"/%u" {
		t.Errorf("ada's principals file is %q, not the per-account one", got)
	}
	for _, user := range []string{"root", "daemon", "ubuntu", "systemd-timesync"} {
		if got := effective(t, sshd, etc, user, "authorizedprincipalsfile"); got != noPrincipals {
			t.Errorf("%s's principals file is %q, not the empty one", user, got)
		}
		if got := effective(t, sshd, etc, user, "authorizedprincipalscommand"); got != "none" {
			t.Errorf("%s's principals command is %q, not none", user, got)
		}
	}
}

func checkSecondRunChangesNothing(t *testing.T, sshd, etc string, args []string) {
	t.Helper()
	second, err := runSetup(t, sshd, args...)
	if err != nil || !strings.Contains(second, "nothing changed") || strings.Contains(second, "backup:") {
		t.Errorf("a second run changed something (%v)", err)
	}
	if !strings.Contains(read(t, filepath.Join(etc, "sshd_config.d", "00-shellsetu-deny.conf")), "Match User root,") {
		t.Error("a second run dropped the Match block")
	}
}

// checkKeyReplacement: a different key is refused without --replace-key, and with it a configuration sshd refuses
// is rolled back.
func checkKeyReplacement(t *testing.T, sshd, etc, key string) {
	t.Helper()
	// A different key is refused without --replace-key, and nothing changes.
	other := caKey(t)
	state := listing(t, etc)
	if out, err := runSetup(t, sshd, "--etc", etc, "--file", other, "--no-reload"); err == nil || !strings.Contains(out, "--replace-key") {
		t.Errorf("another key replaced the trusted one without --replace-key (%v)", err)
	}
	if listing(t, etc) != state {
		t.Error("a refused key changed something")
	}

	// With --replace-key, but a broken drop-in beside it: sshd -t refuses, and every file is as before.
	write(t, filepath.Join(etc, "sshd_config.d", "10-broken.conf"), "NotAnOption yes\n")
	state = listing(t, etc)
	out, err := runSetup(t, sshd, "--etc", etc, "--file", other, "--replace-key", "--no-reload")
	if err == nil || !strings.Contains(out, "undoing") {
		t.Fatalf("a configuration sshd refuses was not rolled back (%v)", err)
	}
	if listing(t, etc) != state {
		t.Errorf("the rollback left changes behind")
	}
}

func TestSetupFailsWhenAnEarlierFileWins(t *testing.T) {
	sshd := sshdPath(t)
	etc := etcDir(t, true)
	if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	other := caKey(t)
	write(t, filepath.Join(etc, "sshd_config.d", "10-other.conf"), "TrustedUserCAKeys "+other+"\n")
	state := listing(t, etc)
	out, err := runSetup(t, sshd, "--etc", etc, "--file", caKey(t), "--no-reload")
	if err == nil || !strings.Contains(out, "would not trust this CA") {
		t.Fatalf("a shadowed TrustedUserCAKeys was accepted (%v)", err)
	}
	if listing(t, etc) != state {
		t.Errorf("the failed run left changes behind")
	}

	// Another file giving root a principals file of its own wins over the deny block: that fails too.
	etc = etcDir(t, true)
	if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(etc, "sshd_config.d", "10-root.conf"), "Match User root\n\tAuthorizedPrincipalsFile /etc/ssh/root_principals\n")
	state = listing(t, etc)
	out, err = runSetup(t, sshd, "--etc", etc, "--file", caKey(t), "--no-reload")
	if err == nil || !strings.Contains(out, "decide who a certificate logs in as") {
		t.Fatalf("a root principals file that wins over the deny block was accepted (%v)", err)
	}
	if listing(t, etc) != state {
		t.Errorf("the failed run left changes behind")
	}
}

func TestSetupAllowSystemAccounts(t *testing.T) {
	sshd := sshdPath(t)
	etc := etcDir(t, true)
	key := caKey(t)
	if _, err := runSetup(t, sshd, "--etc", etc, "--file", key, "--no-reload"); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
	if _, err := runSetup(t, sshd, "--etc", etc, "--file", key, "--no-reload", "--allow-system-accounts"); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
	if _, err := os.Stat(filepath.Join(etc, "sshd_config.d", "00-shellsetu-deny.conf")); !os.IsNotExist(err) {
		t.Errorf("--allow-system-accounts left the deny drop-in in place (%v)", err)
	}
	if dropin := read(t, filepath.Join(etc, "sshd_config.d", "50-shellsetu.conf")); strings.Contains(dropin, "Match") {
		t.Errorf("--allow-system-accounts still wrote a Match block:\n%s", dropin)
	}
	if got := effective(t, sshd, etc, "root", "authorizedprincipalsfile"); got != "none" {
		t.Errorf("root's principals file is %q", got)
	}
}

func TestSetupWithoutInclude(t *testing.T) {
	sshd := sshdPath(t)
	etc := etcDir(t, false)
	key := caKey(t)
	original := read(t, filepath.Join(etc, "sshd_config"))
	state := listing(t, etc)
	out, err := runSetup(t, sshd, "--etc", etc, "--file", key, "--no-reload")
	if err == nil || !strings.Contains(out, "--edit-main") {
		t.Fatalf("a main configuration without Include was not refused (%v)", err)
	}
	if listing(t, etc) != state {
		t.Fatal("something was written although the drop-in would not be read")
	}
	if _, err := runSetup(t, sshd, "--etc", etc, "--file", key, "--no-reload", "--edit-main"); err != nil {
		t.Fatalf("--edit-main: %v", err)
	}
	if edited := read(t, filepath.Join(etc, "sshd_config")); !strings.Contains(edited, "Include "+filepath.Join(etc, "sshd_config.d")+"/*.conf\n"+original) {
		t.Errorf("the Include line is not at the top:\n%s", edited)
	}
	if matches, _ := filepath.Glob(filepath.Join(etc, "sshd_config.shellsetu-bak.*")); len(matches) != 1 {
		t.Errorf("no backup of sshd_config: %v", matches)
	}
}

func TestSetupRefuses(t *testing.T) {
	sshd := sshdPath(t)
	etc := etcDir(t, true)
	dir := t.TempDir()
	good := caKey(t)
	goodLine := strings.TrimSpace(read(t, good))
	blob := strings.Fields(goodLine)[1]

	// A certificate's blob under a plain key type, and an ECDSA blob under the Ed25519 type.
	keygen(t, "-t", "ed25519", "-f", filepath.Join(dir, "user"))
	keygen(t, "-s", strings.TrimSuffix(good, ".pub"), "-I", "id", "-n", "ada", filepath.Join(dir, "user.pub"))
	certBlob := strings.Fields(read(t, filepath.Join(dir, "user-cert.pub")))[1]
	keygen(t, "-t", "ecdsa", "-f", filepath.Join(dir, "ec"))
	ecBlob := strings.Fields(read(t, filepath.Join(dir, "ec.pub")))[1]

	keys := map[string]struct{ content, why string }{
		"two":            {goodLine + "\n" + goodLine + "\n", "exactly one line"},
		"certificate":    {read(t, filepath.Join(dir, "user-cert.pub")), "one SSH public key line"},
		"cert-as-plain":  {"ssh-ed25519 " + certBlob + "\n", "is not a ssh-ed25519 key"},
		"type-mismatch":  {"ssh-ed25519 " + ecBlob + "\n", "is not a ssh-ed25519 key"},
		"cert-authority": {"cert-authority,command=\"/bin/sh\" " + goodLine + "\n", "one SSH public key line"},
		"private":        {"-----BEGIN OPENSSH PRIVATE KEY-----\n", "one SSH public key line"},
		"empty":          {"", "exactly one line"},
	}
	for name, key := range keys {
		path := filepath.Join(dir, name)
		write(t, path, key.content)
		out, err := runSetup(t, sshd, "--dry-run", "--etc", etc, "--file", path)
		if err == nil || !strings.Contains(out, key.why) {
			t.Errorf("%s: want a refusal saying %q (%v)", name, key.why, err)
		}
		if strings.Contains(out, blob[20:]) || strings.Contains(out, certBlob[20:40]) || strings.Contains(out, ecBlob[20:40]) {
			t.Errorf("%s: the refusal echoes key material:\n%s", name, out)
		}
	}

	group := existingGroupWithoutUser(t)
	for _, bad := range []struct {
		args []string
		why  string
	}{
		{[]string{"--file", good, "--create-user", "root"}, "system or image default"},
		{[]string{"--file", good, "--create-user", "proxy"}, "system or image default"},
		{[]string{"--file", good, "--create-user", "Ada"}, "account names"},
		{[]string{"--file", good, "--fingerprint", "SHA256:" + strings.Repeat("A", 43)}, "fingerprint is"},
		{[]string{"--relay", "http://ssh.example.com"}, "https only"},
		{[]string{"--relay", "http://localhost:1@evil.example"}, "with @"},
		{[]string{"--vault", "https://vault.example.com", "--ssh-mount", "../sys"}, "plain path"},
		{[]string{"--file", good, "--vault", "https://vault.example.com"}, "one key source"},
	} {
		out, err := runSetup(t, sshd, append([]string{"--dry-run", "--etc", etc}, bad.args...)...)
		if err == nil || !strings.Contains(out, bad.why) {
			t.Errorf("%v: want a refusal saying %q (%v)", bad.args, bad.why, err)
		}
	}
	if group != "" {
		out, err := runSetup(t, sshd, "--dry-run", "--etc", etc, "--file", good, "--create-user", group)
		if err == nil || !strings.Contains(out, "a group named") {
			t.Errorf("--create-user %s (an existing group) was not refused (%v)", group, err)
		}
	}
}

// existingGroupWithoutUser is a common group on this machine with no account of the same name, or "".
func existingGroupWithoutUser(t *testing.T) string {
	t.Helper()
	groups, err := os.ReadFile("/etc/group")
	if err != nil {
		return ""
	}
	for _, name := range []string{"staff", "users", "plugdev", "netdev", "wheel"} {
		if strings.Contains("\n"+string(groups), "\n"+name+":") && exec.Command("id", name).Run() != nil {
			return name
		}
	}
	return ""
}

func TestSetupDenyBlockCannotBeBypassed(t *testing.T) {
	sshd := sshdPath(t)

	// (a) An earlier Match block that gives root (or anyone) another principals file for some addresses only: an
	// sshd -T for 127.0.0.1 would not see it. It is refused before anything is changed.
	etc := etcDir(t, true)
	if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(etc, "sshd_config.d", "10-remote.conf"), "Match Address *,!127.0.0.1\n\tAuthorizedPrincipalsFile none\n")
	state := listing(t, etc)
	out, err := runSetup(t, sshd, "--etc", etc, "--file", caKey(t), "--no-reload")
	if err == nil || !strings.Contains(out, "10-remote.conf:2") {
		t.Fatalf("a Match Address block setting AuthorizedPrincipalsFile was not refused (%v)", err)
	}
	if listing(t, etc) != state {
		t.Error("the refused run changed something")
	}

	// (b) An AuthorizedPrincipalsCommand in a later drop-in, which sshd asks when the file gives no match: the deny
	// block sets it to none for root, and the check sees that.
	etc = etcDir(t, true)
	if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(etc, "sshd_config.d", "90-command.conf"), "AuthorizedPrincipalsCommand /bin/echo root\nAuthorizedPrincipalsCommandUser nobody\n")
	if _, err := runSetup(t, sshd, "--etc", etc, "--file", caKey(t), "--no-reload"); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
	for _, address := range []string{"127.0.0.1", "203.0.113.9", "2001:db8::9"} {
		out, err := exec.Command(sshd, "-T", "-f", filepath.Join(etc, "sshd_config"), "-C", "user=root,host=x,addr="+address).CombinedOutput()
		if err != nil {
			t.Fatalf("sshd -T: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "\nauthorizedprincipalscommand none\n") {
			t.Errorf("from %s root's principals command is not none", address)
		}
	}
	if got := effective(t, sshd, etc, "ada", "authorizedprincipalscommand"); got != "/bin/echo root" {
		t.Errorf("ada's principals command is %q; the deny block should touch only the denied accounts", got)
	}
}

func TestSetupRollbackGoesOnAfterAFailure(t *testing.T) {
	sshd := sshdPath(t)
	etc := etcDir(t, true)
	if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	// useradd, id, usermod and userdel stand-ins: the account "comes to be" as a file, and userdel fails.
	shims := t.TempDir()
	realID, err := exec.LookPath("id")
	if err != nil {
		t.Skip("no id here")
	}
	for name, body := range map[string]string{
		"useradd": `for a; do n=$a; done; : > "` + shims + `/made-$n"`,
		"id":      `[ -e "` + shims + `/made-$1" ] && exit 0; exec ` + realID + ` "$@"`,
		"usermod": `exit 0`,
		"userdel": `echo "userdel: cannot remove" >&2; exit 1`,
	} {
		if err := os.WriteFile(filepath.Join(shims, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// sshd -t fails on this file, after the account and every file were written.
	write(t, filepath.Join(etc, "sshd_config.d", "10-broken.conf"), "NotAnOption yes\n")
	state := listing(t, etc)
	cmd := exec.Command("sh", "setup.sh", "--sshd", sshd, "--etc", etc, "--file", caKey(t), "--no-reload",
		"--principals-dir", "--create-user", "shellsetu-shim")
	cmd.Env = append(os.Environ(), "PATH="+shims+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err == nil {
		t.Fatal("the run did not fail")
	}
	if !strings.Contains(string(out), "COULD NOT REMOVE ACCOUNT shellsetu-shim") {
		t.Error("the failed userdel was not reported")
	}
	if listing(t, etc) != state {
		t.Error("the rollback stopped at the failed userdel: files were left behind")
	}
}

func TestSetupRefusesAConfigurationReadBeforeTheDenyBlock(t *testing.T) {
	sshd := sshdPath(t)
	for name, setup := range map[string]func(etc string){
		"a Match line before the Include": func(etc string) {
			config := read(t, filepath.Join(etc, "sshd_config"))
			include := "Include " + filepath.Join(etc, "sshd_config.d") + "/*.conf\n"
			write(t, filepath.Join(etc, "sshd_config"), "Match User nobody\n\tX11Forwarding no\n"+strings.Replace(config, include, "", 1)+"Match all\n"+include)
		},
		"another Include before it": func(etc string) {
			write(t, filepath.Join(etc, "other.conf"), "X11Forwarding no\n")
			write(t, filepath.Join(etc, "sshd_config"), "Include "+filepath.Join(etc, "other.conf")+"\n"+read(t, filepath.Join(etc, "sshd_config")))
		},
		"a drop-in sorting first with a Match block": func(etc string) {
			write(t, filepath.Join(etc, "sshd_config.d", "00-a.conf"), "Match User nobody\n\tX11Forwarding no\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			etc := etcDir(t, true)
			if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			setup(etc)
			state := listing(t, etc)
			out, err := runSetup(t, sshd, "--etc", etc, "--file", caKey(t), "--no-reload")
			if err == nil || !strings.Contains(out, "nothing changed") {
				t.Fatalf("not refused (%v)", err)
			}
			if listing(t, etc) != state {
				t.Error("the refused run changed something")
			}
		})
	}
}

// bypasses are the review's four ways past a scanner that parses sshd's grammar: each gives root a principals file
// or command of its own for connections from anywhere but 127.0.0.1. They are written into etc.
var bypasses = map[string]func(t *testing.T, etc string){
	"quoted Include glob": func(t *testing.T, etc string) {
		dir := filepath.Join(etc, "sshd_config.d")
		config := read(t, filepath.Join(etc, "sshd_config"))
		write(t, filepath.Join(etc, "sshd_config"), strings.Replace(config, "Include "+dir+"/*.conf", `Include "`+dir+`/*.conf"`, 1))
		write(t, filepath.Join(dir, "10-remote.conf"), "Match Address *,!127.0.0.1\n\tAuthorizedPrincipalsFile none\n")
	},
	"Include inside a Match block": func(t *testing.T, etc string) {
		write(t, filepath.Join(etc, "extra.conf"), "AuthorizedPrincipalsFile none\n")
		write(t, filepath.Join(etc, "sshd_config"), read(t, filepath.Join(etc, "sshd_config"))+"Match Address *,!127.0.0.1\n\tInclude "+filepath.Join(etc, "extra.conf")+"\n")
	},
	"quoted keywords": func(t *testing.T, etc string) {
		write(t, filepath.Join(etc, "sshd_config.d", "10-quoted.conf"), "\"Match\" Address *,!127.0.0.1\n\t\"AuthorizedPrincipalsFile\" none\n")
	},
	"a space in a drop-in's name": func(t *testing.T, etc string) {
		write(t, filepath.Join(etc, "sshd_config.d", "10 site.conf"), "Match Address *,!127.0.0.1\n\tAuthorizedPrincipalsFile none\n")
	},
}

func TestSetupBypassesAreRefusedAndWouldNotWork(t *testing.T) {
	sshd := sshdPath(t)
	for name, bypass := range bypasses {
		t.Run(name, func(t *testing.T) {
			checkBypassRefused(t, sshd, bypass)
			// Added after the run (or missed by any check): the deny block is the first Match block sshd reads, so
			// a real login as root from 127.0.0.2 is still refused. Without the deny block the same login works,
			// which shows that the bypass and the login are real.
			for _, deny := range []bool{true, false} {
				checkBypassAfterRun(t, sshd, bypass, deny)
			}
		})
	}
}

// checkBypassRefused: with the bypass present before the run, the run is refused and nothing changes.
func checkBypassRefused(t *testing.T, sshd string, bypass func(t *testing.T, etc string)) {
	t.Helper()
	etc := etcDir(t, true)
	if err := os.MkdirAll(filepath.Join(etc, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	bypass(t, etc)
	state := listing(t, etc)
	out, err := runSetup(t, sshd, "--etc", etc, "--file", caKey(t), "--no-reload")
	if err == nil || !strings.Contains(out, "nothing changed") {
		t.Fatalf("not refused (%v)", err)
	}
	if listing(t, etc) != state {
		t.Error("the refused run changed something")
	}
}

// checkBypassAfterRun adds the bypass after a successful run, with the deny block or without it, and logs in as root
// from 127.0.0.2: refused with the deny block, accepted without it.
func checkBypassAfterRun(t *testing.T, sshd string, bypass func(t *testing.T, etc string), deny bool) {
	t.Helper()
	etc := etcDir(t, true)
	ca := caKey(t)
	args := []string{"--etc", etc, "--file", ca, "--no-reload"}
	if !deny {
		args = append(args, "--allow-system-accounts")
	}
	if _, err := runSetup(t, sshd, args...); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
	bypass(t, etc)
	got := effective(t, sshd, etc, "root", "authorizedprincipalsfile")
	if deny && got != filepath.Join(etc, "shellsetu_no_principals") {
		t.Errorf("sshd -T: root's principals file is %q after the bypass", got)
	}
	err := loginAsRoot(t, sshd, etc, strings.TrimSuffix(ca, ".pub"))
	switch {
	case errors.Is(err, errNoLoginTest):
		t.Log(err)
	case deny && err == nil:
		t.Error("root logged in from 127.0.0.2 past the deny block")
	case !deny && err != nil:
		t.Errorf("without the deny block root could not log in, so the test proves nothing: %v", err)
	}
}

var errNoLoginTest = errors.New("a real login needs root (sshd must run as root to log in as root)")

// loginAsRoot starts sshd with etc's configuration and logs in as root from 127.0.0.2 with a certificate for the
// principal root, signed by the CA key at caKey.
func loginAsRoot(t *testing.T, sshd, etc, caKey string) error {
	t.Helper()
	if os.Geteuid() != 0 {
		return errNoLoginTest
	}
	dir := t.TempDir()
	user := filepath.Join(dir, "user")
	keygen(t, "-t", "ed25519", "-f", user)
	keygen(t, "-s", caKey, "-I", "root-cert", "-n", "root", user+".pub")
	keyBytes, _ := os.ReadFile(user)
	certBytes, _ := os.ReadFile(user + "-cert.pub")
	key, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(parsed.(*ssh.Certificate), key)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	cmd := exec.Command(sshd, "-D", "-e", "-f", filepath.Join(etc, "sshd_config"), "-p", strconv.Itoa(port),
		"-o", "ListenAddress=127.0.0.1", "-o", "PermitRootLogin=prohibit-password", "-o", "PidFile="+filepath.Join(dir, "pid"))
	var log strings.Builder
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		return errNoLoginTest
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Logf("sshd:\n%s", log.String())
	}()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: 5 * time.Second}
	var conn net.Conn
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if conn, err = dialer.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		return errNoLoginTest
	}
	client, chans, reqs, err := ssh.NewClientConn(conn, "127.0.0.1", &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		conn.Close()
		return err
	}
	ssh.NewClient(client, chans, reqs).Close()
	return nil
}
