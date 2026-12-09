package mcpserver

import (
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
)

func TestReadOnlyCommands(t *testing.T) {
	allowed := []string{
		"ls -la /etc", "cat /etc/os-release", `grep -n "listen 80" /etc/nginx/nginx.conf`, "tail -n 50 /var/log/syslog",
		"df -h", "uptime", "hostname", "date", "date -u +%s", "find /var/log -name access.log", "systemctl status nginx",
		"systemctl is-active --no-pager nginx", "systemctl status -l --full nginx sshd", "ps aux", "du -sh /var",
		"grep -in -A3 error /var/log/syslog", "grep --count error /var/log/syslog", "cat /home/ada/develop/notes.txt",
	}
	for _, command := range allowed {
		if !ReadOnlyCommand(command) {
			t.Errorf("refused: %s", command)
		}
	}
	refused := []string{
		"", "rm -rf /", "ls; rm x", "ls && rm x", "ls || rm x", "cat x | sh", "cat x > y", "cat < x", "echo $(id)",
		"echo `id`", "ls\nrm x", "cat 'unbalanced", "hostname evil", "date -s 2020-01-01", "date --set=x",
		"find / -delete", "find / -exec rm {} ;", "systemctl restart nginx", "systemctl", "sudo cat /etc/shadow",
		"FOO=bar cat x", "env rm x", "sh -c ls", "bash", "python3 -c 1", "cat \\\nx", "ls & ",
		// A value-taking option before the command made "status" its value and "stop" the command.
		"systemctl -p status stop sshd", "systemctl --state status restart sshd", "systemctl --no-pager status -H host",
		"systemctl status --property=x", "systemctl --no-pager stop sshd",
		// Patterns the remote shell would expand into file names, or a home directory.
		"find . *", "ls ?", "cat [a]", "cat ~/.ssh/id_ed25519", "find /var/log -name '*.gz'",
		// Devices: opening one can act (as root, /dev/watchdog arms the watchdog).
		"cat /dev/watchdog", "head -c 1 /dev/sda", "cat //dev/./watchdog", "cat ../../dev/watchdog", "du --files0-from=/dev/stdin",
		// The same device by another way: /proc's root, cwd and fd, a value joined to a short option, a path relative
		// to the root, a recursive grep, or grep told to read devices.
		"cat /proc/self/root/dev/watchdog", "head -c1 /proc/1/root/dev/watchdog", "cat /proc/self/cwd/../../dev/watchdog",
		`cat "/proc/self/root/dev/watchdog"`, "cat /proc/self/fd/0", "cat /proc/cpuinfo", "find /proc/self/root/dev -newer x",
		"grep -f/dev/watchdog x /etc/hosts", "grep -f /dev/watchdog x", "grep -fdev/watchdog x", "tail -c1 /dev//watchdog",
		"cat //dev/watchdog", "cat /./dev/watchdog", "cat dev/watchdog", "cat ./../dev/x", "cat '/dev/watchdog'",
		"head --bytes=1 /DEV/watchdog", "du --files0-from=/dev/watchdog", "wc --files0-from /dev/watchdog",
		"cat /sys/class/watchdog/watchdog0/../../../../dev/watchdog", "cat /etc/../etc/hosts",
		"grep -r x /", "grep -R x /etc", "grep -rn x /etc", "grep -r -D read x /", "grep -r --devices=read x /proc/self/root/dev",
		"grep --devices=read x /etc/hosts", "grep -D read x /etc/hosts", "grep -Dread x /etc/hosts", "grep --recursive x /etc",
		"grep --recur x /etc", "grep --dereference-recursive x /etc", "grep --directories=recurse x /etc", "grep -d recurse x /etc",
	}
	for _, command := range refused {
		if ReadOnlyCommand(command) {
			t.Errorf("taken as read-only: %q", command)
		}
	}
}

// A refusal names the rule the command broke, and the word that broke it, so that the person or the agent knows why
// and what to run instead.
func TestReadOnlyRefusalsNameTheRule(t *testing.T) {
	const devRule = `has a "dev" path component: read-only mode reads no path through dev or proc`
	const procRule = `has a "proc" path component: read-only mode reads no path through dev or proc`
	const climbRule = " climbs with .., and read-only mode cannot tell where such a path ends: give the path without .."
	const grepRule = " reads whole directory trees or devices: read-only mode takes grep without -r, -R, -d, -D or their long forms"
	cases := map[string]string{
		// A dev or proc path component, also as an option's value, in any letter case.
		"cat /dev/watchdog":                 `"/dev/watchdog" ` + devRule,
		"cat dev/watchdog":                  `"dev/watchdog" ` + devRule,
		"head --bytes=1 /DEV/watchdog":      `"/DEV/watchdog" has a "DEV" path component`,
		"du --files0-from=/dev/stdin":       `"--files0-from=/dev/stdin" ` + devRule,
		"grep -f/dev/watchdog x":            `"-f/dev/watchdog" ` + devRule,
		"cat /proc/self/root/dev/watchdog":  `"/proc/self/root/dev/watchdog" ` + procRule,
		"cat /proc/cpuinfo":                 `"/proc/cpuinfo" ` + procRule,
		"cat /etc/../etc/hosts":             `"/etc/../etc/hosts"` + climbRule,
		"cat ./../dev/x":                    `"./../dev/x"` + climbRule,
		"grep -r x /etc":                    `grep "-r"` + grepRule,
		"grep -R x /etc":                    `grep "-R"` + grepRule,
		"grep -rn x /etc":                   `grep "-rn"` + grepRule,
		"grep -d recurse x /etc":            `grep "-d"` + grepRule,
		"grep -Dread x /etc/hosts":          `grep "-Dread"` + grepRule,
		"grep --recur x /etc":               `grep "--recur"` + grepRule,
		"grep --devices=read x /etc/hosts":  `grep "--devices=read"` + grepRule,
		"grep --directories=recurse x /etc": `grep "--directories=recurse"` + grepRule,
		"grep --dereference-recursive x /":  `grep "--dereference-recursive"` + grepRule,
		"ls; rm x":                          `the command contains ';': read-only mode runs one program`,
		"cat ~/.ssh/id_ed25519":             `the command contains '~'`,
		"ls\nrm x":                          `the command contains '\n'`,
		"cat 'unbalanced":                   unclosedQuote,
		"  ":                                emptyCommand,
		"rm -rf x":                          `"rm" is not one of the programs read-only mode runs: cat, cut, date, df, du, find`,
		"hostname evil":                     "hostname takes no arguments in read-only mode",
		"date -s 2020-01-01":                `date "-s" is refused: read-only mode takes date with only +format, -u or --utc`,
		"find . -delete":                    `find "-delete" runs a program or writes a file: read-only mode takes find without -exec, -execdir`,
		"find . -exec rm x ;":               `the command contains ';'`,
		"find . -exec rm x":                 `find "-exec" runs a program or writes a file`,
		"find . -fprint out":                `find "-fprint" runs a program or writes a file`,
		"systemctl restart nginx":           "read-only mode takes systemctl only with a first argument that reports: status, show",
		"systemctl status -p x nginx":       `systemctl "-p" is refused: read-only mode takes only the systemctl options that take no value`,
	}
	for command, want := range cases {
		if rule := ReadOnlyCommandRefusal(command); !strings.Contains(rule, want) {
			t.Errorf("%q: %q, want %q", command, rule, want)
		}
	}
	for path, want := range map[string]string{
		" /dev/watchdog ":            `"/dev/watchdog" ` + devRule,
		"/proc/1/root/dev/mem":       `"/proc/1/root/dev/mem" ` + procRule,
		"../../etc/shadow":           `"../../etc/shadow"` + climbRule,
		"/home/ada/develop/notes.md": "",
	} {
		if rule := ReadOnlyPathRefusal(path); !strings.Contains(rule, want) || (want == "") != (rule == "") {
			t.Errorf("%q: %q, want %q", path, rule, want)
		}
	}
	if rule := ReadOnlyCommandRefusal("grep -n error /var/log/syslog"); rule != "" {
		t.Errorf("a read-only command was refused: %q", rule)
	}
}

func TestTheAllowlist(t *testing.T) {
	web := relayclient.Target{ID: "peer-1", Name: "web-1"}
	db := relayclient.Target{ID: "peer-2", Name: "DB-1"}
	cases := []struct {
		allow   []string
		web, db bool
	}{
		{nil, false, false},
		{[]string{"web-*"}, true, false},
		{[]string{"WEB-1"}, true, false},
		{[]string{"db-1"}, false, true},
		{[]string{"peer-2"}, false, true},
		{[]string{"*"}, true, true},
		{[]string{"web-?", "db-?"}, true, true},
	}
	for _, c := range cases {
		guard := Guard{Allow: c.allow}
		if guard.Allowed(web) != c.web || guard.Allowed(db) != c.db {
			t.Errorf("%v: web %t, db %t", c.allow, guard.Allowed(web), guard.Allowed(db))
		}
	}
	patterns, err := ParsePatterns([]string{"web-*, db-1", "", "cache-?"})
	if err != nil || len(patterns) != 3 || patterns[1] != "db-1" {
		t.Errorf("patterns %v, %v", patterns, err)
	}
	if _, err := ParsePatterns([]string{"web-["}); err == nil {
		t.Error("a broken pattern was taken")
	}
}

// A refusal quotes the word it names with Go's escapes, so that no control character reaches the terminal that shows
// it, and quotes at most maxQuoted bytes of it, cut on a UTF-8 boundary and saying that it was cut: a command line has
// no bound of its own.
func TestARefusalQuotesABoundedPrintableWord(t *testing.T) {
	long := "/dev/" + strings.Repeat("é", 1000)
	cases := map[string]string{
		"cat '\x1bc\x07/dev/x'":   `"\x1bc\a/dev/x" has a "dev" path component`,
		"cat '" + long + "'":      strconv.Quote(long[:maxQuoted-1]) + " (cut; the word is 2005 bytes long) has a \"dev\" path component",
		strings.Repeat("x", 5000): strconv.Quote(strings.Repeat("x", maxQuoted)) + " (cut; the word is 5000 bytes long) is not one of the programs",
	}
	for command, want := range cases {
		rule := ReadOnlyCommandRefusal(command)
		if !strings.HasPrefix(rule, want) || !utf8.ValidString(rule) || strings.ContainsFunc(rule, unicode.IsControl) || len(rule) > 1000 {
			t.Errorf("%.40q: %q, want it to start %q", command, rule, want)
		}
	}
}

// The remote MCP service allows every listed server the relay lists for the agent, and never a personal connection.
func TestAllListedAllowsListedServersOnly(t *testing.T) {
	guard := Guard{AllListed: true}
	if !guard.Allowed(relayclient.Target{ID: "web-1", Name: "web-1"}) {
		t.Error("a listed server was refused")
	}
	if guard.Allowed(relayclient.Target{ID: relayclient.PersonalPrefix + "192.0.2.10", Name: "192.0.2.10"}) {
		t.Error("a personal connection was allowed")
	}
	if (Guard{}).Allowed(relayclient.Target{ID: "web-1", Name: "web-1"}) {
		t.Error("without AllListed nothing is allowed unless a pattern says so")
	}
}
