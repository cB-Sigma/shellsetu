package mcpserver

import (
	"errors"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
)

// Guard is what the person allowed the agent: which servers, and whether it may change anything.
type Guard struct {
	// Allow are patterns (path.Match: *, ?, [...]) matched, letter case aside, against a server's name and ID. None
	// allows nothing: the person names the servers an agent may use.
	Allow []string
	// ReadOnly refuses write_file, and refuses run_command unless the command is one of a few read-only ones
	// (ReadOnlyCommand). A convenience against mistakes, not a security boundary: the server's own permissions for
	// the user logged in as are the boundary.
	ReadOnly bool
	// AllListed allows every listed server the relay lists, whatever Allow says: the remote MCP service, where the
	// relay lists an agent only the servers its mapping allows, and refuses it any other.
	AllListed bool
}

// Allowed reports whether the agent may use target: a listed server whose name or ID a pattern matches. A personal
// connection (an address, ID addr:<address>) is never allowed, whatever the patterns.
func (g Guard) Allowed(target relayclient.Target) bool {
	if relayclient.IsPersonal(target) {
		return false
	}
	if g.AllListed {
		return true
	}
	for _, pattern := range g.Allow {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		for _, name := range []string{target.Name, target.ID} {
			if matched, err := path.Match(pattern, strings.ToLower(name)); err == nil && matched && name != "" {
				return true
			}
		}
	}
	return false
}

// ParsePatterns reads --allow: patterns separated by commas, each checked.
func ParsePatterns(values []string) ([]string, error) {
	var patterns []string
	for _, value := range values {
		for _, pattern := range strings.Split(value, ",") {
			pattern = strings.TrimSpace(pattern)
			if pattern == "" {
				continue
			}
			if _, err := path.Match(pattern, ""); err != nil {
				return nil, errors.New("the --allow pattern " + pattern + " is not a valid pattern")
			}
			patterns = append(patterns, pattern)
		}
	}
	return patterns, nil
}

// shellSpecial are characters that let one command line do more than run one program with the arguments it shows:
// chaining, pipes, redirection, substitution, escapes, line breaks, and the patterns the remote shell expands into
// file names (a file called "-delete" would turn `find . *` into `find . -delete`) or a home directory. A read-only
// command contains none of them.
const shellSpecial = ";&|<>$`\\\n\r(){}*?[~"

// argumentCheck names the rule of read-only mode a program's arguments break, or "" when they keep it read-only.
type argumentCheck func(arguments []string) string

func anyArguments([]string) string { return "" }

func hostnameArguments(arguments []string) string {
	if len(arguments) > 0 {
		return "hostname takes no arguments in read-only mode: with one it sets the host name"
	}
	return ""
}

// readOnlyPrograms are the programs run_command takes in read-only mode, each with what its arguments may be. Kept
// short on purpose; see docs/GUIDE.md, "MCP server".
var readOnlyPrograms = map[string]argumentCheck{
	"cat": anyArguments, "head": anyArguments, "tail": anyArguments, "ls": anyArguments, "stat": anyArguments,
	"wc": anyArguments, "du": anyArguments, "df": anyArguments, "free": anyArguments, "uptime": anyArguments,
	"uname": anyArguments, "whoami": anyArguments, "id": anyArguments, "pwd": anyArguments, "ps": anyArguments,
	"cut": anyArguments, "sha256sum": anyArguments, "md5sum": anyArguments,
	"hostname":  hostnameArguments,
	"date":      dateArguments,
	"find":      findArguments,
	"grep":      grepArguments,
	"systemctl": systemctlArguments,
}

// dateArguments: a format to print with, never -s/--set.
func dateArguments(arguments []string) string {
	for _, argument := range arguments {
		if !strings.HasPrefix(argument, "+") && argument != "-u" && argument != "--utc" {
			return "date " + quoted(argument) + " is refused: read-only mode takes date with only +format, -u or --utc, never -s or --set, which set the clock"
		}
	}
	return ""
}

// findWriting are find's actions that run something or change the file system.
var findWriting = []string{"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}

func findArguments(arguments []string) string {
	for _, argument := range arguments {
		if slices.Contains(findWriting, argument) {
			return "find " + quoted(argument) + " runs a program or writes a file: read-only mode takes find without " + listed(findWriting)
		}
	}
	return ""
}

// systemctlReading are systemctl's commands that only report.
var systemctlReading = []string{"status", "show", "is-active", "is-enabled", "is-failed", "list-units", "list-timers"}

// systemctlFlags are systemctl options that take no value. One that takes a value (-p, --state, -t, -H, -M...)
// would make the next word its value, and the word after it the command.
var systemctlFlags = []string{"--no-pager", "-a", "--all", "-l", "--full", "--plain", "--no-legend"}

// systemctlArguments: the command comes first and only reports; after it, unit names and value-less options.
func systemctlArguments(arguments []string) string {
	if len(arguments) == 0 || !slices.Contains(systemctlReading, arguments[0]) {
		return "read-only mode takes systemctl only with a first argument that reports: " + listed(systemctlReading)
	}
	for _, argument := range arguments[1:] {
		if strings.HasPrefix(argument, "-") && !slices.Contains(systemctlFlags, argument) {
			return "systemctl " + quoted(argument) + " is refused: read-only mode takes only the systemctl options that take no value (" +
				listed(systemctlFlags) + "), as one that takes a value would make the next word its value and the one after it the command"
		}
	}
	return ""
}

// maxQuoted bounds what a refusal quotes of one word: a command line has no bound of its own.
const maxQuoted = 128

// quoted is word as a refusal names it: in double quotes with Go's escapes, so that no control character reaches the
// terminal or log that shows it, and, past maxQuoted bytes, cut on a UTF-8 boundary, saying that it was cut.
func quoted(word string) string {
	if len(word) <= maxQuoted {
		return strconv.Quote(word)
	}
	return strconv.Quote(wholeRunes(word[:maxQuoted])) + " (cut; the word is " + strconv.Itoa(len(word)) + " bytes long)"
}

// wholeRunes is text without the part of a UTF-8 sequence that cutting it may have left at its end.
func wholeRunes(text string) string {
	for start := len(text) - 1; start >= 0 && start >= len(text)-utf8.UTFMax; start-- {
		if utf8.RuneStart(text[start]) {
			if !utf8.FullRuneInString(text[start:]) {
				return text[:start]
			}
			break
		}
	}
	return text
}

// listed is items for a sentence: separated by commas.
func listed(items []string) string { return strings.Join(items, ", ") }

// Why a command is not read-only, for the rules that need no detail.
const (
	emptyCommand  = "the command is empty"
	unclosedQuote = "the command has a quote that is not closed"
)

// ReadOnlyCommand reports whether command is, as far as this simple check can tell, one read-only program with its
// arguments (ReadOnlyCommandRefusal).
func ReadOnlyCommand(command string) bool { return ReadOnlyCommandRefusal(command) == "" }

// ReadOnlyCommandRefusal names the rule of read-only mode command breaks, so that the person or agent knows why it was
// refused and what to run instead; "" when it is one read-only program with its arguments: no shell syntax beyond
// quoting, a program from readOnlyPrograms, arguments that keep it read-only, and no argument that may reach a device.
func ReadOnlyCommandRefusal(command string) string {
	if at := strings.IndexAny(command, shellSpecial); at >= 0 {
		return "the command contains " + strconv.QuoteRune(rune(command[at])) + ": read-only mode runs one program with plain or quoted arguments, " +
			"without chaining, pipes, redirection, substitution, backslashes or line breaks, and without * ? [ ~, which the remote shell expands"
	}
	words, ok := splitWords(command)
	switch {
	case !ok:
		return unclosedQuote
	case len(words) == 0:
		return emptyCommand
	}
	check, known := readOnlyPrograms[words[0]]
	if !known {
		return quoted(words[0]) + " is not one of the programs read-only mode runs: " + listed(slices.Sorted(maps.Keys(readOnlyPrograms)))
	}
	// A path that may reach a device is named first: it is the more precise rule (grep's -f/dev/x is refused as a
	// path, though its d also reads as -d).
	for _, word := range words[1:] {
		if rule := deviceRefusal(word); rule != "" {
			return rule
		}
	}
	return check(words[1:])
}

// deviceRefusal names the rule a word breaks when it names a device, or may: a path with a dev or proc component
// anywhere (/dev, /proc/self/root/dev, dev/... from the root), also as an option's value (--files0-from=/dev/...,
// -f/dev/...), or a path that climbs (..), whose place this check cannot know. Opening a device can act (as root,
// /dev/watchdog arms the watchdog), so read-only mode reads none; /proc is refused whole, as its root, cwd and fd
// entries reach any file. "" for a word that breaks neither rule.
func deviceRefusal(word string) string {
	values := strings.Split(word, "=")
	if len(word) > 2 && word[0] == '-' && word[1] != '-' {
		values = append(values, word[2:])
	}
	for _, value := range values {
		if rule := pathRefusal(value); rule != "" {
			return quoted(word) + rule
		}
	}
	return ""
}

// pathRefusal: one path, absolute or relative, with a dev, proc or .. component.
func pathRefusal(name string) string {
	for _, component := range strings.Split(name, "/") {
		switch {
		case component == "..":
			return " climbs with .., and read-only mode cannot tell where such a path ends: give the path without .."
		case strings.EqualFold(component, "dev"), strings.EqualFold(component, "proc"):
			return " has a " + strconv.Quote(component) + " path component: read-only mode reads no path through dev or proc, " +
				"as opening a device can act (/dev/watchdog) and /proc's root, cwd and fd entries reach any file"
		}
	}
	return ""
}

// ReadOnlyPath reports whether read_file may read name in read-only mode (ReadOnlyPathRefusal).
func ReadOnlyPath(name string) bool { return ReadOnlyPathRefusal(name) == "" }

// ReadOnlyPathRefusal names the rule of read-only mode reading name breaks (deviceRefusal), "" when it breaks none.
func ReadOnlyPathRefusal(name string) string { return deviceRefusal(strings.TrimSpace(name)) }

// grepReadingDevices are grep's long options that read devices or whole trees (which may hold one), each written as
// far as it is unambiguous: grep takes any unambiguous beginning of a long option.
var grepReadingDevices = []string{"devices", "directories", "recursive", "dereference-recursive"}

// grepArguments: no option that reads devices or recurses (-D, -d, -r, -R and their long forms).
func grepArguments(arguments []string) string {
	for _, argument := range arguments {
		if grepReadsDevices(argument) {
			return "grep " + quoted(argument) + " reads whole directory trees or devices: read-only mode takes grep without -r, -R, -d, -D " +
				"or their long forms (--recursive, --dereference-recursive, --directories, --devices); name the files to search instead"
		}
	}
	return ""
}

// grepReadsDevices reports whether one of grep's arguments is an option that reads devices or recurses.
func grepReadsDevices(argument string) bool {
	if name, long := strings.CutPrefix(argument, "--"); long {
		name, _, _ = strings.Cut(name, "=")
		return name != "" && slices.ContainsFunc(grepReadingDevices, func(option string) bool { return strings.HasPrefix(option, name) })
	}
	return strings.HasPrefix(argument, "-") && strings.ContainsAny(argument[1:], "DdrR")
}

// splitWords splits a command line into words the way a shell does for plain words and quotes (no escapes: those
// were refused before). False for an unbalanced quote.
func splitWords(command string) ([]string, bool) {
	var words []string
	var word strings.Builder
	inWord := false
	var quote rune
	for _, r := range command {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				words, inWord = append(words, word.String()), false
				word.Reset()
			}
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, quote == 0
}
