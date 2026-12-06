package sshclient

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// The commands of the terminal's autocomplete (web/src/suggest/lookup.ts, docs/GUIDE.md "Terminal suggestions"). The page
// names one by its ID and gives its values on stdin; it can run no other command. Each string is fixed, byte for
// byte, so an audit record of it can be recognised exactly: never put anything variable into one.
//
// Every stdin line starts with "#", stripped by the script. Should the login shell end up reading stdin as commands
// (an rc file or BASH_ENV that execs another shell), every line is a comment and nothing typed is run.
const (
	// LookupHistory reads the line limit, then prints the last that many lines of the shell history.
	LookupHistory = `IFS= read -r m; m=${m#\#}; case $m in ''|0*|*[!0-9]*) m=2000;; esac; f=${HISTFILE:-$HOME/.bash_history}; [ -r "$f" ] || f=$HOME/.zsh_history; [ -r "$f" ] || exit 0; n=0; while IFS= read -r l || [ -n "$l" ]; do eval "h$((n%m))=\$l"; n=$((n+1)); done < "$f"; i=0; [ $n -gt $m ] && i=$((n-m)); while [ $i -lt $n ]; do eval "v=\$h$((i%m))"; printf '%s\n' "$v"; i=$((i+1)); done # webssh-suggest`
	// LookupPaths reads "home" or "abs", a folder and the start of a name, then prints the matching names, each
	// followed by a NUL, folders with a "/" after the name, and a NUL alone when there were more than 500.
	LookupPaths = `[ -n "$ZSH_VERSION" ] && setopt nullglob; IFS= read -r k; IFS= read -r d; IFS= read -r p; k=${k#\#}; d=${d#\#}; p=${p#\#}; [ "$k" = home ] && d=$HOME/$d; n=0; for f in "$d$p"*; do [ -e "$f" ] || [ -L "$f" ] || continue; n=$((n+1)); if [ $n -gt 500 ]; then printf '\000'; break; fi; if [ -d "$f" ]; then printf '%s/\000' "${f##*/}"; else printf '%s\000' "${f##*/}"; fi; done # webssh-suggest`
)

// LookupCommand is the fixed command of a lookup ID ("history" or "paths"), and false for any other ID.
func LookupCommand(id string) (string, bool) {
	switch id {
	case "history":
		return LookupHistory, true
	case "paths":
		return LookupPaths, true
	default:
		return "", false
	}
}

// maxLookupStdin is the most a lookup is given on stdin.
const maxLookupStdin = 8 << 10

// historyStdin is the only stdin of the history lookup: "#" and the line limit.
var historyStdin = regexp.MustCompile(`^#[0-9]{1,6}\n$`)

// Lookup runs the fixed lookup `id` with `stdin`, after checking that stdin is what that lookup reads and nothing
// else: for "history" one line, "#" and 1 to 6 digits; for "paths" exactly three lines, each starting with "#", the
// first "#home" or "#abs". Any stdin is valid UTF-8 of at most 8 KiB without control characters but the line ends.
// Nothing is opened on the connection for an ID or a stdin that is refused.
func (c *Conn) Lookup(id string, stdin []byte, limits ExecLimits) (*ExecResult, *Error) {
	command, known := LookupCommand(id)
	if !known {
		return nil, newError(CodeError, "there is no lookup %q", id)
	}
	if problem := lookupStdinProblem(id, stdin); problem != "" {
		return nil, newError(CodeError, "the input for the %s lookup is not valid: %s", id, problem)
	}
	return c.Exec(command, stdin, limits)
}

// lookupStdinProblem says what is wrong with a lookup's stdin, or "" when nothing is.
func lookupStdinProblem(id string, stdin []byte) string {
	if problem := stdinTextProblem(stdin); problem != "" {
		return problem
	}
	text := string(stdin)
	if id == "history" {
		return historyStdinProblem(text)
	}
	return pathsStdinProblem(text)
}

// stdinTextProblem checks what any lookup's stdin must be: at most 8 KiB of valid UTF-8 without control characters
// but the line ends.
func stdinTextProblem(stdin []byte) string {
	if len(stdin) > maxLookupStdin {
		return "too long"
	}
	if !utf8.Valid(stdin) {
		return "not UTF-8"
	}
	for _, r := range strings.TrimSuffix(string(stdin), "\n") {
		if r != '\n' && (r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0)) {
			return "a control character"
		}
	}
	return ""
}

// historyStdinProblem checks the history lookup's stdin: one line, "#" and the line limit.
func historyStdinProblem(text string) string {
	if !historyStdin.MatchString(text) {
		return "not a line limit"
	}
	return ""
}

// pathsStdinProblem checks the paths lookup's stdin: exactly three lines, each starting with "#", the first "#home"
// or "#abs".
func pathsStdinProblem(text string) string {
	lines := strings.Split(text, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return "not three lines"
	}
	for _, line := range lines[:3] {
		if !strings.HasPrefix(line, "#") {
			return "a line without #"
		}
	}
	if lines[0] != "#home" && lines[0] != "#abs" {
		return "not #home or #abs"
	}
	return ""
}
