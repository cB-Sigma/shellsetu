package logcontract

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// repoRoot is where this package's tests run from: internal/logcontract.
const repoRoot = "../.."

// docPath is the document under test.
const docPath = repoRoot + "/docs/LOGS.md"

// call is one logging call whose message is a constant.
type call struct {
	where   string
	message string
	// level is INFO, WARN, ERROR or DEBUG; empty for logger.Log, whose level is a value.
	level string
	// keys are the field names written in the call itself (fields built elsewhere and spread in are not seen).
	keys []string
}

// levels maps the logger's methods to the level they write.
var levels = map[string]string{"Debug": levelDebug, "Info": "INFO", "Warn": "WARN", "Error": "ERROR", "Log": ""}

// skipped are the directories whose code is not the relay's: development and test stand-ins.
var skipped = map[string]bool{"internal/devauth": true, "internal/devsshd": true, "internal/logcontract": true,
	// The command-line client and its MCP server log on the person's machine, not in the relay.
	"internal/cli": true, "cmd/shellsetu": true}

// TestEveryLoggedMessageIsDocumented: every call in the relay's code that logs a fixed message at INFO or above is in
// docs/LOGS.md at that level, with every field the call names; and every message documented there is logged
// somewhere. Renaming a message or a field, or changing a level, fails here until the document says so.
func TestEveryLoggedMessageIsDocumented(t *testing.T) {
	doc, err := Load(docPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := scan(t)
	if len(calls) < 40 {
		t.Fatalf("found only %d logging calls: is the scan looking at the code?", len(calls))
	}
	logged := map[string]bool{}
	for _, c := range calls {
		logged[c.message] = true
		for _, problem := range checkCall(doc, c) {
			t.Errorf("%s: %s", c.where, problem)
		}
	}
	for message, entry := range doc {
		if !logged[message] && entry.Level != levelDebug {
			t.Errorf("docs/LOGS.md documents %q, which no code logs", message)
		}
	}
}

// checkCall compares one call with the document.
func checkCall(doc Doc, c call) []string {
	entry, ok := doc[c.message]
	if !ok {
		if c.level == levelDebug {
			return nil
		}
		return []string{"logs " + strconv.Quote(c.message) + ", which docs/LOGS.md does not document"}
	}
	var problems []string
	want := c.level
	if want == "" {
		want = "INFO"
	}
	if entry.Level != want {
		problems = append(problems, strconv.Quote(c.message)+" is logged at "+want+", documented at "+entry.Level)
	}
	for _, key := range c.keys {
		if _, ok := entry.Fields[key]; !ok {
			problems = append(problems, strconv.Quote(c.message)+" has the field "+key+", which docs/LOGS.md does not list")
		}
	}
	return problems
}

// scan parses the relay's Go code (cmd, internal, pkg; no tests) and returns its logging calls with fixed messages.
func scan(t *testing.T) []call {
	t.Helper()
	files := token.NewFileSet()
	packages := map[string][]*ast.File{}
	for _, top := range []string{"cmd", "internal", "pkg"} {
		if err := filepath.WalkDir(filepath.Join(repoRoot, top), parseInto(files, packages)); err != nil {
			t.Fatal(err)
		}
	}
	var calls []call
	for _, parsed := range packages {
		constants := stringConstants(parsed)
		for _, file := range parsed {
			calls = append(calls, callsIn(files, file, constants)...)
		}
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].where < calls[j].where })
	return calls
}

// scanned are directories inside skipped ones whose code is a service's, documented in docs/LOGS.md: the remote MCP
// service (`shellsetu mcp serve --http`), which logs where it is deployed, as the relay does.
var scanned = map[string]bool{"internal/cli/mcphttp": true}

// isSkipped reports whether dir is a skipped directory or inside one, and not one of scanned.
func isSkipped(dir string) bool {
	if scanned[filepath.ToSlash(dir)] {
		return false
	}
	for d := dir; d != "." && d != "/" && d != ""; d = filepath.ToSlash(filepath.Dir(d)) {
		if skipped[d] {
			return true
		}
	}
	return false
}

// parseInto parses each Go file it is walked over into packages, by directory, leaving out tests and skipped.
func parseInto(files *token.FileSet, packages map[string][]*ast.File) fs.WalkDirFunc {
	return func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		dir, _ := filepath.Rel(repoRoot, filepath.Dir(path))
		dir = filepath.ToSlash(dir)
		if isSkipped(dir) {
			return nil
		}
		parsed, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		packages[dir] = append(packages[dir], parsed)
		return err
	}
}

// stringConstants are a package's constants whose value is a string literal.
func stringConstants(files []*ast.File) map[string]string {
	constants := map[string]string{}
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			if spec, ok := node.(*ast.ValueSpec); ok {
				addConstants(constants, spec)
			}
			return true
		})
	}
	return constants
}

// addConstants notes the names of spec whose value is a string literal.
func addConstants(constants map[string]string, spec *ast.ValueSpec) {
	for i, name := range spec.Names {
		if i >= len(spec.Values) {
			return
		}
		if text, ok := literal(spec.Values[i], nil); ok {
			constants[name.Name] = text
		}
	}
}

// literal is the string an expression stands for, when it is a string literal or a known constant.
func literal(expr ast.Expr, constants map[string]string) (string, bool) {
	switch value := expr.(type) {
	case *ast.BasicLit:
		if value.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(value.Value)
		return text, err == nil
	case *ast.Ident:
		text, ok := constants[value.Name]
		return text, ok
	}
	return "", false
}

// callsIn finds the logging calls of one file: x.Info(msg, key, value, ...) and the like, and x.Log(ctx, level,
// msg, ...), whose message is a literal or a constant.
func callsIn(files *token.FileSet, file *ast.File, constants map[string]string) []call {
	var calls []call
	ast.Inspect(file, func(node ast.Node) bool {
		expr, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if found, ok := loggingCall(expr, constants); ok {
			position := files.Position(expr.Pos())
			found.where = filepath.Base(position.Filename) + ":" + strconv.Itoa(position.Line)
			calls = append(calls, found)
		}
		return true
	})
	return calls
}

// loggingCall reads one call, if it is a logging call with a fixed message.
func loggingCall(expr *ast.CallExpr, constants map[string]string) (call, bool) {
	selector, ok := expr.Fun.(*ast.SelectorExpr)
	if !ok {
		return call{}, false
	}
	level, ok := levels[selector.Sel.Name]
	first := 0
	if selector.Sel.Name == "Log" {
		first = 2
	}
	if !ok || len(expr.Args) <= first {
		return call{}, false
	}
	message, ok := literal(expr.Args[first], constants)
	if !ok {
		return call{}, false
	}
	return call{message: message, level: level, keys: keys(expr, first+1, constants)}, true
}

// keys are the field names among a call's arguments from start on: every other argument, while they are fixed.
func keys(expr *ast.CallExpr, start int, constants map[string]string) []string {
	var found []string
	for i := start; i < len(expr.Args); i += 2 {
		if expr.Ellipsis.IsValid() && i == len(expr.Args)-1 {
			break
		}
		key, ok := literal(expr.Args[i], constants)
		if !ok {
			break
		}
		found = append(found, key)
	}
	return found
}
