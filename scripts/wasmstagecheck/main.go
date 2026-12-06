// Command wasmstagecheck fails when the Docker image's wasm stage could not build the SSH client.
//
// That stage copies only a few paths of the repository (go.mod, go.sum, cmd/sshwasm, internal/sshclient) and builds
// cmd/sshwasm for js/wasm there, so an import of any other package of this module builds everywhere except in the
// image. The check reads the stage's COPY lines (and those of the stages it is built FROM) from each Dockerfile the
// tree has: the public one at the root, and docker/Dockerfile where it exists. It asks `go list -deps` which packages
// of this module the client needs for js/wasm: each must lie under a path every one of them copies. It copies nothing
// and builds nothing, so it runs in a second, in `make lint`.
//
//	go run ./scripts/wasmstagecheck
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	stage  = "wasm"
	target = "./cmd/sshwasm"
)

// dockerfiles are the Dockerfiles whose wasm stage is checked: the public build's and the internal pipeline's. One
// that does not exist in this tree is skipped; at least one must exist.
var dockerfiles = []string{"Dockerfile", "docker/Dockerfile"}

func main() {
	files, err := present(".", dockerfiles)
	if err != nil {
		fail(err)
	}
	packages, err := modulePackages(target)
	if err != nil {
		fail(err)
	}
	failed := false
	for _, dockerfile := range files {
		copied, err := stageCopies(dockerfile, stage)
		if err != nil {
			fail(err)
		}
		missing := notCopied(packages, copied)
		if len(missing) == 0 {
			fmt.Printf("wasmstagecheck: %s needs %d packages of this module, all copied by the %s stage of %s\n", target, len(packages), stage, dockerfile)
			continue
		}
		failed = true
		fmt.Fprintf(os.Stderr, "wasmstagecheck: %s needs packages the %s stage of %s does not copy (it copies %s):\n",
			target, stage, dockerfile, strings.Join(copied, ", "))
		for _, dir := range missing {
			fmt.Fprintln(os.Stderr, "  "+dir)
		}
	}
	if failed {
		fmt.Fprintln(os.Stderr, "Move the code under one of the copied paths, or have the Dockerfile's owners copy it.")
		os.Exit(1)
	}
}

// present returns those of names (relative to dir) that exist as regular files, in their order. None existing is
// an error: the check would otherwise pass without checking anything.
func present(dir string, names []string) ([]string, error) {
	var found []string
	for _, name := range names {
		info, err := os.Stat(filepath.Join(dir, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, err
		case info.Mode().IsRegular():
			found = append(found, name)
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("none of %s exists", strings.Join(names, ", "))
	}
	return found, nil
}

// notCopied returns the package directories that lie under none of the copied paths.
func notCopied(packages, copied []string) []string {
	var missing []string
	for _, dir := range packages {
		if !underAny(dir, copied) {
			missing = append(missing, dir)
		}
	}
	return missing
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "wasmstagecheck:", err)
	os.Exit(2)
}

// instruction is one Dockerfile instruction, its continuation lines joined.
type instruction struct {
	keyword string
	args    []string
}

// readInstructions returns the instructions of a Dockerfile, without comments and blank lines.
func readInstructions(name string) ([]instruction, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var out []instruction
	var pending strings.Builder
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if body, continued := strings.CutSuffix(line, `\`); continued {
			pending.WriteString(body + " ")
			continue
		}
		pending.WriteString(line)
		if fields := strings.Fields(pending.String()); len(fields) > 0 {
			out = append(out, instruction{keyword: strings.ToUpper(fields[0]), args: fields[1:]})
		}
		pending.Reset()
	}
	return out, scanner.Err()
}

// stageCopies returns the paths of the build context that the named stage, and every stage of this Dockerfile it is
// built FROM, copy in.
func stageCopies(name, want string) ([]string, error) {
	instructions, err := readInstructions(name)
	if err != nil {
		return nil, err
	}
	bases := map[string]string{}
	copies := map[string][]string{}
	current := ""
	for _, in := range instructions {
		switch in.keyword {
		case "FROM":
			current = stageName(in.args)
			bases[current] = baseImage(in.args)
		case "COPY", "ADD":
			if flag := narrowingFlag(in.args); flag != "" {
				return nil, fmt.Errorf("%s: %s %s is not understood by this check; it would count paths that are not copied", name, in.keyword, flag)
			}
			copies[current] = append(copies[current], contextSources(in.args)...)
		}
	}
	want = strings.ToLower(want)
	if _, ok := bases[want]; !ok {
		return nil, fmt.Errorf("%s has no stage named %q", name, want)
	}
	var out []string
	for seen := map[string]bool{}; want != "" && !seen[want]; want = bases[want] {
		seen[want] = true
		out = append(out, copies[want]...)
	}
	if len(out) == 0 {
		return nil, errors.New("the stage copies nothing from the build context")
	}
	return out, nil
}

// stageName returns the name of a FROM instruction's stage (`FROM image AS name`) in lower case, as Docker compares
// stage names, or "" when it has none.
func stageName(args []string) string {
	if n := len(args); n >= 3 && strings.EqualFold(args[n-2], "AS") {
		return strings.ToLower(args[n-1])
	}
	return ""
}

// baseImage returns the image or stage a FROM instruction starts from (its first argument that is not a flag), in
// lower case so that it matches a stage name.
func baseImage(args []string) string {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "--") {
			return strings.ToLower(arg)
		}
	}
	return ""
}

// narrowingFlag returns the part of a COPY or ADD instruction this check cannot read: a flag that leaves out some of
// the named paths (--exclude), or the JSON form. "" when there is none. The check refuses such an instruction rather
// than count its paths as copied.
func narrowingFlag(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--exclude") {
			return arg
		}
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "[") {
		return "in JSON form"
	}
	return ""
}

// contextSources returns the build-context paths a COPY or ADD instruction copies: none for COPY --from, which copies
// from another stage or image.
func contextSources(args []string) []string {
	var paths []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "--from=") {
			return nil
		}
		if !strings.HasPrefix(arg, "--") {
			paths = append(paths, filepath.Clean(arg))
		}
	}
	if len(paths) < 2 {
		return nil
	}
	return paths[:len(paths)-1]
}

// modulePackages returns the directories, relative to the module root, of the packages of this module that pkg
// builds with for js/wasm, pkg included.
func modulePackages(pkg string) ([]string, error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{if .Module.Main}}{{.Dir}}{{end}}{{end}}", pkg)
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	var dirs []string
	for dir := range strings.FieldsSeq(string(out)) {
		relative, err := filepath.Rel(root, dir)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, filepath.ToSlash(relative))
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("go list found no package of this module for %s; run it from the repository root", pkg)
	}
	return dirs, nil
}

// underAny reports whether dir is one of the paths or lies inside one.
func underAny(dir string, paths []string) bool {
	for _, p := range paths {
		p = filepath.ToSlash(p)
		if p == "." || dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}
