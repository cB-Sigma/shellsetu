package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const goStage = "FROM golang:1 AS go-deps\nCOPY go.mod go.sum ./\n"

func TestStageCopies(t *testing.T) {
	cases := []struct {
		name, dockerfile string
		want             []string
		fails            bool
	}{
		{name: "follows the stage it is built on", dockerfile: goStage + "FROM go-deps AS wasm\nCOPY cmd/sshwasm ./cmd/sshwasm\n", want: []string{"cmd/sshwasm", "go.mod", "go.sum"}},
		{name: "several sources, continuation lines and comments", dockerfile: "FROM golang:1 AS wasm\n# a comment\nCOPY a \\\n  b ./\n", want: []string{"a", "b"}},
		{name: "skips copies from another stage", dockerfile: "FROM golang:1 AS wasm\nCOPY --from=other /x /x\nCOPY --chmod=644 c ./c\n", want: []string{"c"}},
		{name: "matches the stage name in any case, as Docker does", dockerfile: "FROM golang:1 AS WASM\nCOPY c ./c\n", want: []string{"c"}},
		{name: "refuses --exclude", dockerfile: "FROM golang:1 AS wasm\nCOPY --exclude=internal/sshclient . .\n", fails: true},
		{name: "refuses the JSON form", dockerfile: "FROM golang:1 AS wasm\nCOPY [\"cmd/sshwasm\", \"./\"]\n", fails: true},
		{name: "refuses a missing stage", dockerfile: "FROM golang:1 AS other\nCOPY c ./c\n", fails: true},
		{name: "refuses a stage that copies nothing", dockerfile: "FROM golang:1 AS wasm\nRUN true\n", fails: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { checkStage(t, c.dockerfile, c.want, c.fails) })
	}
}

// checkStage writes dockerfile and checks what stageCopies finds in its wasm stage: want, or a refusal when fails.
func checkStage(t *testing.T, dockerfile string, want []string, fails bool) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(file, []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := stageCopies(file, "wasm")
	switch {
	case fails && err == nil:
		t.Fatalf("passed with %v", got)
	case fails:
	case err != nil:
		t.Fatal(err)
	case !reflect.DeepEqual(got, want):
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestPresentSkipsMissingDockerfiles: a Dockerfile the tree lacks is skipped, not read and not an error, while every
// one that exists is checked; a tree with none of them is an error rather than a check that checks nothing.
func TestPresentSkipsMissingDockerfiles(t *testing.T) {
	dir := t.TempDir()
	names := []string{"Dockerfile", "docker/Dockerfile"}
	if _, err := present(dir, names); err == nil {
		t.Error("no Dockerfile at all passed")
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(goStage), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := present(dir, names); err != nil || !reflect.DeepEqual(got, []string{"Dockerfile"}) {
		t.Errorf("root only: %v, %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "docker"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker", "Dockerfile"), []byte(goStage), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := present(dir, names); err != nil || !reflect.DeepEqual(got, names) {
		t.Errorf("both: %v, %v", got, err)
	}
}

// TestNotCopied: a package is missing when it lies under none of the copied paths.
func TestNotCopied(t *testing.T) {
	got := notCopied([]string{"cmd/sshwasm", "internal/sshclient", "internal/http"}, []string{"cmd/sshwasm", "internal/sshclient", "go.mod"})
	if !reflect.DeepEqual(got, []string{"internal/http"}) {
		t.Errorf("got %v", got)
	}
}
