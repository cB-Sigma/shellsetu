package runtimeenv

import (
	"slices"
	"testing"
)

func TestScriptWithNoVariables(t *testing.T) {
	script, names := Script([]string{"PATH=/usr/bin", "HOME=/home/nonroot"})

	want := "globalThis.import_meta_env = Object.assign(globalThis.import_meta_env || {}, {});\n"
	if string(script) != want {
		t.Errorf("script = %q, want %q", script, want)
	}
	if len(names) != 0 {
		t.Errorf("names = %v, want none", names)
	}
}

func TestScriptExposesOnlyNonEmptyViteVariables(t *testing.T) {
	script, names := Script([]string{
		"VITE_APP_NAME=Orders </script>",
		"VITE_API_BASE=",
		"VITE_=x",
		"DATABASE_URL=postgres://secret",
		"VITE_FLAG=a=b",
	})

	want := `globalThis.import_meta_env = Object.assign(globalThis.import_meta_env || {}, {"VITE_APP_NAME":"Orders \u003c/script\u003e","VITE_FLAG":"a=b"});` + "\n"
	if string(script) != want {
		t.Errorf("script = %s, want %s", script, want)
	}
	if !slices.Equal(names, []string{"VITE_APP_NAME", "VITE_FLAG"}) {
		t.Errorf("names = %v", names)
	}
}
