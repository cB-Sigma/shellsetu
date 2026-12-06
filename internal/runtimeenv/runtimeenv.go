// Package runtimeenv builds /__import_meta_env__.js: the React app's configuration, read from the server's VITE_*
// environment at startup instead of being baked in at build time, so one image serves every environment.
//
// The script sets globalThis.import_meta_env, which web/src/config.ts reads before falling back to import.meta.env.
// Everything in it is public (it reaches every browser): never put secrets in VITE_* variables.
package runtimeenv

import (
	"encoding/json"
	"slices"
	"strings"
)

// Prefix selects the environment variables exposed to the browser.
const Prefix = "VITE_"

// Script returns the JavaScript for environ (os.Environ() form, "KEY=value") and the names it exposes. Empty values are
// left out so the app's build-time value or default applies. With no VITE_* variables it sets an empty object.
func Script(environ []string) ([]byte, []string) {
	values := map[string]string{}
	for _, kv := range environ {
		key, value, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(key, Prefix) && len(key) > len(Prefix) && value != "" {
			values[key] = value
		}
	}
	// json.Marshal sorts the keys and escapes <, > and &, so the output is stable and safe to serve as a script.
	object, err := json.Marshal(values)
	if err != nil {
		panic(err) // a map[string]string always marshals
	}
	names := make([]string, 0, len(values))
	for key := range values {
		names = append(names, key)
	}
	slices.Sort(names)
	script := "globalThis.import_meta_env = Object.assign(globalThis.import_meta_env || {}, " + string(object) + ");\n"
	return []byte(script), names
}
