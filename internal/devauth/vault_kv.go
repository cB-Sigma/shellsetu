package devauth

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// The part of the fake Vault that holds people's keychains: just enough of a KV version 2 secrets engine (data and
// metadata, check-and-set, listing) and of sys/capabilities-self for the page's keychain, under the policy
// scripts/vaultkeychain writes: a person may create, read, update and delete under
// <mount>/data/<prefix>/<their entity ID>/ and list, read and delete under the matching metadata path. Everything
// else is denied, another person's folder included.

// kvSecret is one secret: its current version's data, or none once the latest version was deleted.
type kvSecret struct {
	version int
	data    json.RawMessage
	deleted bool
	created time.Time
}

// SetKeychain gives the keychain policy to everybody (the default where KeychainMount is set) or takes it away.
// permissionDenied is what Vault says when a token may not do what was asked.
const permissionDenied = "permission denied"

func (v *Vault) SetKeychain(enabled bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keychainOff = !enabled
}

// KeychainPaths lists the path of every secret that is kept, deleted versions left out, sorted.
func (v *Vault) KeychainPaths() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	paths := []string{}
	for path, secret := range v.secrets {
		if !secret.deleted {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	return paths
}

// SavedConnections is the data of every person's "connections" document (the page's saved connections, which hold
// nothing secret), by its path. Other documents' data, which may hold secrets, is never given out this way.
func (v *Vault) SavedConnections() map[string]json.RawMessage {
	v.mu.Lock()
	defer v.mu.Unlock()
	found := map[string]json.RawMessage{}
	for path, secret := range v.secrets {
		if !secret.deleted && strings.HasSuffix(path, "/connections") {
			found[path] = secret.data
		}
	}
	return found
}

// folder is a person's own folder in the mount, with the trailing slash: "<prefix>/<entity ID>/".
func (v *Vault) folder(token *vaultToken) string {
	return v.KeychainPrefix + "/" + token.entity + "/"
}

// keychainAllowed reports whether the policy lets this token touch `path` (below data/ or metadata/) at all.
func (v *Vault) keychainAllowed(token *vaultToken, path string) bool {
	v.mu.Lock()
	off := v.keychainOff
	v.mu.Unlock()
	return v.KeychainMount != "" && !off && strings.HasPrefix(path, v.folder(token)) && !strings.Contains(path, "..")
}

// capabilitiesSelf answers what the presented token may do on each of the paths asked about, as Vault does: a list
// of capabilities per path, "deny" where there is none.
func (v *Vault) capabilitiesSelf(w http.ResponseWriter, req *http.Request) {
	token, ok := v.token(req)
	if !ok {
		vaultError(w, http.StatusForbidden, permissionDenied)
		return
	}
	var body struct {
		Paths []string `json:"paths"`
	}
	if json.NewDecoder(req.Body).Decode(&body) != nil || len(body.Paths) == 0 {
		vaultError(w, http.StatusBadRequest, "paths must be supplied")
		return
	}
	answer := map[string]any{}
	for _, path := range body.Paths {
		answer[path] = v.capabilities(token, path)
	}
	top := map[string]any{"data": answer}
	for path, capabilities := range answer {
		top[path] = capabilities
	}
	writeJSON(w, http.StatusOK, top)
}

func (v *Vault) capabilities(token *vaultToken, path string) []string {
	if rest, ok := strings.CutPrefix(path, v.KeychainMount+"/data/"); ok && v.keychainAllowed(token, rest) {
		return []string{"create", "delete", "read", "update"}
	}
	if rest, ok := strings.CutPrefix(path, v.KeychainMount+"/metadata/"); ok && v.keychainAllowed(token, rest) {
		return []string{"delete", "list", "read"}
	}
	return []string{"deny"}
}

// kvPath returns the secret's path and the token for a request the policy allows; otherwise it has answered 403.
func (v *Vault) kvPath(w http.ResponseWriter, req *http.Request) (string, bool) {
	token, ok := v.token(req)
	path := req.PathValue("path")
	if !ok || !v.keychainAllowed(token, path) {
		vaultError(w, http.StatusForbidden, permissionDenied)
		return "", false
	}
	return path, true
}

// kvData serves <mount>/data/<path>: read, write (with check-and-set) and delete of the latest version.
func (v *Vault) kvData(w http.ResponseWriter, req *http.Request) {
	path, ok := v.kvPath(w, req)
	if !ok {
		return
	}
	switch req.Method {
	case http.MethodGet:
		v.kvRead(w, path)
	case http.MethodPost, http.MethodPut:
		v.kvWrite(w, req, path)
	case http.MethodDelete:
		v.mu.Lock()
		if secret := v.secrets[path]; secret != nil {
			secret.deleted, secret.data = true, nil
		}
		v.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		vaultError(w, http.StatusMethodNotAllowed, "unsupported operation")
	}
}

func (v *Vault) kvRead(w http.ResponseWriter, path string) {
	v.mu.Lock()
	secret := v.secrets[path]
	var data json.RawMessage
	var metadata map[string]any
	if secret != nil && !secret.deleted {
		data, metadata = secret.data, kvVersion(secret)
	}
	v.mu.Unlock()
	if data == nil {
		kvNotFound(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"data": data, "metadata": metadata}})
}

func kvVersion(secret *kvSecret) map[string]any {
	return map[string]any{"version": secret.version, "created_time": secret.created.UTC().Format(time.RFC3339Nano), "deletion_time": "", "destroyed": false}
}

// kvWrite stores a new version. options.cas, when given, must be the current version (0: the secret must not
// exist), as in KV version 2; a secret whose latest version was deleted still has that version number.
func (v *Vault) kvWrite(w http.ResponseWriter, req *http.Request, path string) {
	var body struct {
		Options struct {
			CAS *int `json:"cas"`
		} `json:"options"`
		Data json.RawMessage `json:"data"`
	}
	var object map[string]any
	if json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(&body) != nil || json.Unmarshal(body.Data, &object) != nil || object == nil {
		vaultError(w, http.StatusBadRequest, "no data provided")
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	secret := v.secrets[path]
	current := 0
	if secret != nil {
		current = secret.version
	}
	if body.Options.CAS != nil && *body.Options.CAS != current {
		vaultError(w, http.StatusBadRequest, "check-and-set parameter did not match the current version")
		return
	}
	if v.secrets == nil {
		v.secrets = map[string]*kvSecret{}
	}
	secret = &kvSecret{version: current + 1, data: body.Data, created: time.Now()}
	v.secrets[path] = secret
	writeJSON(w, http.StatusOK, map[string]any{"data": kvVersion(secret)})
}

// kvMetadata serves <mount>/metadata/<path>: the listing of a folder (GET with list=true, or LIST), a secret's
// current version, and its removal with every version.
func (v *Vault) kvMetadata(w http.ResponseWriter, req *http.Request) {
	path, ok := v.kvPath(w, req)
	if !ok {
		return
	}
	listing := req.Method == "LIST" || (req.Method == http.MethodGet && req.URL.Query().Get("list") == "true")
	switch {
	case listing:
		v.kvList(w, strings.TrimSuffix(path, "/")+"/")
	case req.Method == http.MethodGet:
		v.mu.Lock()
		secret := v.secrets[path]
		var answer map[string]any
		if secret != nil {
			answer = map[string]any{"current_version": secret.version, "versions": map[string]any{}}
		}
		v.mu.Unlock()
		if answer == nil {
			kvNotFound(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": answer})
	case req.Method == http.MethodDelete:
		v.mu.Lock()
		delete(v.secrets, path)
		v.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		vaultError(w, http.StatusForbidden, permissionDenied)
	}
}

// kvList answers the names directly in `folder` (which ends in a slash): secrets by name, folders with a slash.
// A secret whose latest version was deleted is still listed, as in Vault; an empty folder is a 404.
func (v *Vault) kvList(w http.ResponseWriter, folder string) {
	v.mu.Lock()
	seen := map[string]bool{}
	for path := range v.secrets {
		rest, ok := strings.CutPrefix(path, folder)
		if !ok || rest == "" {
			continue
		}
		if name, _, deeper := strings.Cut(rest, "/"); deeper {
			seen[name+"/"] = true
		} else {
			seen[name] = true
		}
	}
	v.mu.Unlock()
	if len(seen) == 0 {
		kvNotFound(w)
		return
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"keys": keys}})
}

// kvNotFound is Vault's answer for a secret or folder that is not there: 404 with no errors.
func kvNotFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string][]string{"errors": {}})
}
