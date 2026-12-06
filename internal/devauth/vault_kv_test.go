package devauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type kvFixture struct {
	t      *testing.T
	vault  *Vault
	issuer *Issuer
	server *httptest.Server
}

func newKVFixture(t *testing.T) *kvFixture {
	t.Helper()
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.URL = "https://issuer.example"
	vault := &Vault{Issuer: issuer, Audience: issuer.ClientID, Mount: "jwt", Role: "example-role", SignPath: "ssh/sign/example", KeychainMount: "secret", KeychainPrefix: "shellsetu"}
	server := httptest.NewServer(vault.Handler())
	t.Cleanup(server.Close)
	return &kvFixture{t: t, vault: vault, issuer: issuer, server: server}
}

// call sends one request and returns the status and the decoded answer.
func (f *kvFixture) call(method, path, token string, body any) (int, map[string]any) {
	f.t.Helper()
	var payload bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&payload).Encode(body)
	}
	req, _ := http.NewRequest(method, f.server.URL+path, &payload)
	if token != "" {
		req.Header.Set(vaultTokenHeader, token)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var answer map[string]any
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

// login logs `user` in and returns the client token and the entity ID.
func (f *kvFixture) login(user string) (string, string) {
	f.t.Helper()
	jwt := f.issuer.Sign(f.issuer.Claims(user, f.issuer.ClientID, time.Hour))
	status, answer := f.call(http.MethodPost, "/v1/auth/jwt/login", "", map[string]string{"role": "example-role", "jwt": jwt})
	auth, _ := answer["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	entity, _ := auth["entity_id"].(string)
	if status != http.StatusOK || token == "" || entity == "" {
		f.t.Fatalf("login: status %d, answer %v", status, answer)
	}
	return token, entity
}

func write(cas int, data map[string]any) map[string]any {
	return map[string]any{"options": map[string]int{"cas": cas}, "data": data}
}

func TestKeychainStoresVersionsWithCheckAndSet(t *testing.T) {
	f := newKVFixture(t)
	token, entity := f.login("ada@example.test")
	again, sameEntity := f.login("ada@example.test")
	if sameEntity != entity || again == token {
		t.Fatalf("a second login: entity %q (want %q), token repeated: %v", sameEntity, entity, again == token)
	}
	path := "/v1/secret/data/shellsetu/" + entity + "/identities/one"

	if status, _ := f.call(http.MethodGet, path, token, nil); status != http.StatusNotFound {
		t.Errorf("reading what is not there: status %d", status)
	}
	if status, answer := f.call(http.MethodPost, path, token, write(0, map[string]any{"password": "first"})); status != http.StatusOK || answer["data"].(map[string]any)["version"] != float64(1) {
		t.Fatalf("create: status %d, answer %v", status, answer)
	}
	// cas 0 means "only if it does not exist": the second writer is told, nothing is overwritten.
	if status, answer := f.call(http.MethodPost, path, token, write(0, map[string]any{"password": "second"})); status != http.StatusBadRequest {
		t.Errorf("create over an existing secret: status %d, answer %v", status, answer)
	}
	if status, _ := f.call(http.MethodPost, path, token, write(1, map[string]any{"password": "third"})); status != http.StatusOK {
		t.Errorf("update with the current version: status %d", status)
	}
	if status, _ := f.call(http.MethodPost, path, token, write(1, map[string]any{"password": "stale"})); status != http.StatusBadRequest {
		t.Errorf("update with a stale version: status %d", status)
	}
	status, answer := f.call(http.MethodGet, path, token, nil)
	data, _ := answer["data"].(map[string]any)
	if status != http.StatusOK || data["data"].(map[string]any)["password"] != "third" || data["metadata"].(map[string]any)["version"] != float64(2) {
		t.Errorf("read: status %d, answer %v", status, answer)
	}
	checkListsAndDeletes(t, f, token, entity, path)
}

// checkListsAndDeletes lists the folder that holds the secret at path, deletes the secret and sees it gone.
func checkListsAndDeletes(t *testing.T, f *kvFixture, token, entity, path string) {
	t.Helper()
	_, _ = f.call(http.MethodPost, "/v1/secret/data/shellsetu/"+entity+"/keys/k1", token, write(0, map[string]any{"privateKey": "x"}))
	status, answer := f.call(http.MethodGet, "/v1/secret/metadata/shellsetu/"+entity+"/?list=true", token, nil)
	if keys, _ := json.Marshal(answer["data"]); status != http.StatusOK || string(keys) != `{"keys":["identities/","keys/"]}` {
		t.Errorf("list of the folder: status %d, %s", status, keys)
	}
	status, answer = f.call(http.MethodGet, "/v1/secret/metadata/shellsetu/"+entity+"/identities?list=true", token, nil)
	if keys, _ := json.Marshal(answer["data"]); status != http.StatusOK || string(keys) != `{"keys":["one"]}` {
		t.Errorf("list of identities: status %d, %s", status, keys)
	}

	if status, _ := f.call(http.MethodDelete, "/v1/secret/metadata/shellsetu/"+entity+"/identities/one", token, nil); status != http.StatusNoContent {
		t.Errorf("delete: status %d", status)
	}
	if status, _ := f.call(http.MethodGet, path, token, nil); status != http.StatusNotFound {
		t.Errorf("reading what was deleted: status %d", status)
	}
	if status, _ := f.call(http.MethodGet, "/v1/secret/metadata/shellsetu/"+entity+"/identities?list=true", token, nil); status != http.StatusNotFound {
		t.Errorf("listing an empty folder: status %d", status)
	}
	if paths := f.vault.KeychainPaths(); len(paths) != 1 || paths[0] != "shellsetu/"+entity+"/keys/k1" {
		t.Errorf("kept: %v", paths)
	}
}

func TestKeychainIsOnePersonsOwn(t *testing.T) {
	f := newKVFixture(t)
	ada, adaEntity := f.login("ada@example.test")
	grace, graceEntity := f.login("grace@example.test")
	if adaEntity == graceEntity {
		t.Fatal("two people share an entity")
	}
	adaPath := "/v1/secret/data/shellsetu/" + adaEntity + "/identities/one"
	_, _ = f.call(http.MethodPost, adaPath, ada, write(0, map[string]any{"password": "ada's"}))
	for name, attempt := range map[string]func() int{
		"read": func() int { s, _ := f.call(http.MethodGet, adaPath, grace, nil); return s },
		"write": func() int {
			s, _ := f.call(http.MethodPost, adaPath, grace, write(1, map[string]any{"password": "x"}))
			return s
		},
		"list": func() int {
			s, _ := f.call(http.MethodGet, "/v1/secret/metadata/shellsetu/"+adaEntity+"/identities?list=true", grace, nil)
			return s
		},
		"delete": func() int {
			s, _ := f.call(http.MethodDelete, "/v1/secret/metadata/shellsetu/"+adaEntity+"/identities/one", grace, nil)
			return s
		},
		"the prefix": func() int {
			s, _ := f.call(http.MethodGet, "/v1/secret/metadata/shellsetu/?list=true", grace, nil)
			return s
		},
		"no token": func() int { s, _ := f.call(http.MethodGet, adaPath, "", nil); return s },
		"dot dot": func() int {
			s, _ := f.call(http.MethodGet, "/v1/secret/data/shellsetu/"+graceEntity+"/%2e%2e/"+adaEntity+"/identities/one", grace, nil)
			return s
		},
		"another app": func() int {
			s, _ := f.call(http.MethodGet, "/v1/secret/data/other/"+graceEntity+"/x", grace, nil)
			return s
		},
	} {
		if status := attempt(); status != http.StatusForbidden && status != http.StatusNotFound && status != http.StatusMovedPermanently {
			t.Errorf("%s by someone else: status %d", name, status)
		}
	}
	if status, answer := f.call(http.MethodGet, adaPath, ada, nil); status != http.StatusOK || answer["data"].(map[string]any)["data"].(map[string]any)["password"] != "ada's" {
		t.Errorf("ada's secret after the attempts: status %d, %v", status, answer)
	}
}

func TestCapabilitiesSelfAndTheSwitch(t *testing.T) {
	f := newKVFixture(t)
	token, entity := f.login("ada@example.test")
	data := "secret/data/shellsetu/" + entity + "/index"
	metadata := "secret/metadata/shellsetu/" + entity + "/keys/x"
	foreign := "secret/data/shellsetu/someone-else/index"
	ask := func() map[string]any {
		status, answer := f.call(http.MethodPost, "/v1/sys/capabilities-self", token, map[string]any{"paths": []string{data, metadata, foreign}})
		if status != http.StatusOK {
			t.Fatalf("capabilities-self: status %d", status)
		}
		return answer["data"].(map[string]any)
	}
	text := func(value any) string { out, _ := json.Marshal(value); return string(out) }
	answer := ask()
	if text(answer[data]) != `["create","delete","read","update"]` || text(answer[metadata]) != `["delete","list","read"]` || text(answer[foreign]) != `["deny"]` {
		t.Errorf("capabilities: %v", answer)
	}
	// Without the policy the same questions are answered, with "deny": no error, just no.
	f.vault.SetKeychain(false)
	answer = ask()
	if text(answer[data]) != `["deny"]` || text(answer[metadata]) != `["deny"]` {
		t.Errorf("capabilities without the policy: %v", answer)
	}
	if status, _ := f.call(http.MethodGet, "/v1/"+data, token, nil); status != http.StatusForbidden {
		t.Errorf("a read without the policy: status %d", status)
	}
}

func TestRevokeSelfEndsTheToken(t *testing.T) {
	f := newKVFixture(t)
	token, entity := f.login("ada@example.test")
	if counts := f.vault.Counts(); counts.Tokens != 1 || counts.TokensNotUsedToSign != 1 || counts.Logins != 1 {
		t.Fatalf("after a login: %+v", counts)
	}
	if status, _ := f.call(http.MethodPost, "/v1/auth/token/revoke-self", token, nil); status != http.StatusNoContent {
		t.Fatalf("revoke-self: status %d", status)
	}
	if counts := f.vault.Counts(); counts.Tokens != 0 || counts.Revoked != 1 {
		t.Errorf("after revoking: %+v", counts)
	}
	if status, _ := f.call(http.MethodGet, "/v1/secret/data/shellsetu/"+entity+"/index", token, nil); status != http.StatusForbidden {
		t.Errorf("a revoked token still reads: status %d", status)
	}
	if status, _ := f.call(http.MethodPost, "/v1/auth/token/revoke-self", token, nil); status != http.StatusForbidden {
		t.Errorf("revoking twice: status %d", status)
	}
}

// The control endpoint gives the saved connections' documents, and never another document's data.
func TestTheSavedConnectionsAreReadable(t *testing.T) {
	f := newKVFixture(t)
	token, entity := f.login("ada@example.test")
	folder := "/v1/secret/data/shellsetu/" + entity + "/"
	_, _ = f.call(http.MethodPost, folder+"connections", token, write(0, map[string]any{"v": 1, "connections": []any{}}))
	_, _ = f.call(http.MethodPost, folder+"identities/one", token, write(0, map[string]any{"password": "hidden"}))
	response, err := http.Get(f.server.URL + "/_admin/keychain/connections")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var found map[string]json.RawMessage
	_ = json.NewDecoder(response.Body).Decode(&found)
	if len(found) != 1 || string(found["shellsetu/"+entity+"/connections"]) != `{"connections":[],"v":1}` {
		t.Errorf("found %v", found)
	}
}
