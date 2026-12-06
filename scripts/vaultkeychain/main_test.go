package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const operatorToken = "hvs.operator-token-of-the-test"

// fakeVault answers the few system paths the command uses, the way Vault does: a role that is written is replaced
// whole, so a field the command leaves out is gone.
type fakeVault struct {
	mu       sync.Mutex
	mounts   map[string]map[string]any
	policies map[string]string
	roles    map[string]map[string]any
	// writes are the paths written, in order.
	writes []string
	// mangle, when set, changes a role as it is stored, like a Vault that reads a field back differently.
	mangle func(role map[string]any)
	// namespaces are the X-Vault-Namespace headers seen.
	namespaces []string
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	if req.Header.Get("X-Vault-Token") != operatorToken {
		answer(http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	f.namespaces = append(f.namespaces, req.Header.Get("X-Vault-Namespace"))
	path := strings.TrimPrefix(req.URL.Path, "/v1/")
	var body map[string]any
	if req.Method != http.MethodGet {
		raw, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(raw, &body)
		f.writes = append(f.writes, path)
	}
	switch {
	case strings.HasPrefix(path, "sys/mounts/"):
		f.mount(answer, req.Method, strings.TrimPrefix(path, "sys/mounts/"), body)
	case strings.HasPrefix(path, "sys/policies/acl/"):
		f.policy(answer, req.Method, strings.TrimPrefix(path, "sys/policies/acl/"), body)
	case strings.HasPrefix(path, "auth/jwt/role/"):
		f.role(answer, req.Method, strings.TrimPrefix(path, "auth/jwt/role/"), body)
	default:
		answer(http.StatusNotFound, map[string]any{"errors": []string{}})
	}
}

type answerFunc func(status int, body any)

func (f *fakeVault) mount(answer answerFunc, method, name string, body map[string]any) {
	have, ok := f.mounts[name]
	switch {
	case method == http.MethodGet && ok:
		answer(http.StatusOK, map[string]any{"data": have, "type": have["type"], "options": have["options"]})
	case method == http.MethodGet:
		answer(http.StatusBadRequest, map[string]any{"errors": []string{"No secret engine mount at " + name + "/"}})
	case ok:
		answer(http.StatusBadRequest, map[string]any{"errors": []string{"path is already in use at " + name + "/"}})
	default:
		f.mounts[name] = body
		answer(http.StatusNoContent, nil)
	}
}

func (f *fakeVault) policy(answer answerFunc, method, name string, body map[string]any) {
	have, ok := f.policies[name]
	switch {
	case method == http.MethodGet && ok:
		answer(http.StatusOK, map[string]any{"data": map[string]any{"name": name, "policy": have}})
	case method == http.MethodGet:
		answer(http.StatusNotFound, map[string]any{"errors": []string{}})
	default:
		f.policies[name], _ = body["policy"].(string)
		answer(http.StatusNoContent, nil)
	}
}

func (f *fakeVault) role(answer answerFunc, method, name string, body map[string]any) {
	have, ok := f.roles[name]
	switch {
	case method == http.MethodGet && ok:
		answer(http.StatusOK, map[string]any{"data": have})
	case method == http.MethodGet:
		answer(http.StatusNotFound, map[string]any{"errors": []string{}})
	default:
		if f.mangle != nil {
			f.mangle(body)
		}
		f.roles[name] = body
		answer(http.StatusNoContent, nil)
	}
}

// exampleRole is a JWT role with the kinds of field a real one has: lists, maps, numbers, booleans and empty values.
func exampleRole() map[string]any {
	return map[string]any{
		"role_type": "jwt", "user_claim": "preferred_username", "user_claim_json_pointer": false,
		"bound_audiences": []any{"example-client-id"}, "bound_subject": "", "bound_claims_type": "string",
		"bound_claims":   map[string]any{"groups": []any{"example-admins", "example-operators"}},
		"claim_mappings": map[string]any{"name": "display_name"},
		"groups_claim":   "", "clock_skew_leeway": float64(60), "expiration_leeway": float64(150), "not_before_leeway": float64(150),
		"token_ttl": float64(900), "token_max_ttl": float64(3600), "token_period": float64(0), "token_explicit_max_ttl": float64(0),
		"token_no_default_policy": false, "token_num_uses": float64(0), "token_type": "default",
		"token_bound_cidrs": []any{}, "token_policies": []any{"ssh-example"},
		"allowed_redirect_uris": nil, "oidc_scopes": nil, "verbose_oidc_logging": false, "max_age": float64(0),
	}
}

func newFake(t *testing.T) (*fakeVault, func(args ...string) (string, error)) {
	t.Helper()
	fake := &fakeVault{
		mounts:   map[string]map[string]any{"secret": {"type": "kv", "options": map[string]any{"version": "2"}}, "old": {"type": "kv", "options": map[string]any{"version": "1"}}, "pki": {"type": "pki"}},
		policies: map[string]string{},
		roles:    map[string]map[string]any{"example-role": exampleRole()},
	}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	env := map[string]string{"VAULT_ADDR": server.URL, "VAULT_TOKEN": operatorToken, "VAULT_JWT_ROLE": "example-role"}
	return fake, func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(args, func(key string) string { return env[key] }, &out)
		if strings.Contains(out.String(), operatorToken) || (err != nil && strings.Contains(err.Error(), operatorToken)) {
			t.Errorf("the token was printed: %s %v", out.String(), err)
		}
		return out.String(), err
	}
}

func TestWithoutApplyNothingIsChanged(t *testing.T) {
	fake, command := newFake(t)
	out, err := command()
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.writes) != 0 {
		t.Errorf("a dry run wrote %v", fake.writes)
	}
	for _, want := range []string{
		"mount  secret/ is KV version 2: nothing to do",
		"2 change(s)",
		`path "secret/data/shellsetu/{{identity.entity.id}}/*"`,
		`path "secret/metadata/shellsetu/{{identity.entity.id}}/*"`,
		"token_policies: [ssh-example] -> [ssh-example, shellsetu-keychain]",
		"bound_claims",
		"Nothing was changed. Run again with -apply",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}
}

func TestApplyWritesThePolicyAndExtendsTheRoleWithoutDroppingAField(t *testing.T) {
	fake, command := newFake(t)
	out, err := command("-apply")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := []string{"sys/policies/acl/shellsetu-keychain", "auth/jwt/role/example-role"}; !reflect.DeepEqual(fake.writes, want) {
		t.Errorf("wrote %v, want %v", fake.writes, want)
	}
	if fake.policies["shellsetu-keychain"] != policyText("secret", "shellsetu") {
		t.Errorf("policy = %q", fake.policies["shellsetu-keychain"])
	}
	want := exampleRole()
	want["token_policies"] = []any{"ssh-example", "shellsetu-keychain"}
	if got := fake.roles["example-role"]; !reflect.DeepEqual(got, want) {
		for name := range want {
			if !reflect.DeepEqual(got[name], want[name]) {
				t.Errorf("role field %s = %#v, want %#v", name, got[name], want[name])
			}
		}
		t.Errorf("the role has %d fields, want %d", len(got), len(want))
	}

	// A second run finds everything in place and writes nothing.
	fake.writes = nil
	out, err = command("-apply")
	if err != nil || len(fake.writes) != 0 || !strings.Contains(out, "Nothing to do") {
		t.Errorf("second run: err %v, wrote %v\n%s", err, fake.writes, out)
	}
}

func TestARoleWithTheOlderPoliciesFieldKeepsBothListsTheSame(t *testing.T) {
	fake, command := newFake(t)
	fake.roles["example-role"]["policies"] = []any{"ssh-example"}
	if out, err := command("-apply"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	role := fake.roles["example-role"]
	want := []any{"ssh-example", "shellsetu-keychain"}
	if !reflect.DeepEqual(role["token_policies"], want) || !reflect.DeepEqual(role["policies"], want) {
		t.Errorf("token_policies = %v, policies = %v", role["token_policies"], role["policies"])
	}
}

func TestARoleThatDoesNotComeBackTheSameIsRestored(t *testing.T) {
	fake, command := newFake(t)
	first := true
	fake.mangle = func(role map[string]any) {
		// The first write loses a field; the restoring write is stored as sent.
		if first {
			delete(role, "bound_claims")
		}
		first = false
	}
	out, err := command("-apply")
	if err == nil || !strings.Contains(err.Error(), "bound_claims") || !strings.Contains(err.Error(), "written back as it was") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !reflect.DeepEqual(fake.roles["example-role"], exampleRole()) {
		t.Errorf("the role was not restored: %v", fake.roles["example-role"])
	}
}

// TestARoleMadeWithTheVaultCLIIsExtendedOnTheFirstApply: Vault reads a role created with its CLI back with null for
// allowed_redirect_uris and oidc_scopes, and with [] once the role has been written with those nulls. That is no
// change: the first -apply succeeds and nothing is written back.
func TestARoleMadeWithTheVaultCLIIsExtendedOnTheFirstApply(t *testing.T) {
	fake, command := newFake(t)
	fake.mangle = emptyListsForNull("allowed_redirect_uris", "oidc_scopes")
	delete(fake.roles["example-role"], "oidc_scopes")
	if out, err := command("-apply"); err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if want := []string{"sys/policies/acl/shellsetu-keychain", "auth/jwt/role/example-role"}; !reflect.DeepEqual(fake.writes, want) {
		t.Errorf("writes %v; want %v (no restoring write)", fake.writes, want)
	}
	role := fake.roles["example-role"]
	if !reflect.DeepEqual(role["token_policies"], []any{"ssh-example", "shellsetu-keychain"}) || !reflect.DeepEqual(role["allowed_redirect_uris"], []any{}) {
		t.Errorf("the role: %v", role)
	}
}

// TestAnEmptyListIsNotARealDifferenceButAValueIs: null, missing and [] are equal; anything else that changed is not.
func TestAnEmptyListIsNotARealDifferenceButAValueIs(t *testing.T) {
	before := map[string]any{"a": nil, "b": []any{}, "d": []any{"x"}, "e": "", "f": map[string]any{}}
	after := map[string]any{"a": []any{}, "c": nil, "d": []any{}, "e": nil, "f": nil}
	if got, want := differing(before, after), []string{"d", "e", "f"}; !reflect.DeepEqual(got, want) {
		t.Errorf("differing = %v; want %v", got, want)
	}
}

// emptyListsForNull stores each of fields that is null in a write as [], as Vault does for a JWT role's lists.
func emptyListsForNull(fields ...string) func(role map[string]any) {
	return func(role map[string]any) {
		for _, name := range fields {
			if value, ok := role[name]; !ok || value == nil {
				role[name] = []any{}
			}
		}
	}
}

func TestTheMountIsNeverChanged(t *testing.T) {
	fake, command := newFake(t)
	for mount, want := range map[string]string{"old": `is "kv" version "1", not KV version 2`, "pki": `is "pki" version ""`} {
		_, err := command("-apply", "-create-mount", "-keychain-mount", mount)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "never changes an existing mount") {
			t.Errorf("%s: err = %v", mount, err)
		}
	}
	if len(fake.writes) != 0 {
		t.Errorf("wrote %v", fake.writes)
	}
}

func TestAMissingMountIsCreatedOnlyWhenAsked(t *testing.T) {
	fake, command := newFake(t)
	if _, err := command("-apply", "-keychain-mount", "people"); err == nil || !strings.Contains(err.Error(), "-create-mount") {
		t.Errorf("err = %v", err)
	}
	if len(fake.writes) != 0 {
		t.Errorf("wrote %v", fake.writes)
	}
	out, err := command("-apply", "-create-mount", "-keychain-mount", "people", "-keychain-prefix", "apps/shellsetu", "-policy", "people-keychain")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := fake.mounts["people"]; got["type"] != "kv" || !reflect.DeepEqual(got["options"], map[string]any{"version": "2"}) {
		t.Errorf("mount = %v", got)
	}
	if !strings.Contains(fake.policies["people-keychain"], `path "people/data/apps/shellsetu/{{identity.entity.id}}/*"`) {
		t.Errorf("policy = %q", fake.policies["people-keychain"])
	}
}

func TestAPolicyWithOtherContentIsShownBeforeItIsReplaced(t *testing.T) {
	fake, command := newFake(t)
	fake.policies["shellsetu-keychain"] = `path "secret/*" { capabilities = ["read"] }`
	out, err := command()
	if err != nil || !strings.Contains(out, "Replace the policy shellsetu-keychain") || !strings.Contains(out, `path "secret/*" { capabilities = ["read"] }`) {
		t.Errorf("err %v\n%s", err, out)
	}
}

func TestWhatIsRefused(t *testing.T) {
	_, command := newFake(t)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"unknown role":     {[]string{"-jwt-role", "nobody"}, "there is no role at auth/jwt/role/nobody"},
		"a path as mount":  {[]string{"-keychain-mount", "../sys"}, "the keychain mount"},
		"a template":       {[]string{"-keychain-prefix", "shellsetu/{{identity.entity.name}}"}, "the keychain prefix"},
		"a policy path":    {[]string{"-policy", "a/b"}, "the policy name"},
		"a wrong token":    {[]string{"-token", "hvs.someone-else"}, "permission denied (403)"},
		"an http address":  {[]string{"-addr", "http://vault.example"}, "must be https"},
		"a stray argument": {[]string{"apply"}, `unexpected argument "apply"`},
	} {
		if _, err := command(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to say %q", name, err, c.want)
		}
	}
	for name, env := range map[string]map[string]string{
		"VAULT_ADDR is not set":     {"VAULT_TOKEN": "t", "VAULT_JWT_ROLE": "r"},
		"VAULT_TOKEN is not set":    {"VAULT_ADDR": "https://vault.example", "VAULT_JWT_ROLE": "r"},
		"VAULT_JWT_ROLE is not set": {"VAULT_ADDR": "https://vault.example", "VAULT_TOKEN": "t"},
	} {
		if err := run(nil, func(key string) string { return env[key] }, io.Discard); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestTheNamespaceIsSentWhenGiven(t *testing.T) {
	fake, command := newFake(t)
	if _, err := command("-namespace", "example-team"); err != nil {
		t.Fatal(err)
	}
	if len(fake.namespaces) == 0 || fake.namespaces[0] != "example-team" {
		t.Errorf("namespaces = %v", fake.namespaces)
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the token was taken to another address")
	}))
	defer elsewhere.Close()
	standby := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer standby.Close()
	env := map[string]string{"VAULT_ADDR": standby.URL, "VAULT_TOKEN": operatorToken, "VAULT_JWT_ROLE": "example-role"}
	err := run(nil, func(key string) string { return env[key] }, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("err = %v", err)
	}
}
