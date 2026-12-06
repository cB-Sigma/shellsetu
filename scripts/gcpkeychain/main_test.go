package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

const operatorToken = "ya29.operator-token-of-the-test"

// testDeployment is the -deployment every test run is given unless it names another.
const testDeployment = "prod"

type fakeSecret struct {
	secret   secret
	versions []version
	payloads []string
	policy   policy
	etag     int
}

// fakeGoogle answers the Secret Manager and Resource Manager requests the command makes, the way Google does as far
// as the command relies on it: setIamPolicy refuses a stale etag, versions are numbered from 1.
type fakeGoogle struct {
	mu     sync.Mutex
	t      *testing.T
	parent string
	// secrets are those of parent; stores holds every parent's (global, and each location's), parent's among them.
	secrets map[string]*fakeSecret
	stores  map[string]map[string]*fakeSecret
	// roles are the custom roles there are, with their permissions.
	roles   map[string][]string
	project policy
	pEtag   int
	writes  []string
}

// fakeLocations are the regions the fake Secret Manager has.
var fakeLocations = []string{"europe-west3", "us-central1"}

// store is a parent's secrets.
func (f *fakeGoogle) store(parent string) map[string]*fakeSecret {
	if f.stores[parent] == nil {
		f.stores[parent] = map[string]*fakeSecret{}
	}
	return f.stores[parent]
}

// parentPattern splits a path into its parent (global or a location) and what follows /secrets.
var parentPattern = regexp.MustCompile(`^(projects/example-project(?:/locations/[a-z0-9-]+)?)/secrets(.*)$`)

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	fail := func(code int, status, message string) {
		answer(code, map[string]any{"error": map[string]any{"code": code, "status": status, "message": message}})
	}
	if req.Header.Get("Authorization") != "Bearer "+operatorToken {
		fail(http.StatusUnauthorized, "UNAUTHENTICATED", "no")
		return
	}
	var body map[string]json.RawMessage
	if req.Method != http.MethodGet {
		raw, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(raw, &body)
		// getIamPolicy of a project is a POST that changes nothing.
		if !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			f.writes = append(f.writes, req.Method+" "+req.URL.Path)
		}
	}
	path := strings.TrimPrefix(req.URL.Path, "/v1/")
	if strings.HasPrefix(path, "projects/example-project:") {
		f.projectIAM(answer, fail, strings.TrimPrefix(path, "projects/example-project:"), body)
		return
	}
	if f.other(answer, fail, path) {
		return
	}
	parts := parentPattern.FindStringSubmatch(path)
	if parts == nil {
		fail(http.StatusNotFound, "NOT_FOUND", "no such path "+path)
		return
	}
	parent, rest := parts[1], parts[2]
	if strings.Contains(rest, ":access") {
		f.t.Errorf("the command read a secret's value: %s", path)
	}
	if rest == "" {
		f.collection(answer, fail, req, parent, body)
		return
	}
	f.secretPath(answer, fail, req, f.store(parent), strings.TrimPrefix(rest, "/"), body)
}

// other answers the list of locations and the custom roles; false for any other path.
func (f *fakeGoogle) other(answer func(int, any), fail func(int, string, string), path string) bool {
	if path == "projects/example-project/locations" {
		var list []map[string]string
		for _, location := range fakeLocations {
			list = append(list, map[string]string{"locationId": location, "name": "projects/example-project/locations/" + location})
		}
		answer(http.StatusOK, map[string]any{"locations": list})
		return true
	}
	if !strings.Contains(path, "/roles/") {
		return false
	}
	permissions, ok := f.roles[path]
	if !ok {
		fail(http.StatusNotFound, "NOT_FOUND", "no role "+path)
		return true
	}
	answer(http.StatusOK, map[string]any{"name": path, "includedPermissions": permissions})
	return true
}

// collection answers the list of secrets (GET) and the creation of one (POST).
func (f *fakeGoogle) collection(answer func(int, any), fail func(int, string, string), req *http.Request, parent string, body map[string]json.RawMessage) {
	secrets := f.store(parent)
	if req.Method == http.MethodGet {
		if req.URL.Query().Get("filter") != "labels."+managedLabel+"="+managedValue {
			f.t.Errorf("filter = %q", req.URL.Query().Get("filter"))
		}
		var list []secret
		for _, s := range secrets {
			if s.secret.Labels[managedLabel] == managedValue {
				list = append(list, s.secret)
			}
		}
		answer(http.StatusOK, map[string]any{"secrets": list})
		return
	}
	id := req.URL.Query().Get("secretId")
	if _, ok := secrets[id]; ok {
		fail(http.StatusConflict, "ALREADY_EXISTS", "exists")
		return
	}
	var created secret
	raw, _ := json.Marshal(body)
	_ = json.Unmarshal(raw, &created)
	created.Name = parent + "/secrets/" + id
	if _, ok := body["replication"]; ok == strings.Contains(parent, "/locations/") {
		f.t.Errorf("replication sent = %v for parent %s", ok, parent)
	}
	secrets[id] = &fakeSecret{secret: created}
	answer(http.StatusOK, created)
}

func (f *fakeGoogle) secretPath(answer func(int, any), fail func(int, string, string), req *http.Request, secrets map[string]*fakeSecret, rest string, body map[string]json.RawMessage) {
	id, action, _ := strings.Cut(rest, ":")
	id, sub, _ := strings.Cut(id, "/versions")
	s, ok := secrets[id]
	if !ok {
		fail(http.StatusNotFound, "NOT_FOUND", "Secret not found")
		return
	}
	switch {
	case sub != "" && action == "destroy":
		for index := range s.versions {
			if s.versions[index].Name == s.secret.Name+"/versions"+sub {
				s.versions[index].State = "DESTROYED"
				answer(http.StatusOK, s.versions[index])
				return
			}
		}
		fail(http.StatusNotFound, "NOT_FOUND", "no version")
	case sub == "" && strings.HasSuffix(req.URL.Path, "/versions"):
		answer(http.StatusOK, map[string]any{"versions": s.versions})
	case action == "addVersion":
		var payload struct {
			Payload struct{ Data, DataCrc32c string } `json:"payload"`
		}
		raw, _ := json.Marshal(body)
		_ = json.Unmarshal(raw, &payload)
		data, _ := base64.StdEncoding.DecodeString(payload.Payload.Data)
		if payload.Payload.DataCrc32c == "" {
			f.t.Error("no checksum")
		}
		v := version{Name: fmt.Sprintf("%s/versions/%d", s.secret.Name, len(s.versions)+1), State: "ENABLED"}
		s.versions = append(s.versions, v)
		s.payloads = append(s.payloads, string(data))
		answer(http.StatusOK, v)
	case action == "getIamPolicy":
		p := s.policy
		p.Etag = fmt.Sprint(s.etag)
		answer(http.StatusOK, p)
	case action == "setIamPolicy":
		var wrapper struct{ Policy policy }
		raw, _ := json.Marshal(body)
		_ = json.Unmarshal(raw, &wrapper)
		if wrapper.Policy.Etag != fmt.Sprint(s.etag) {
			fail(http.StatusConflict, "ABORTED", "etag mismatch")
			return
		}
		s.etag++
		s.policy = wrapper.Policy
		s.policy.Etag = ""
		answer(http.StatusOK, s.policy)
	case req.Method == http.MethodDelete:
		delete(secrets, id)
		answer(http.StatusOK, map[string]any{})
	case req.Method == http.MethodGet && action == "" && sub == "":
		answer(http.StatusOK, s.secret)
	default:
		fail(http.StatusNotFound, "NOT_FOUND", "no such path")
	}
}

func (f *fakeGoogle) projectIAM(answer func(int, any), fail func(int, string, string), action string, body map[string]json.RawMessage) {
	switch action {
	case "getIamPolicy":
		p := f.project
		p.Etag = fmt.Sprint(f.pEtag)
		answer(http.StatusOK, p)
	case "setIamPolicy":
		var wrapper struct{ Policy policy }
		raw, _ := json.Marshal(body)
		_ = json.Unmarshal(raw, &wrapper)
		if wrapper.Policy.Etag != fmt.Sprint(f.pEtag) {
			fail(http.StatusConflict, "ABORTED", "etag mismatch")
			return
		}
		f.pEtag++
		f.project = wrapper.Policy
		answer(http.StatusOK, f.project)
	default:
		fail(http.StatusNotFound, "NOT_FOUND", "no")
	}
}

const (
	alice = "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ" // an Entra-style subject
	bob   = "4b1f0c2e-7d5a-4c3b-9f00-123456789abc"        // a Keycloak-style subject
	carol = "00u1abcdEFGH2ijk3l4"                         // an Okta-style subject
)

var adminBinding = binding{Role: "roles/secretmanager.admin", Members: []string{"group:secret-admins@example.org"}}

func newFake(t *testing.T, location string) (*fakeGoogle, func(people string, args ...string) (string, error)) {
	t.Helper()
	fake := &fakeGoogle{t: t, parent: "projects/example-project", stores: map[string]map[string]*fakeSecret{}, roles: map[string][]string{}}
	if location != "" {
		fake.parent += "/locations/" + location
	}
	fake.secrets = fake.store(fake.parent)
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	before, beforeCRM, beforeIAM := secretManagerEndpoint, resourceManagerEndpoint, iamEndpoint
	secretManagerEndpoint = func(string) string { return server.URL }
	resourceManagerEndpoint, iamEndpoint = server.URL, server.URL
	t.Cleanup(func() { secretManagerEndpoint, resourceManagerEndpoint, iamEndpoint = before, beforeCRM, beforeIAM })
	env := map[string]string{"GOOGLE_OAUTH_ACCESS_TOKEN": operatorToken, "KEYCHAIN_GCP_PROJECT": "example-project", "KEYCHAIN_GCP_WORKFORCE_POOL": "shellsetu-people", "KEYCHAIN_GCP_LOCATION": location}
	dir := t.TempDir()
	return fake, func(people string, args ...string) (string, error) {
		file := filepath.Join(dir, "people.txt")
		if err := os.WriteFile(file, []byte(people), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		// Every run names its deployment; a test's own -deployment comes later and wins.
		err := run(append([]string{"-deployment", testDeployment, "-people", file}, args...), func(key string) string { return env[key] }, &out)
		if strings.Contains(out.String(), operatorToken) || (err != nil && strings.Contains(err.Error(), operatorToken)) {
			t.Errorf("the token was printed: %s %v", out.String(), err)
		}
		return out.String(), err
	}
}

const twoPeople = "# who has a keychain\n" + alice + " alice@example.org\n" + bob + "\tBob@Example.org  # Keycloak\n"

func keychainBindings(p policy) map[string][]string {
	found := map[string][]string{}
	for _, b := range p.Bindings {
		if slices.Contains(defaultRoles, b.Role) {
			found[b.Role] = append(found[b.Role], b.Members...)
		}
	}
	return found
}

func TestWithoutApplyNothingIsChanged(t *testing.T) {
	fake, command := newFake(t, "")
	out, err := command(twoPeople)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(fake.writes) != 0 {
		t.Errorf("a dry run wrote %v", fake.writes)
	}
	for _, want := range []string{
		"new    alice@example.org", "new    bob@example.org", "2 change(s), 0 of them taking access away",
		SecretID(DefaultSecretPrefix, alice), Member("shellsetu-people", alice),
		"Nothing was changed. Run again with -apply",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan does not say %q:\n%s", want, out)
		}
	}
}

func TestApplyCreatesEachPersonsSecretAndBindingThenFindsNothingToDo(t *testing.T) {
	fake, command := newFake(t, "")
	if out, err := command(twoPeople, "-apply"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, subject := range []string{alice, bob} {
		s := fake.secrets[SecretID(DefaultSecretPrefix, subject)]
		if s == nil {
			t.Fatalf("no secret for %s", subject)
		}
		if s.secret.Annotations[annotationSubject] != subject || s.secret.Labels[managedLabel] != managedValue {
			t.Errorf("secret = %+v", s.secret)
		}
		if !reflect.DeepEqual(s.payloads, []string{emptyKeychain}) {
			t.Errorf("versions = %v", s.payloads)
		}
		want := map[string][]string{}
		for _, role := range defaultRoles {
			want[role] = []string{Member("shellsetu-people", subject)}
		}
		if got := keychainBindings(s.policy); !reflect.DeepEqual(got, want) {
			t.Errorf("bindings = %v, want %v", got, want)
		}
	}
	fake.writes = nil
	out, err := command(twoPeople, "-apply")
	if err != nil || len(fake.writes) != 0 || !strings.Contains(out, "Nothing to do") {
		t.Errorf("second run: err %v, wrote %v\n%s", err, fake.writes, out)
	}
}

func TestADepartedPersonLosesTheBindingButNotTheData(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply"); err != nil {
		t.Fatal(err)
	}
	bobs := fake.secrets[SecretID(DefaultSecretPrefix, bob)]
	bobs.policy.Bindings = append(bobs.policy.Bindings, adminBinding)
	out, err := command(alice+" alice@example.org\n", "-apply")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "gone   bob@example.org") || !strings.Contains(out, "1 of them taking access away") {
		t.Errorf("plan:\n%s", out)
	}
	if got := keychainBindings(bobs.policy); len(got) != 0 {
		t.Errorf("bob still has %v", got)
	}
	if !slices.ContainsFunc(bobs.policy.Bindings, func(b binding) bool { return reflect.DeepEqual(b, adminBinding) }) {
		t.Errorf("the other binding was dropped: %v", bobs.policy.Bindings)
	}
	if fake.secrets[SecretID(DefaultSecretPrefix, bob)] == nil {
		t.Error("the secret was deleted without -delete-departed")
	}
	// With -delete-departed the secret goes.
	if out, err := command(alice+" alice@example.org\n", "-apply", "-delete-departed"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if fake.secrets[SecretID(DefaultSecretPrefix, bob)] != nil {
		t.Error("the secret is still there")
	}
}

func TestDriftIsPutRight(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply"); err != nil {
		t.Fatal(err)
	}
	alices := fake.secrets[SecretID(DefaultSecretPrefix, alice)]
	// Someone added Carol to Alice's secret by hand.
	alices.policy.Bindings[0].Members = append(alices.policy.Bindings[0].Members, Member("shellsetu-people", carol))
	out, err := command(twoPeople, "-apply")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "drift  alice@example.org") || !strings.Contains(out, "remove: "+defaultRoles[0]+" "+Member("shellsetu-people", carol)) {
		t.Errorf("plan:\n%s", out)
	}
	for _, b := range alices.policy.Bindings {
		if slices.Contains(b.Members, Member("shellsetu-people", carol)) {
			t.Errorf("carol is still bound: %v", b)
		}
	}
}

func TestTooManyRemovalsAreRefused(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople+carol+" carol@example.org\n", "-apply"); err != nil {
		t.Fatal(err)
	}
	fake.writes = nil
	_, err := command(alice+" alice@example.org\n", "-apply", "-max-removals", "1")
	if err == nil || !strings.Contains(err.Error(), "more than -max-removals 1") || len(fake.writes) != 0 {
		t.Errorf("err %v, wrote %v", err, fake.writes)
	}
}

func TestAnUnmanagedSecretOfThatNameIsNeverTakenOver(t *testing.T) {
	fake, command := newFake(t, "")
	id := SecretID(DefaultSecretPrefix, alice)
	fake.secrets[id] = &fakeSecret{secret: secret{Name: fake.parent + "/secrets/" + id}}
	_, err := command(twoPeople, "-apply")
	if err == nil || !strings.Contains(err.Error(), "was not made by this command") || len(fake.writes) != 0 {
		t.Errorf("err %v, wrote %v", err, fake.writes)
	}
}

func TestPruneKeepsTheNewestVersions(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(alice+" alice@example.org\n", "-apply"); err != nil {
		t.Fatal(err)
	}
	s := fake.secrets[SecretID(DefaultSecretPrefix, alice)]
	for range 4 {
		s.versions = append(s.versions, version{Name: fmt.Sprintf("%s/versions/%d", s.secret.Name, len(s.versions)+1), State: "ENABLED"})
	}
	s.versions[1].State = "DISABLED"
	out, err := command(alice+" alice@example.org\n", "-apply", "-prune", "2")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var states []string
	for _, v := range s.versions {
		states = append(states, v.State)
	}
	if want := []string{"DESTROYED", "DESTROYED", "DESTROYED", "ENABLED", "ENABLED"}; !reflect.DeepEqual(states, want) {
		t.Errorf("states = %v, want %v\n%s", states, want, out)
	}
}

func TestRegionalSecretsUseTheLocationAndNoReplication(t *testing.T) {
	fake, command := newFake(t, "europe-west3")
	if out, err := command(alice+" alice@example.org\n", "-apply"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if fake.secrets[SecretID(DefaultSecretPrefix, alice)] == nil {
		t.Error("no regional secret")
	}
}

func TestTheUsageGrantIsAddedOnce(t *testing.T) {
	fake, command := newFake(t, "")
	fake.project.Bindings = []binding{{Role: "roles/owner", Members: []string{"user:owner@example.org"}}}
	if out, err := command(alice+" alice@example.org\n", "-apply", "-grant-usage"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !slices.ContainsFunc(fake.project.Bindings, func(b binding) bool {
		return b.Role == usageRole && slices.Contains(b.Members, poolMembers("shellsetu-people"))
	}) || len(fake.project.Bindings) != 2 {
		t.Errorf("project bindings = %v", fake.project.Bindings)
	}
	fake.writes = nil
	if out, err := command(alice+" alice@example.org\n", "-apply", "-grant-usage"); err != nil || len(fake.writes) != 0 {
		t.Errorf("second run: err %v wrote %v\n%s", err, fake.writes, out)
	}
}

func TestWhatIsRefused(t *testing.T) {
	_, command := newFake(t, "")
	for name, c := range map[string]struct {
		people string
		args   []string
		want   string
	}{
		"an empty list":          {"# nobody\n", nil, "the list names nobody"},
		"a slash in sub":         {"a/b alice@example.org\n", nil, "the subject may hold only"},
		"a star in sub":          {"a* alice@example.org\n", nil, "the subject may hold only"},
		"a percent in sub":       {"a%2Fb alice@example.org\n", nil, "the subject may hold only"},
		"too long a sub":         {strings.Repeat("a", 128) + " alice@example.org\n", nil, "at most 127"},
		"no address":             {alice + "\n", nil, "found 1 fields"},
		"a repeated subject":     {alice + " a@example.org\n" + alice + " b@example.org\n", nil, "already on line 1"},
		"a repeated address":     {alice + " a@example.org\n" + bob + " A@example.org\n", nil, "a@example.org is already on line 1"},
		"a bad prefix":           {twoPeople, []string{"-secret-prefix", "kc/"}, "the secret prefix"},
		"a bad pool":             {twoPeople, []string{"-pool", "gcp-people"}, "the workforce pool"},
		"a bad location":         {twoPeople, []string{"-location", "europe west"}, "the location"},
		"a bad role":             {twoPeople, []string{"-roles", "owner"}, "is not a keychain role"},
		"the owner role":         {twoPeople, []string{"-roles", "roles/owner"}, "is not a keychain role"},
		"the admin role":         {twoPeople, []string{"-roles", "roles/secretmanager.admin"}, "is not a keychain role"},
		"a bad quota project":    {twoPeople, []string{"-quota-project", "Not A Project"}, "is not a project ID or number"},
		"prune of one":           {twoPeople, []string{"-prune", "1"}, "at least the 2 newest"},
		"another project's role": {twoPeople, []string{"-roles", "projects/other-project/roles/keychain"}, "is not a keychain role"},
		"no deployment":          {twoPeople, []string{"-deployment", ""}, "-deployment is not set"},
		"a bad deployment":       {twoPeople, []string{"-deployment", "Prod"}, "is not a label value"},
		"a stray argument":       {twoPeople, []string{"apply"}, `unexpected argument "apply"`},
	} {
		if _, err := command(c.people, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to say %q", name, err, c.want)
		}
	}
	if err := run([]string{"-project", "example-project", "-pool", "shellsetu-people", "-people", "x"}, func(string) string { return "" }, io.Discard); err == nil || !strings.Contains(err.Error(), "GOOGLE_OAUTH_ACCESS_TOKEN is not set") {
		t.Errorf("no token: err = %v", err)
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the token was taken to another address")
	}))
	defer elsewhere.Close()
	moved := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer moved.Close()
	before := secretManagerEndpoint
	secretManagerEndpoint = func(string) string { return moved.URL }
	defer func() { secretManagerEndpoint = before }()
	file := filepath.Join(t.TempDir(), "people.txt")
	_ = os.WriteFile(file, []byte(twoPeople), 0o600)
	env := map[string]string{"GOOGLE_OAUTH_ACCESS_TOKEN": operatorToken, "KEYCHAIN_GCP_PROJECT": "example-project", "KEYCHAIN_GCP_WORKFORCE_POOL": "shellsetu-people"}
	err := run([]string{"-deployment", testDeployment, "-people", file}, func(key string) string { return env[key] }, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("err = %v", err)
	}
}

// The page computes the same secret ID (WebCrypto SHA-256 of the subject); this vector is shared with its test.
func TestTheSecretIDIsAHashOfTheSubject(t *testing.T) {
	if got, want := SecretID("shellsetu-kc-", "abc"), "shellsetu-kc-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; got != want {
		t.Errorf("SecretID = %s, want %s", got, want)
	}
	if len(SecretID(strings.Repeat("a", 64), alice)) > 255 {
		t.Error("a secret ID can be longer than 255")
	}
}

// TestChangedRolesLeaveNothingBehind: after -roles changes, and for a person who left, no grant to a principal of the
// pool is left on a managed secret but the person's own -roles; administrators' bindings stay.
func TestChangedRolesLeaveNothingBehind(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply"); err != nil {
		t.Fatal(err)
	}
	alices, bobs := fake.secrets[SecretID(DefaultSecretPrefix, alice)], fake.secrets[SecretID(DefaultSecretPrefix, bob)]
	byHand := binding{Role: "roles/secretmanager.viewer", Members: []string{Member("shellsetu-people", alice)}}
	alices.policy.Bindings = append(alices.policy.Bindings, byHand)
	bobs.policy.Bindings = append(bobs.policy.Bindings, adminBinding)
	roles := "roles/secretmanager.secretAccessor,roles/secretmanager.secretVersionManager"
	out, err := command(alice+" alice@example.org\n", "-apply", "-roles", roles)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := []binding{
		{Role: "roles/secretmanager.secretAccessor", Members: []string{Member("shellsetu-people", alice)}},
		{Role: "roles/secretmanager.secretVersionManager", Members: []string{Member("shellsetu-people", alice)}},
	}
	if !reflect.DeepEqual(alices.policy.Bindings, want) {
		t.Errorf("alice's bindings = %v, want %v", alices.policy.Bindings, want)
	}
	if !reflect.DeepEqual(bobs.policy.Bindings, []binding{adminBinding}) {
		t.Errorf("bob's bindings = %v, want only the administrators'", bobs.policy.Bindings)
	}
}

// TestAQuotaProjectNumberAndACustomRoleAreTaken: the relay takes the quota project as a number, and so does the
// command; a custom role of the project's is a keychain role.
func TestAQuotaProjectNumberAndACustomRoleAreTaken(t *testing.T) {
	fake, command := newFake(t, "")
	custom := "projects/example-project/roles/shellsetuKeychain"
	fake.roles[custom] = customRolePermissions
	if out, err := command(twoPeople, "-apply", "-quota-project", "123456789012", "-roles", custom); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := fake.secrets[SecretID(DefaultSecretPrefix, alice)].policy.Bindings
	if want := []binding{{Role: custom, Members: []string{Member("shellsetu-people", alice)}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("bindings = %v, want %v", got, want)
	}
}

// poolGrants is every grant on a policy to a principal of the pool, conditional ones included.
func poolGrants(p policy) []string {
	var found []string
	for _, b := range p.Bindings {
		for _, m := range b.Members {
			if strings.Contains(m, "/workforcePools/shellsetu-people/") {
				found = append(found, b.Role+" "+m)
			}
		}
	}
	return found
}

func TestAChangedPrefixOrLocationLeavesNoGrantOnTheOldSecrets(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply"); err != nil {
		t.Fatal(err)
	}
	old := map[string]*fakeSecret{"alice": fake.secrets[SecretID(DefaultSecretPrefix, alice)], "bob": fake.secrets[SecretID(DefaultSecretPrefix, bob)]}
	// -delete-departed deletes only a departed person's secret under the current prefix and location.
	out, err := command(alice+" alice@example.org\n", "-apply", "-secret-prefix", "kc-", "-delete-departed")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for who, s := range old {
		if fake.secrets[s.secret.id()] != s {
			t.Errorf("%s's secret under the old prefix was deleted", who)
		}
		if grants := poolGrants(s.policy); len(grants) != 0 {
			t.Errorf("%s's secret under the old prefix still grants %v", who, grants)
		}
	}
	if !strings.Contains(out, "under another -secret-prefix or -location") {
		t.Errorf("the plan does not say why:\n%s", out)
	}
	moved := fake.secrets[SecretID("kc-", alice)]
	if out, err := command(alice+" alice@example.org\n", "-apply", "-secret-prefix", "kc-", "-location", "europe-west3"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if grants := poolGrants(moved.policy); len(grants) != 0 {
		t.Errorf("the global secret still grants %v after -location changed", grants)
	}
	regional := fake.store("projects/example-project/locations/europe-west3")[SecretID("kc-", alice)]
	if regional == nil || len(poolGrants(regional.policy)) != len(defaultRoles) {
		t.Errorf("alice has no regional keychain secret with her roles: %v", regional)
	}
}

func TestConditionalGrantsToThePoolAreRemoved(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply"); err != nil {
		t.Fatal(err)
	}
	alices := fake.secrets[SecretID(DefaultSecretPrefix, alice)]
	condition := json.RawMessage(`{"expression":"request.time < timestamp('2099-01-01T00:00:00Z')","title":"t"}`)
	alices.policy.Version = 3
	alices.policy.Bindings = append(alices.policy.Bindings,
		binding{Role: "roles/secretmanager.secretVersionManager", Members: []string{Member("shellsetu-people", bob)}, Condition: condition},
		binding{Role: "roles/secretmanager.viewer", Members: []string{Member("shellsetu-people", alice)}, Condition: condition})
	out, err := command(twoPeople, "-apply")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if grants := poolGrants(alices.policy); len(grants) != len(defaultRoles) {
		t.Errorf("alice's secret grants the pool %v, want only her own roles", grants)
	}
	if slices.ContainsFunc(alices.policy.Bindings, func(b binding) bool { return len(b.Condition) != 0 }) {
		t.Errorf("a conditional grant is left: %v", alices.policy.Bindings)
	}
	if !strings.Contains(out, Member("shellsetu-people", bob)+" (under a condition)") {
		t.Errorf("the plan does not name the conditional grant it removes:\n%s", out)
	}
}

func TestACustomRoleHoldingMoreIsRefused(t *testing.T) {
	fake, command := newFake(t, "")
	custom := "projects/example-project/roles/everythingOnSecrets"
	fake.roles[custom] = []string{"secretmanager.versions.access", "secretmanager.versions.add", "secretmanager.secrets.setIamPolicy"}
	if _, err := command(twoPeople, "-roles", custom); err == nil || !strings.Contains(err.Error(), "holds secretmanager.secrets.setIamPolicy") {
		t.Errorf("err = %v", err)
	}
	if _, err := command(twoPeople, "-roles", "organizations/123/roles/gone"); err == nil || !strings.Contains(err.Error(), "no role") {
		t.Errorf("a role that is not there: err = %v", err)
	}
	if len(fake.writes) != 0 {
		t.Errorf("wrote %v", fake.writes)
	}
}

func TestAnotherDeploymentInTheProjectIsLeftAlone(t *testing.T) {
	fake, command := newFake(t, "")
	// The same pool: only -deployment tells the two apart.
	if _, err := command(twoPeople, "-apply", "-secret-prefix", "staging-", "-deployment", "staging"); err != nil {
		t.Fatal(err)
	}
	staging := fake.secrets[SecretID("staging-", alice)]
	if got := staging.secret.Labels[deploymentLabel]; got != "staging" {
		t.Fatalf("the secret is labelled %s=%q, want staging", deploymentLabel, got)
	}
	before := len(keychainBindings(staging.policy))
	if out, err := command(alice+" alice@example.org\n", "-apply"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if after := keychainBindings(staging.policy); len(after) < before {
		t.Errorf("the production run took staging's grants: %d roles before, %v after", before, after)
	}
}

func TestALongerPrefixIsAnotherPrefix(t *testing.T) {
	fake, command := newFake(t, "")
	stagingPrefix := DefaultSecretPrefix + "staging-"
	if _, err := command(twoPeople, "-apply", "-secret-prefix", stagingPrefix, "-deployment", "staging"); err != nil {
		t.Fatal(err)
	}
	id := SecretID(stagingPrefix, bob)
	out, err := command(alice+" alice@example.org\n", "-apply", "-delete-departed")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if fake.secrets[id] == nil || len(keychainBindings(fake.secrets[id].policy)) == 0 {
		t.Errorf("the production run deleted or emptied staging's secret %s:\n%s", id, out)
	}
	// The same deployment under the longer prefix: it is another prefix, never one of this prefix's people.
	s := settings{prefix: DefaultSecretPrefix}
	if s.ownID(id) || !s.ownID(SecretID(DefaultSecretPrefix, bob)) || s.ownID(SecretID(DefaultSecretPrefix, bob)+"0") {
		t.Error("ownID does not take exactly the prefix and 64 hex digits")
	}
}

func TestASecretWithNoDeploymentStopsTheRun(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply"); err != nil {
		t.Fatal(err)
	}
	alices := fake.secrets[SecretID(DefaultSecretPrefix, alice)]
	delete(alices.secret.Labels, deploymentLabel)
	fake.writes = nil
	out, err := command(alice+" alice@example.org\n", "-apply")
	if err == nil || !strings.Contains(err.Error(), "no "+deploymentLabel+" label") || !strings.Contains(err.Error(), alices.secret.Name) {
		t.Errorf("err = %v\n%s", err, out)
	}
	if len(fake.writes) != 0 {
		t.Errorf("wrote %v", fake.writes)
	}
}

// TestALongerPrefixIsNeverDeletedAsThisOnes: one deployment that moved to a prefix starting with its old one; the
// secrets under the longer prefix are not this prefix's people, so -delete-departed never deletes them.
func TestALongerPrefixIsNeverDeletedAsThisOnes(t *testing.T) {
	fake, command := newFake(t, "")
	if _, err := command(twoPeople, "-apply", "-secret-prefix", DefaultSecretPrefix+"staging-"); err != nil {
		t.Fatal(err)
	}
	id := SecretID(DefaultSecretPrefix+"staging-", bob)
	out, err := command(alice+" alice@example.org\n", "-apply", "-delete-departed")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if fake.secrets[id] == nil || strings.Contains(out, "Delete the secret "+id) {
		t.Errorf("%s was deleted:\n%s", id, out)
	}
}

// TestASecretGrantingOthersIsNeverGiven: someone who may create secrets made a person's secret before the command
// did, with its labels and annotation, and kept a role on it; the person is not given it, and nothing is changed.
func TestASecretGrantingOthersIsNeverGiven(t *testing.T) {
	fake, command := newFake(t, "")
	id := SecretID(DefaultSecretPrefix, alice)
	squatter := "user:mallory@example.org"
	fake.secrets[id] = &fakeSecret{
		secret:   secret{Name: fake.parent + "/secrets/" + id, Labels: map[string]string{managedLabel: managedValue, deploymentLabel: testDeployment}, Annotations: map[string]string{annotationSubject: alice, annotationEmail: "alice@example.org"}},
		versions: []version{{Name: fake.parent + "/secrets/" + id + "/versions/1", State: "ENABLED"}},
		policy:   policy{Bindings: []binding{{Role: "roles/secretmanager.admin", Members: []string{squatter}}}},
	}
	fake.writes = nil
	out, err := command(alice+" alice@example.org\n", "-apply")
	if err == nil || !strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), "roles/secretmanager.admin "+squatter) {
		t.Errorf("err = %v\n%s", err, out)
	}
	if len(fake.writes) != 0 || len(poolGrants(fake.secrets[id].policy)) != 0 {
		t.Errorf("wrote %v; grants %v", fake.writes, fake.secrets[id].policy)
	}
}

// TestANewSecretGrantingOthersIsNeverGiven: between the command making a person's secret and granting it, someone
// granted themselves a role on it; the person is not given it.
func TestANewSecretGrantingOthersIsNeverGiven(t *testing.T) {
	fake, command := newFake(t, "")
	id := SecretID(DefaultSecretPrefix, alice)
	squatter := "user:mallory@example.org"
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, id+":getIamPolicy") {
			fake.mu.Lock()
			if s := fake.secrets[id]; s != nil && len(s.policy.Bindings) == 0 {
				s.policy.Bindings = []binding{{Role: "roles/secretmanager.admin", Members: []string{squatter}}}
				s.etag++
			}
			fake.mu.Unlock()
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	secretManagerEndpoint = func(string) string { return front.URL }
	out, err := command(alice+" alice@example.org\n", "-apply")
	if err == nil || !strings.Contains(err.Error(), "roles/secretmanager.admin "+squatter) {
		t.Errorf("err = %v\n%s", err, out)
	}
	if grants := poolGrants(fake.secrets[id].policy); len(grants) != 0 {
		t.Errorf("alice was given a secret %s also holds: %v", squatter, grants)
	}
}
