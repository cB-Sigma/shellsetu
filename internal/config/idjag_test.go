package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

const (
	testIDJAGResource = "https://ssh.example.com/mcp"
	testIDJAGSecret   = "a-client-secret-that-is-long-enough-1"
)

// idjagDocument is a good IDJAG_CONFIG for the relay https://ssh.example.com, as a map to change.
func idjagDocument(t *testing.T) map[string]any {
	t.Helper()
	registration := testRegistration(t)
	registration["id"], registration["issuer"], registration["policy"] = "corp", "https://idp.example.test", map[string]any{}
	delete(registration, "tenant")
	hash, err := secrethash.Hash(testIDJAGSecret)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"verifier":      map[string]any{"issuer": "https://ssh.example.com", "resources": []string{testIDJAGResource}},
		"registrations": []any{registration},
		"clients": []any{
			map[string]any{"client_id": "basic-app", "auth": ClientAuthSecretBasic, "secret_hash": hash},
			map[string]any{"client_id": "key-app", "auth": ClientAuthPrivateKeyJWT, "jwks_uri": "https://app.example.test/jwks.json"},
		},
		"links": []any{map[string]any{"registration": "corp", "sub": "u-ada", "user": "ada"}},
	}
}

// idjagEnv is WAG with the ID-JAG resource among WAG_RELAY_RESOURCES and IDJAG_CONFIG holding document, plus extra.
func idjagEnv(t *testing.T, document map[string]any, extra map[string]string) func(string) string {
	t.Helper()
	contents, _ := json.Marshal(document)
	settings := map[string]string{keyWAGRelayResources: testIDJAGResource, keyIDJAGConfig: writeWAGFile(t, "idjag.json", contents, 0o600)}
	for k, v := range extra {
		settings[k] = v
	}
	return wagEnv(t, settings)
}

// idjagWarning loads env and answers ID-JAG, WAG and the warnings joined.
func idjagWarning(env func(string) string) (*IDJAG, *WAG, string) {
	cfg, warnings := Load(env)
	return cfg.IDJAG, cfg.WAG, strings.Join(warnings, "\n")
}

func TestIDJAGIsReadBesideWAG(t *testing.T) {
	people, w, warnings := idjagWarning(idjagEnv(t, idjagDocument(t), nil))
	if people == nil || w == nil || warnings != "" {
		t.Fatalf("%+v %v %q", people, w, warnings)
	}
	if strings.Join(people.RegistrationNames, ",") != "corp" || len(people.Clients) != 2 || people.Links[0].User != "ada" ||
		strings.Join(people.Resources, ",") != testIDJAGResource || people.Certificates != nil {
		t.Errorf("%+v", people)
	}
	if people, _, warnings := idjagWarning(wagEnv(t, nil)); people != nil || warnings != "" {
		t.Errorf("unset: %+v %q", people, warnings)
	}
	if people, _, warnings := idjagWarning(wagEnv(t, map[string]string{keyIDJAGIssuerAudience: "x"})); people != nil || !strings.Contains(warnings, "they do nothing") {
		t.Errorf("IDJAG_* alone: %+v %q", people, warnings)
	}
}

func TestBadIDJAGSettingsTurnIDJAGOffButNotWAG(t *testing.T) {
	cases := map[string]struct {
		change func(map[string]any)
		want   string
	}{
		"another issuer": {func(d map[string]any) {
			d["verifier"] = map[string]any{"issuer": "https://other.example.com", "resources": []string{testIDJAGResource}}
		}, "whose issuer is not the relay's"},
		"a resource the relay does not take": {func(d map[string]any) {
			d["verifier"] = map[string]any{"issuer": "https://ssh.example.com", "resources": []string{"https://ssh.example.com/other"}}
		}, "WAG_RELAY_RESOURCES does not list"},
		"loopback on a real relay": {func(d map[string]any) {
			d["verifier"] = map[string]any{"issuer": "https://ssh.example.com", "resources": []string{testIDJAGResource}, "allow_loopback": true}
		}, "development only"},
		"an unknown member": {func(d map[string]any) { d["extra"] = true }, "is not one JSON object"},
		"single use off": {func(d map[string]any) {
			d["verifier"] = map[string]any{"issuer": "https://ssh.example.com", "resources": []string{testIDJAGResource}, "single_use": false}
		}, "turns single_use off"},
		"no links": {func(d map[string]any) { d["links"] = []any{} }, "at least one registration, client and link"},
		"a URL client": {func(d map[string]any) {
			d["clients"] = []any{map[string]any{"client_id": "https://app.example.test/client", "auth": ClientAuthPrivateKeyJWT, "jwks_uri": "https://app.example.test/jwks.json"}}
		}, "is a CIMD client"},
		"a plain secret": {func(d map[string]any) {
			d["clients"] = []any{map[string]any{"client_id": "basic-app", "auth": ClientAuthSecretBasic, "secret_hash": testIDJAGSecret}}
		}, "not an Argon2id PHC string"},
		"a hash over the bounds": {func(d map[string]any) {
			hash, _ := secrethash.Hash(testIDJAGSecret)
			d["clients"] = []any{map[string]any{"client_id": "basic-app", "auth": ClientAuthSecretBasic, "secret_hash": strings.Replace(hash, "m=19456", "m=1048576", 1)}}
		}, "not an Argon2id PHC string"},
		"two key sources": {func(d map[string]any) {
			d["clients"] = []any{map[string]any{"client_id": "key-app", "auth": ClientAuthPrivateKeyJWT, "jwks_uri": "https://app.example.test/jwks.json", "jwks": map[string]any{"keys": []any{}}}}
		}, "not exactly one of jwks"},
		"an http key set": {func(d map[string]any) {
			d["clients"] = []any{map[string]any{"client_id": "key-app", "auth": ClientAuthPrivateKeyJWT, "jwks_uri": "http://app.example.test/jwks.json"}}
		}, "not exactly one of jwks"},
		"client_secret_post": {func(d map[string]any) {
			d["clients"] = []any{map[string]any{"client_id": "post-app", "auth": "client_secret_post", "secret_hash": "x"}}
		}, "not private_key_jwt or client_secret_basic"},
		"two clients alike": {func(d map[string]any) {
			client := map[string]any{"client_id": "key-app", "auth": ClientAuthPrivateKeyJWT, "jwks_uri": "https://app.example.test/jwks.json"}
			d["clients"] = []any{client, client}
		}, `two clients "key-app"`},
		"cimd with none": {func(d map[string]any) {
			d["cimd"] = map[string]any{"issuer": "https://ssh.example.com", "auth_methods": []string{"none", "private_key_jwt"}}
		}, "a \"none\" client is never authenticated"},
		"a link to an agent": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "corp", "sub": "u-ada", "user": "wag:deploy"}}
		}, "no person's user name"},
		"a link to an unknown registration": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "other", "sub": "u-ada", "user": "ada"}}
		}, "which is not listed"},
		"email without trust": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "corp", "by_email": true, "email": "ada@example.com", "user": "ada"}}
		}, "without trust_email"},
		"email without by_email": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "corp", "email": "ada@example.com", "user": "ada"}}
		}, "names no sub, or an email without by_email"},
		"a tenant on a single-tenant registration": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "corp", "tenant": "t1", "sub": "u-ada", "user": "ada"}}
		}, "tenant that is not its registration's"},
		"a link to an agent's lookalike": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "corp", "sub": "u-ada", "user": "\uff57ag:deploy"}}
		}, "no person's user name"},
		"a link to a name with a format character": {func(d map[string]any) {
			d["links"] = []any{map[string]any{"registration": "corp", "sub": "u-ada", "user": "\u200bwag:deploy"}}
		}, "no person's user name"},
		"a multi-tenant link without a tenant": {func(d map[string]any) {
			registration := d["registrations"].([]any)[0].(map[string]any)
			registration["multi_tenant"], registration["tenant"] = true, "t-1"
		}, "without a tenant"},
		"a link twice": {func(d map[string]any) {
			link := map[string]any{"registration": "corp", "sub": "u-ada", "user": "ada"}
			d["links"] = []any{link, link}
		}, "twice"},
	}
	for name, c := range cases {
		document := idjagDocument(t)
		c.change(document)
		people, w, warnings := idjagWarning(idjagEnv(t, document, nil))
		if people != nil || w == nil || !strings.Contains(warnings, c.want) || !strings.Contains(warnings, "WAG is not affected") {
			t.Errorf("%s: %+v %v %q", name, people, w != nil, warnings)
		}
	}
}

func TestEmailLinksNeedTheRegistrationsTrust(t *testing.T) {
	document := idjagDocument(t)
	registration := document["registrations"].([]any)[0].(map[string]any)
	registration["trust_email"] = true
	document["links"] = []any{map[string]any{"registration": "corp", "by_email": true, "email": "Ada@Example.com", "user": "ada"}}
	if people, _, warnings := idjagWarning(idjagEnv(t, document, nil)); people == nil || warnings != "" || !people.Links[0].ByEmail {
		t.Errorf("%+v %q", people, warnings)
	}
}

func TestIDJAGNeedsWAG(t *testing.T) {
	contents, _ := json.Marshal(idjagDocument(t))
	env := cliEnv(map[string]string{keyIDJAGConfig: writeWAGFile(t, "idjag.json", contents, 0o600)})
	if people, _, warnings := idjagWarning(env); people != nil || !strings.Contains(warnings, "needs WAG on") {
		t.Errorf("%+v %q", people, warnings)
	}
}

func TestIDJAGConfigMustBeTheOwnersOnly(t *testing.T) {
	contents, _ := json.Marshal(idjagDocument(t))
	env := wagEnv(t, map[string]string{keyWAGRelayResources: testIDJAGResource, keyIDJAGConfig: writeWAGFile(t, "idjag.json", contents, 0o644)})
	if people, w, warnings := idjagWarning(env); people != nil || w == nil || warnings == "" {
		t.Errorf("a file others may read: %+v %q", people, warnings)
	}
}

func TestThePersonViaClientLoginAudienceIsItsOwn(t *testing.T) {
	vault := map[string]string{keyCertIssuer: IssuerVault, keyVaultAddr: "https://vault.example.com", keyVaultRole: "people", keyVaultSignPath: "ssh/sign/people",
		keyWAGIssuerAudience: "vault-agents", keyWAGVaultMount: "jwt-agents", keyWAGVaultRole: "agents", keyWAGVaultSignPath: "ssh-agents/sign/agents",
		keyIDJAGIssuerAudience: "vault-people-via-clients", keyIDJAGVaultMount: "jwt-clients", keyIDJAGVaultRole: "people", keyIDJAGVaultSignPath: "ssh-clients/sign/people"}
	people, _, warnings := idjagWarning(idjagEnv(t, idjagDocument(t), vault))
	if people == nil || people.Certificates == nil || people.Certificates.VaultMount != "jwt-clients" || warnings != "" {
		t.Fatalf("%+v %q", people, warnings)
	}
	for name, change := range map[string]struct{ key, value, want string }{
		"the agents' audience":  {keyIDJAGIssuerAudience, "vault-agents", "an audience other tokens have"},
		"a resource":            {keyIDJAGIssuerAudience, testIDJAGResource, "an audience other tokens have"},
		"the relay":             {keyIDJAGIssuerAudience, "https://ssh.example.com", "an audience other tokens have"},
		"the agents' mount":     {keyIDJAGVaultMount, "jwt-agents", "is WAG_VAULT_JWT_MOUNT"},
		"the agents' sign path": {keyIDJAGVaultSignPath, "ssh-agents/sign/agents", "is WAG_VAULT_SSH_SIGN_PATH"},
		"the people's mount":    {keyIDJAGVaultMount, "jwt", "is VAULT_JWT_MOUNT"},
	} {
		people, w, warnings := idjagWarning(idjagEnv(t, idjagDocument(t), withSetting(vault, change.key, change.value)))
		if people != nil || w == nil || !strings.Contains(warnings, change.want) {
			t.Errorf("%s: %+v %q", name, people, warnings)
		}
	}
}

func TestEmailLinksArePlainASCII(t *testing.T) {
	withEmails := func(emails ...string) map[string]any {
		document := idjagDocument(t)
		document["registrations"].([]any)[0].(map[string]any)["trust_email"] = true
		var links []any
		for i, email := range emails {
			links = append(links, map[string]any{"registration": "corp", "by_email": true, "email": email, "user": fmt.Sprintf("user-%d", i)})
		}
		document["links"] = links
		return document
	}
	for name, email := range map[string]string{"the Kelvin sign": "\u212Aate@example.com", "the long s": "\u017Fam@example.com"} {
		if people, _, warnings := idjagWarning(idjagEnv(t, withEmails(email), nil)); people != nil || !strings.Contains(warnings, "not plain ASCII") {
			t.Errorf("%s: %+v %q", name, people, warnings)
		}
	}
	if people, _, warnings := idjagWarning(idjagEnv(t, withEmails("Kate@Example.com", "kate@example.COM"), nil)); people != nil || !strings.Contains(warnings, "twice") {
		t.Errorf("one address twice in two cases: %+v %q", people, warnings)
	}
	if people, _, _ := idjagWarning(idjagEnv(t, withEmails("Kate@Example.com"), nil)); people == nil || people.Links[0].Email != "kate@example.com" {
		t.Errorf("kept as %+v", people)
	}
	if key, ok := EmailKey("K\u212A@example.com"); ok || key != "" {
		t.Errorf("EmailKey took a Kelvin sign: %q", key)
	}
}

func TestSingleUseMayBeSaidButNotTurnedOff(t *testing.T) {
	document := idjagDocument(t)
	document["verifier"] = map[string]any{"issuer": "https://ssh.example.com", "resources": []string{testIDJAGResource}, "single_use": true}
	if people, _, warnings := idjagWarning(idjagEnv(t, document, nil)); people == nil || warnings != "" {
		t.Errorf("single_use true: %+v %q", people, warnings)
	}
}
