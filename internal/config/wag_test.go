package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testRegistration is a registration oauth-wag accepts: an issuer with an inline key set, a pinned tenant, and a
// policy on the workspace.
func testRegistration(t *testing.T) map[string]any {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := key.PublicKey.Bytes()
	return map[string]any{
		"id": "agents", "issuer": "https://issuer.example.test",
		"jwks": map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "k1",
			"x": base64.RawURLEncoding.EncodeToString(encoded[1:33]), "y": base64.RawURLEncoding.EncodeToString(encoded[33:65])}}},
		"tenant": map[string]string{"claim": "tenant", "value": "tenant-1"},
		"policy": map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}, "resources": []string{"https://ssh.example.com/mcp"}},
	}
}

// writeFile writes contents to a new file in t's directory with mode, and answers its path.
func writeWAGFile(t *testing.T, name string, contents []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, contents, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// wagConfigFile writes a WAG_CONFIG file holding registrations.
func wagConfigFile(t *testing.T, registrations ...any) string {
	t.Helper()
	contents, _ := json.Marshal(map[string]any{"registrations": registrations})
	return writeWAGFile(t, "wag.json", contents, 0o644)
}

// signingKeyFile writes a P-256 key (or another curve's) as an EC PRIVATE KEY PEM file only its owner may read.
func signingKeyFile(t *testing.T, curve elliptic.Curve, mode os.FileMode) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(key)
	return writeWAGFile(t, "signing.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), mode)
}

// wagEnv is sign-in, PUBLIC_HOST, WAG_ACCESS=on, a valid WAG_CONFIG and signing key, plus extra (an empty value
// removes a setting).
func wagEnv(t *testing.T, extra map[string]string) func(string) string {
	t.Helper()
	settings := map[string]string{
		keyWAGAccess: "on", keyWAGConfig: wagConfigFile(t, testRegistration(t)), keyAgentAccess: "on", keyAgentTargets: "web-*",
		keyRelaySigningKey: "file:" + signingKeyFile(t, elliptic.P256(), 0o600),
	}
	for k, v := range extra {
		settings[k] = v
	}
	return cliEnv(settings)
}

// wagWarning loads env and answers WAG and the warnings joined.
func wagWarning(env func(string) string) (*WAG, string) {
	cfg, warnings := Load(env)
	return cfg.WAG, strings.Join(warnings, "\n")
}

func TestWAGIsOffUnlessAskedFor(t *testing.T) {
	if w, warnings := wagWarning(cliEnv(nil)); w != nil || warnings != "" {
		t.Errorf("unset: %+v, %q", w, warnings)
	}
	if w, warnings := wagWarning(cliEnv(map[string]string{keyWAGConfig: "/x.json"})); w != nil || !strings.Contains(warnings, "WAG_ACCESS is not on") {
		t.Errorf("WAG_CONFIG without WAG_ACCESS: %+v, %q", w, warnings)
	}
	if w, warnings := wagWarning(cliEnv(map[string]string{keyWAGAccess: "yes"})); w != nil || !strings.Contains(warnings, "is not on, off or gateway") {
		t.Errorf("WAG_ACCESS=yes: %+v, %q", w, warnings)
	}
}

func TestWAGSettingsAreRead(t *testing.T) {
	w, warnings := wagWarning(wagEnv(t, nil))
	if w == nil || warnings != "" {
		t.Fatalf("%+v, %q", w, warnings)
	}
	if w.Issuer != "https://ssh.example.com" || w.TokenEndpoint != "https://ssh.example.com/api/v1/oauth/token" || w.TokenLifetime != 5*time.Minute ||
		strings.Join(w.RegistrationNames, ",") != "agents" || w.ReplayRedis.IsSet() || w.SigningKey.Source != KeySourceFile || w.SigningKey.Private == nil {
		t.Errorf("%+v", w)
	}
	w, _ = wagWarning(wagEnv(t, map[string]string{keyWAGTokenLifetime: "15m", keyWAGReplayRedis: "rediss://:pw@redis.example:6380/0"}))
	if w == nil || w.TokenLifetime != 15*time.Minute || !w.ReplayRedis.IsSet() || strings.Contains(fmt.Sprintf("%v %+v", w, w), "pw@") {
		t.Errorf("lifetime and redis: %+v", w)
	}
}

func TestWAGNeedsSignInAndPublicHost(t *testing.T) {
	env := wagEnv(t, nil)
	noSignIn := func(key string) string {
		if strings.HasPrefix(key, "OIDC_") {
			return ""
		}
		return env(key)
	}
	if w, warnings := wagWarning(noSignIn); w != nil || !strings.Contains(warnings, "needs sign-in") {
		t.Errorf("no sign-in: %+v, %q", w, warnings)
	}
	if w, warnings := wagWarning(wagEnv(t, map[string]string{testPublicHost: ""})); w != nil || !strings.Contains(warnings, "needs PUBLIC_HOST") {
		t.Errorf("no PUBLIC_HOST: %+v, %q", w, warnings)
	}
}

func TestWAGWithSeveralRelaysNeedsRedis(t *testing.T) {
	if w, warnings := wagWarning(wagEnv(t, map[string]string{keyRelayReplicas: "2"})); w != nil || !strings.Contains(warnings, "RELAY_REPLICAS=2 needs WAG_REPLAY_REDIS_URL") {
		t.Errorf("two relays, memory: %+v, %q", w, warnings)
	}
	if w, _ := wagWarning(wagEnv(t, map[string]string{keyRelayReplicas: "2", keyWAGReplayRedis: "redis://redis:6379"})); w == nil {
		t.Error("two relays with Redis are refused")
	}
	if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGReplayRedis: "http://redis:6379"})); w != nil || !strings.Contains(warnings, "is not a redis://") {
		t.Errorf("redis URL: %+v, %q", w, warnings)
	}
}

func TestWAGTokenLifetimeIsBounded(t *testing.T) {
	for _, value := range []string{"1m", "4m59s", "16m", "1h", "five"} {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGTokenLifetime: value})); w != nil || !strings.Contains(warnings, keyWAGTokenLifetime) {
			t.Errorf("%s: %+v, %q", value, w, warnings)
		}
	}
}

func TestTheRelaySigningKeyIsChecked(t *testing.T) {
	cases := map[string]string{
		"": "RELAY_SIGNING_KEY is not set",
		"file:" + signingKeyFile(t, elliptic.P256(), 0o644):      "others may read",
		"file:" + signingKeyFile(t, elliptic.P384(), 0o600):      "not a P-256",
		"file:" + writeWAGFile(t, "junk", []byte("junk"), 0o600): "not an unencrypted private key",
		"file:relative.pem": "not an absolute path",
		"awskms:not-an-arn": "awskms:<key ARN>",
		"vault:key":         "names no key source",
	}
	for spec, want := range cases {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyRelaySigningKey: spec})); w != nil || !strings.Contains(warnings, want) {
			t.Errorf("%q: %+v, want %q in %q", spec, w, want, warnings)
		}
	}
	w, warnings := wagWarning(wagEnv(t, map[string]string{keyRelaySigningKey: "awskms:arn:aws:kms:eu-west-1:123456789012:key/abc-123"}))
	if w == nil || w.SigningKey.Source != KeySourceAWS || w.SigningKey.Private != nil || warnings != "" {
		t.Errorf("a key service's key: %+v, %q", w, warnings)
	}
}

func TestTheSigningKeyNeverPrints(t *testing.T) {
	w, _ := wagWarning(wagEnv(t, nil))
	d := w.SigningKey.Private.Key().D.String()
	for _, text := range []string{fmt.Sprintf("%v", w.SigningKey), fmt.Sprintf("%+v", w), fmt.Sprintf("%#v", w.SigningKey.Private)} {
		if strings.Contains(text, d) {
			t.Fatalf("the private key printed: %s", text)
		}
	}
	if text, _ := json.Marshal(w.SigningKey); strings.Contains(string(text), d) {
		t.Fatalf("the private key marshalled: %s", text)
	}
}

func TestWAGConfigIsChecked(t *testing.T) {
	issuerOnly := testRegistration(t)
	issuerOnly["policy"] = map[string]any{"resources": []string{"https://ssh.example.com/mcp"}}
	claudeTagWithoutOrg := map[string]any{"id": "tag", "profile": "claude_tag", "policy": map[string]any{"subjects": []string{"x"}, "resources": []string{"https://ssh.example.com/mcp"}}}
	cases := map[string]string{
		"":                      "WAG_CONFIG is not set",
		"/nonexistent/wag.json": "cannot be read",
		writeWAGFile(t, "a.json", []byte("[]"), 0o644):                             "not one JSON object",
		writeWAGFile(t, "b.json", []byte(`{"registrations":[],"extra":1}`), 0o644): "not one JSON object",
		writeWAGFile(t, "c.json", []byte(`{"registrations":[]}`), 0o644):           "lists no registrations",
		wagConfigFile(t, issuerOnly):                                               "is refused",
		wagConfigFile(t, claudeTagWithoutOrg):                                      "tenant_required",
	}
	for path, want := range cases {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: path})); w != nil || !strings.Contains(warnings, want) {
			t.Errorf("%q: %+v, want %q in %q", path, w, want, warnings)
		}
	}
}

func TestRelayReplicasMustBeAPositiveInteger(t *testing.T) {
	for _, value := range []string{"three", "3x", "0", "-1", "1.5"} {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyRelayReplicas: value, keyWAGReplayRedis: "redis://redis:6379"})); w != nil ||
			!strings.Contains(warnings, "RELAY_REPLICAS") {
			t.Errorf("%q: %+v, %q", value, w, warnings)
		}
	}
}

func TestEveryRegistrationMustListItsResources(t *testing.T) {
	noResources := testRegistration(t)
	noResources["id"] = "open"
	noResources["policy"] = map[string]any{"claims": map[string][]string{"workspace": {"wrkspc_1"}}}
	path := wagConfigFile(t, testRegistration(t), noResources)
	if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: path})); w != nil || !strings.Contains(warnings, `("open") whose policy lists no resources`) {
		t.Errorf("%+v, %q", w, warnings)
	}
}

func TestWAGConfigIsOneObjectOnly(t *testing.T) {
	registration, _ := json.Marshal(testRegistration(t))
	cases := map[string]string{
		"trailing data":     `{"registrations":[` + string(registration) + `]} {}`,
		"a member twice":    `{"registrations":[` + string(registration) + `],"registrations":[` + string(registration) + `]}`,
		"an unknown member": `{"registrations":[` + string(registration) + `],"issuer":"https://x.example"}`,
	}
	for name, contents := range cases {
		path := writeWAGFile(t, "wag.json", []byte(contents), 0o644)
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: path})); w != nil || !strings.Contains(warnings, "is not one JSON object") {
			t.Errorf("%s: %+v, %q", name, w, warnings)
		}
	}
}

func TestAFIFOAsWAGConfigDoesNotHoldStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wag.fifo")
	if err := mkfifo(path); err != nil {
		t.Skipf("no FIFOs here: %v", err)
	}
	done := make(chan string, 1)
	go func() {
		_, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: path}))
		done <- warnings
	}()
	select {
	case warnings := <-done:
		if !strings.Contains(warnings, "is not a regular file") {
			t.Errorf("warnings %q", warnings)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO held startup")
	}
}

func TestWAGConfigNamesItsMemberExactly(t *testing.T) {
	registration, _ := json.Marshal(testRegistration(t))
	list := "[" + string(registration) + "]"
	cases := map[string]string{
		"another case":                     `{"REGISTRATIONS":` + list + `}`,
		"a duplicate in another case":      `{"registrations":` + list + `,"REGISTRATIONS":` + list + `}`,
		"a duplicate in another case, too": `{"Registrations":` + list + `,"registrations":` + list + `}`,
	}
	for name, contents := range cases {
		path := writeWAGFile(t, "wag.json", []byte(contents), 0o644)
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGConfig: path})); w != nil || !strings.Contains(warnings, "is not one JSON object") {
			t.Errorf("%s: %+v, %q", name, w, warnings)
		}
	}
}

func TestTheTokenRequestLimitIsASetting(t *testing.T) {
	if w, _ := wagWarning(wagEnv(t, nil)); w == nil || w.TokenRequestsPerMinute != 120 {
		t.Fatalf("default: %+v", w)
	}
	for value, want := range map[string]int{"10": 10, "6000": 6000, "500": 500} {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGTokenRequests: value})); w == nil || w.TokenRequestsPerMinute != want || warnings != "" {
			t.Errorf("%s: %+v, %q", value, w, warnings)
		}
	}
	for _, value := range []string{"9", "6001", "0", "-5", "lots", "1e3"} {
		if w, warnings := wagWarning(wagEnv(t, map[string]string{keyWAGTokenRequests: value})); w != nil || !strings.Contains(warnings, keyWAGTokenRequests) {
			t.Errorf("%s: %+v, %q", value, w, warnings)
		}
	}
}
