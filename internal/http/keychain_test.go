package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestThePageIsToldTheKeychainDriver: /api/v1/config always carries the keychain settings, with sign-in and without;
// a relay built without them tells the defaults. The Content-Security-Policy does not change with them: a browser
// keychain talks to nothing.
func TestThePageIsToldTheKeychainDriver(t *testing.T) {
	cases := []struct {
		deps Deps
		want KeychainSettings
	}{
		{Deps{}, KeychainSettings{Driver: "local", AutoLockMinutes: 15}},
		{Deps{Keychain: KeychainSettings{Driver: "local", AutoLockMinutes: 5}}, KeychainSettings{Driver: "local", AutoLockMinutes: 5}},
		{Deps{Keychain: KeychainSettings{Driver: "off", AutoLockMinutes: 15}}, KeychainSettings{Driver: "off", AutoLockMinutes: 15}},
	}
	var policies []string
	for _, tc := range cases {
		router := newTestRouter(tc.deps)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
		var body struct {
			Keychain KeychainSettings `json:"keychain"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || recorder.Code != http.StatusOK {
			t.Fatalf("%d %s", recorder.Code, recorder.Body)
		}
		if body.Keychain != tc.want {
			t.Errorf("keychain = %+v, want %+v", body.Keychain, tc.want)
		}
		page := httptest.NewRecorder()
		router.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
		policies = append(policies, page.Header().Get("Content-Security-Policy"))
	}
	for _, policy := range policies[1:] {
		if policy != policies[0] {
			t.Errorf("the policy changed with the keychain setting:\n%s\n%s", policies[0], policy)
		}
	}
}

// TestTheAWSKeychainOpensExactlyItsEndpoints: with the AWS driver the page is told where the keychain is, and the
// Content-Security-Policy lets it reach that region's STS and Secrets Manager and nothing else new; a driver that is
// not aws (even with AWS settings handed in by mistake) changes nothing.
func TestTheAWSKeychainOpensExactlyItsEndpoints(t *testing.T) {
	aws := &AWSKeychainSettings{Region: "eu-central-1", RoleARN: "arn:aws:iam::123456789012:role/kc", SecretPrefix: "shellsetu/kc/"}
	policy := func(settings KeychainSettings) (string, KeychainSettings) {
		router := newTestRouter(Deps{Keychain: settings})
		page := httptest.NewRecorder()
		router.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
		var body struct {
			Keychain KeychainSettings `json:"keychain"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return page.Header().Get("Content-Security-Policy"), body.Keychain
	}
	plain, _ := policy(KeychainSettings{Driver: "local", AutoLockMinutes: 15})
	if stray, _ := policy(KeychainSettings{Driver: "local", AutoLockMinutes: 15, AWS: aws}); stray != plain {
		t.Errorf("AWS settings without the aws driver changed the policy:\n%s\n%s", plain, stray)
	}
	withAWS, told := policy(KeychainSettings{Driver: "aws", AutoLockMinutes: 15, AWS: aws})
	want := strings.Replace(plain, "connect-src 'self'", "connect-src 'self' https://sts.eu-central-1.amazonaws.com https://secretsmanager.eu-central-1.amazonaws.com", 1)
	if withAWS != want {
		t.Errorf("policy with the AWS keychain:\n%s\nwant\n%s", withAWS, want)
	}
	if told.Driver != "aws" || told.AWS == nil || *told.AWS != *aws {
		t.Errorf("the page was told %+v", told)
	}
}

// TestAutoIsDecidedByTheRelay: a relay told "auto" (or nothing) decides it from its access settings, and the browser
// keychain is chosen only where Vault is not configured at all. A Vault whose keychain settings were dropped as
// invalid, or broken sign-in settings, give no keychain.
func TestAutoIsDecidedByTheRelay(t *testing.T) {
	vault := func(mount, prefix string) *Access {
		return &Access{Page: PageSettings{Certificates: &CertificateSettings{VaultAddr: "https://vault.example", JWTMount: "jwt", JWTRole: "role", KeychainMount: mount, KeychainPrefix: prefix}}}
	}
	cases := []struct {
		name   string
		access *Access
		want   string
	}{
		{"no sign-in", nil, "local"},
		{"broken sign-in", &Access{Broken: true}, "off"},
		{"sign-in without Vault", &Access{}, "local"},
		{"Vault with a keychain", vault("secret", "shellsetu"), "vault"},
		{"Vault, keychain settings dropped", vault("", ""), "off"},
		{"Vault, mount only", vault("secret", ""), "off"},
	}
	for _, tc := range cases {
		relay := &Relay{access: tc.access, keychain: KeychainSettings{Driver: "auto", AutoLockMinutes: 15}}
		if got := relay.keychainSettings().Driver; got != tc.want {
			t.Errorf("%s: auto is %q, want %q", tc.name, got, tc.want)
		}
		relay.keychain = KeychainSettings{}
		if got := relay.keychainSettings().Driver; got != tc.want {
			t.Errorf("%s, no settings: %q, want %q", tc.name, got, tc.want)
		}
	}
	// What was decided already is kept: an explicit choice is the administrator's.
	relay := &Relay{access: vault("", ""), keychain: KeychainSettings{Driver: "local", AutoLockMinutes: 15}}
	if got := relay.keychainSettings().Driver; got != "local" {
		t.Errorf("local became %q", got)
	}
}

// TestAWSIsNotDecidedAgain: "aws" is the administrator's explicit choice; the relay's auto decision leaves it as it
// is, with its settings, whatever the access settings say.
func TestAWSIsNotDecidedAgain(t *testing.T) {
	aws := &AWSKeychainSettings{Region: "eu-central-1", RoleARN: "arn:aws:iam::123456789012:role/kc", SecretPrefix: "shellsetu/kc/"}
	vault := &Access{Page: PageSettings{Certificates: &CertificateSettings{VaultAddr: "https://vault.example", KeychainMount: "secret", KeychainPrefix: "shellsetu"}}}
	for _, access := range []*Access{nil, {Broken: true}, {}, vault} {
		relay := &Relay{access: access, keychain: KeychainSettings{Driver: "aws", AutoLockMinutes: 15, AWS: aws}}
		if got := relay.keychainSettings(); got.Driver != "aws" || got.AWS != aws {
			t.Errorf("access %+v: aws became %+v", access, got)
		}
	}
}
