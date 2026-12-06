package httpapi

import (
	"strings"
	"testing"
)

// gcpSettings is a GCP keychain, regional when location is set, with this test endpoint.
func gcpSettings(location, endpoint string) KeychainSettings {
	return KeychainSettings{Driver: keychainGCP, AutoLockMinutes: 15, GCP: &GCPKeychainSettings{
		Project: "shellsetu-prod", QuotaProject: "shellsetu-prod", Pool: "shellsetu-people", Provider: "entra",
		Location: location, SecretPrefix: "shellsetu-kc-", SubjectClaim: "oid", TestEndpoint: endpoint,
	}}
}

// TestTheGCPKeychainOpensExactlyItsEndpoints: with the GCP driver the page is told where the keychain is, and the
// Content-Security-Policy lets it reach Google's STS and Secret Manager (the region's own for regional secrets) and
// nothing else new, never *.googleapis.com; GCP settings beside another driver change nothing.
func TestTheGCPKeychainOpensExactlyItsEndpoints(t *testing.T) {
	plain, _ := toldTo(t, "shell.example.com", KeychainSettings{Driver: keychainLocal, AutoLockMinutes: 15})
	stray := gcpSettings("", "")
	stray.Driver = keychainLocal
	if policy, told := toldTo(t, "shell.example.com", stray); policy != plain || told.GCP != nil {
		t.Errorf("GCP settings without the gcp driver: %s, told %+v", policy, told)
	}
	cases := map[string]string{
		"":             "https://sts.googleapis.com https://secretmanager.googleapis.com",
		"europe-west3": "https://sts.googleapis.com https://secretmanager.europe-west3.rep.googleapis.com",
	}
	for location, origins := range cases {
		settings := gcpSettings(location, "")
		policy, told := toldTo(t, "shell.example.com", settings)
		if want := strings.Replace(plain, "connect-src 'self'", "connect-src 'self' "+origins, 1); policy != want {
			t.Errorf("%q: policy\n%s\nwant\n%s", location, policy, want)
		}
		if strings.Contains(policy, "*.googleapis.com") || told.Driver != keychainGCP || told.GCP == nil || *told.GCP != *settings.GCP {
			t.Errorf("%q: policy %s, told %+v", location, policy, told)
		}
	}
}

// TestGCPTestEndpointOnlyOnLoopback: the suite's fake Google is told to the page, and is the only keychain origin in
// the policy, only when the relay and the endpoint are both on loopback; anywhere else the keychain is off, never
// Google's endpoints in its place.
func TestGCPTestEndpointOnlyOnLoopback(t *testing.T) {
	policy, told := toldTo(t, "127.0.0.1:8080", gcpSettings("", "http://127.0.0.1:4566"))
	if told.Driver != keychainGCP || told.GCP == nil || told.GCP.TestEndpoint != "http://127.0.0.1:4566" {
		t.Errorf("told %+v", told)
	}
	if !strings.Contains(policy, "connect-src 'self' http://127.0.0.1:4566;") || strings.Contains(policy, "googleapis") {
		t.Errorf("policy %s", policy)
	}
	for _, tc := range []struct{ host, endpoint string }{
		{"shell.example.com", "http://127.0.0.1:4566"},
		{"localhost:8080", "http://127.0.0.1:4566"},
		{"", "http://127.0.0.1:4566"},
		{"127.0.0.1:8080", "https://attacker.example"},
		{"127.0.0.1:8080", "http://localhost:4566"},
		{"127.0.0.1:8080", "http://127.0.0.1:4566/path"},
	} {
		keychain := gcpSettings("", tc.endpoint).checkedFor(tc.host)
		if keychain.Driver != keychainOff || keychain.GCP != nil || len(keychain.connectSources()) != 0 {
			t.Errorf("%q on %q: %+v", tc.endpoint, tc.host, keychain)
		}
	}
	// A stray test endpoint beside another driver is dropped and changes nothing else; AWS's is checked on its own.
	stray := gcpSettings("", "https://attacker.example")
	stray.Driver = keychainLocal
	if got := stray.checkedFor("127.0.0.1:8080"); got.Driver != keychainLocal || got.GCP != nil {
		t.Errorf("stray endpoint: %+v", got)
	}
	both := endpointSettings("http://127.0.0.1:4566")
	both.GCP = gcpSettings("", "http://127.0.0.1:4567").GCP
	if got := both.checkedFor("127.0.0.1:8080"); got.Driver != keychainAWS || got.AWS == nil || got.GCP != nil {
		t.Errorf("a GCP endpoint beside the AWS driver: %+v", got)
	}
}

// TestGCPLocationThatIsNoRegionIsOff: a location that is not a region (config refuses it, but the relay checks again,
// as it becomes part of a host in the policy) leaves no keychain and no Google origin in the policy.
func TestGCPLocationThatIsNoRegionIsOff(t *testing.T) {
	plain, _ := toldTo(t, "shell.example.com", KeychainSettings{Driver: keychainLocal, AutoLockMinutes: 15})
	for _, location := range []string{"evil.example/x", "europe-west3.attacker.example", "EU", "global"} {
		policy, told := toldTo(t, "shell.example.com", gcpSettings(location, ""))
		if told.Driver != keychainOff || told.GCP != nil || policy != plain || strings.Contains(policy, "googleapis") {
			t.Errorf("%q: told %+v, policy %s", location, told, policy)
		}
		if sources := gcpSettings(location, "").connectSources(); len(sources) != 0 {
			t.Errorf("%q: unchecked sources %v", location, sources)
		}
	}
}
