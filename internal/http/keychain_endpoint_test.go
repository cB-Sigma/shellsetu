package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAWSTestEndpointOnlyOnLoopback: the end-to-end suite's fake AWS is told to the page, and added to the
// Content-Security-Policy in place of AWS's endpoints, only when the relay itself is served on a loopback address and
// the endpoint is a loopback origin (TestAWSTestEndpointRefusedElsewhere: anywhere else, no keychain at all).
func TestAWSTestEndpointOnlyOnLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1:8080", "[::1]:8080"} {
		policy, keychain := toldTo(t, host, endpointSettings("http://127.0.0.1:4566"))
		if keychain.Driver != "aws" || keychain.AWS == nil || keychain.AWS.TestEndpoint != "http://127.0.0.1:4566" {
			t.Errorf("%s: told %+v", host, keychain)
		}
		if !strings.Contains(policy, "connect-src 'self' http://127.0.0.1:4566;") || strings.Contains(policy, "amazonaws") {
			t.Errorf("%s: policy %s", host, policy)
		}
	}
}

// TestAWSTestEndpointRefusedElsewhere: a relay that is not on loopback, or an endpoint that is not a loopback origin,
// gives no keychain at all, neither the endpoint nor AWS's; a stray endpoint with another driver is dropped.
func TestAWSTestEndpointRefusedElsewhere(t *testing.T) {
	settings := endpointSettings
	cases := []struct{ host, endpoint string }{
		{"shell.example.com", "http://127.0.0.1:4566"},
		{"localhost:8080", "http://127.0.0.1:4566"},
		{"10.0.0.5:8080", "http://127.0.0.1:4566"},
		{"", "http://127.0.0.1:4566"},
		{"127.0.0.1:8080", "https://attacker.example"},
		{"127.0.0.1:8080", "http://localhost:4566"},
		{"127.0.0.1:8080", "http://127.0.0.1:4566/path"},
		{"127.0.0.1:8080", "http://127.0.0.1:4566 https://attacker.example"},
		{"127.0.0.1:8080", "http://2130706433:4566"},
	}
	for _, tc := range cases {
		keychain := settings(tc.endpoint).checkedFor(tc.host)
		if keychain.Driver != "off" || keychain.AWS != nil || len(keychain.connectSources()) != 0 {
			t.Errorf("%q on %q: %+v", tc.endpoint, tc.host, keychain)
		}
	}
	// A stray endpoint with another driver is dropped and changes nothing else.
	stray := settings("https://attacker.example")
	stray.Driver = "local"
	if got := stray.checkedFor("127.0.0.1:8080"); got.Driver != "local" || got.AWS != nil {
		t.Errorf("stray endpoint: %+v", got)
	}
	// Without a test endpoint nothing changes, wherever the relay is.
	if got := settings("").checkedFor("shell.example.com"); got.Driver != "aws" || got.AWS == nil {
		t.Errorf("no endpoint: %+v", got)
	}
}

// endpointSettings is an AWS keychain with this test endpoint.
func endpointSettings(endpoint string) KeychainSettings {
	return KeychainSettings{Driver: "aws", AutoLockMinutes: 15, AWS: &AWSKeychainSettings{Region: "eu-central-1", RoleARN: "arn:aws:iam::123456789012:role/kc", SecretPrefix: "shellsetu/kc/", TestEndpoint: endpoint}}
}

// toldTo serves the page and its configuration from a relay on publicHost: the Content-Security-Policy and the keychain
// the page is told.
func toldTo(t *testing.T, publicHost string, keychain KeychainSettings) (string, KeychainSettings) {
	t.Helper()
	router := newTestRouter(Deps{PublicHost: publicHost, Keychain: keychain})
	page := httptest.NewRecorder()
	router.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "http://"+publicHost+"/", nil))
	answer := httptest.NewRecorder()
	router.ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "http://"+publicHost+"/api/v1/config", nil))
	var body struct {
		Keychain KeychainSettings `json:"keychain"`
	}
	if err := json.Unmarshal(answer.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: %v (%s)", publicHost, err, answer.Body)
	}
	return page.Header().Get("Content-Security-Policy"), body.Keychain
}
