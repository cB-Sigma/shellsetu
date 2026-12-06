package main

import (
	"strings"
	"testing"
)

// gcpKeychainEnvironment is a sign-in with the GCP keychain; `more` is added last.
func gcpKeychainEnvironment(more ...string) []string {
	return append([]string{
		"OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page",
		"KEYCHAIN_DRIVER=gcp", "KEYCHAIN_GCP_PROJECT=shellsetu-prod", "KEYCHAIN_GCP_WORKFORCE_POOL=shellsetu-people", "KEYCHAIN_GCP_WORKFORCE_PROVIDER=entra",
	}, more...)
}

// TestGCPKeychainStarts: the GCP keychain is told to the page, Google's two endpoints join the page's policy, and the
// log says where keychains are kept and that the driver is experimental.
func TestGCPKeychainStarts(t *testing.T) {
	base, logs := startUntilCleanup(t, gcpKeychainEnvironment("KEYCHAIN_GCP_LOCATION=europe-west3", "KEYCHAIN_GCP_SUBJECT_CLAIM=oid")...)
	if _, text := get(t, base+"/api/v1/config"); !strings.Contains(text, `"driver":"gcp"`) || !strings.Contains(text, `"project":"shellsetu-prod"`) || !strings.Contains(text, `"subjectClaim":"oid"`) || strings.Contains(text, "testEndpoint") {
		t.Errorf("config: %s", text)
	}
	if policy := pagePolicy(t, base); !strings.Contains(policy, " https://sts.googleapis.com https://secretmanager.europe-west3.rep.googleapis.com;") {
		t.Errorf("policy: %s", policy)
	}
	if !strings.Contains(logs.String(), "keychains are kept in GCP Secret Manager") || !strings.Contains(logs.String(), `"level":"WARN","msg":"experimental: not yet tested against real Google Cloud`) {
		t.Errorf("logs: %s", logs)
	}
}

// TestGCPKeychainMisconfiguredIsOff: a GCP keychain that cannot work still starts, warns, offers no keychain and opens
// nothing to Google.
func TestGCPKeychainMisconfiguredIsOff(t *testing.T) {
	base, logs := startUntilCleanup(t, gcpKeychainEnvironment("KEYCHAIN_GCP_WORKFORCE_POOL=gcp-reserved")...)
	if _, text := get(t, base+"/api/v1/config"); !strings.Contains(text, `"driver":"off"`) || strings.Contains(text, "googleapis") || strings.Contains(text, `"gcp"`) {
		t.Errorf("config: %s", text)
	}
	if policy := pagePolicy(t, base); strings.Contains(policy, "googleapis") {
		t.Errorf("policy: %s", policy)
	}
	if output := logs.String(); !strings.Contains(output, "KEYCHAIN_GCP_WORKFORCE_POOL") || strings.Contains(output, "kept in GCP") || strings.Contains(output, "experimental") {
		t.Errorf("logs: %s", output)
	}
}
