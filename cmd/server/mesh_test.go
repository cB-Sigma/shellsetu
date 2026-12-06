package main

import (
	"net/http"
	"strings"
	"testing"
)

const meshTokenValue = "nbp_do-not-print-this-mesh-token"

// TestTheMeshStartsWithoutAskingNetBird: a complete mesh setting starts the gate (the management API, which does not
// exist, is not asked at startup) and says so, never with the token.
func TestTheMeshStartsWithoutAskingNetBird(t *testing.T) {
	base, logs, stop := start(t, []string{
		"PORT=0", "SSH_TARGETS=box=100.64.0.10", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page",
		"NETBIRD_API_URL=https://netbird.invalid", "NETBIRD_API_TOKEN=" + meshTokenValue, "NETBIRD_SERVER_GROUPS=ch8i4ug6lnn4g9hqv7m0",
	})
	response, err := http.Get(base + "/api/v1/targets")
	if status, _ := body(t, response, err); status != http.StatusUnauthorized {
		t.Errorf("the host list without a sign-in: %d", status)
	}
	stop()
	output := logs.String()
	for _, want := range []string{`"msg":"mesh gate on","provider":"netbird","api_host":"netbird.invalid","device_mode":"peer","discovery":false`, `"mesh":true`} {
		if !strings.Contains(output, want) {
			t.Errorf("the log does not say %q\n%s", want, output)
		}
	}
	if strings.Contains(output, meshTokenValue) || strings.Contains(output, "misconfigured") {
		t.Errorf("unexpected log\n%s", output)
	}
}

// TestAHalfSetMeshFailsClosed: a mesh setting without the rest (here without sign-in or server groups) keeps the
// process running and the relay shut, even for the servers SSH_TARGETS names.
func TestAHalfSetMeshFailsClosed(t *testing.T) {
	base, logs, stop := start(t, []string{"PORT=0", "SSH_TARGETS=box=100.64.0.10", "NETBIRD_API_URL=https://netbird.invalid", "NETBIRD_API_TOKEN=" + meshTokenValue})
	defer stop()
	for _, path := range []string{"/api/v1/targets", "/api/v1/relay?target=box"} {
		response, err := http.Get(base + path)
		if status, text := body(t, response, err); status != http.StatusServiceUnavailable || !strings.Contains(text, "misconfigured") {
			t.Errorf("%s = %d %s", path, status, text)
		}
	}
	output := logs.String()
	for _, want := range []string{"OIDC_ISSUER is not set", "NETBIRD_SERVER_GROUPS is not set"} {
		if !strings.Contains(output, want) {
			t.Errorf("the log does not say %q\n%s", want, output)
		}
	}
	if strings.Contains(output, meshTokenValue) {
		t.Errorf("the token is in the log")
	}
}
