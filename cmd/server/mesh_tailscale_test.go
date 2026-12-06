package main

import (
	"net/http"
	"strings"
	"testing"
)

// TestTheTailscaleMeshStartsWithoutTailscaled: a complete Tailscale setting starts the gate though no tailscaled
// listens on the socket, says so, and allows nothing while the socket does not answer.
func TestTheTailscaleMeshStartsWithoutTailscaled(t *testing.T) {
	base, logs, stop := start(t, []string{
		"PORT=0", "SSH_TARGETS=box=100.64.0.10", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page",
		"TAILSCALE_LOCALAPI_SOCKET=/tmp/no-tailscaled-here.sock", "TAILSCALE_CAPABILITY=example.com/cap/shellsetu",
	})
	response, err := http.Get(base + "/api/v1/targets")
	if status, _ := body(t, response, err); status != http.StatusUnauthorized {
		t.Errorf("the host list without a sign-in: %d", status)
	}
	stop()
	output := logs.String()
	want := `"msg":"mesh gate on","provider":"tailscale","socket":"/tmp/no-tailscaled-here.sock","capability":"example.com/cap/shellsetu","device_mode":"peer","discovery":false,"identity_claim":"email","email_verified_required":true,"silence_limit":"2m30s"`
	if !strings.Contains(output, want) || !strings.Contains(output, `"mesh":true`) || strings.Contains(output, "misconfigured") {
		t.Errorf("the log does not say %q\n%s", want, output)
	}
}

// TestBothMeshesFailClosed: NetBird and Tailscale set together keep the relay shut.
func TestBothMeshesFailClosed(t *testing.T) {
	base, logs, stop := start(t, []string{
		"PORT=0", "SSH_TARGETS=box=100.64.0.10", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page",
		"NETBIRD_API_URL=https://netbird.invalid", "NETBIRD_API_TOKEN=" + meshTokenValue, "NETBIRD_SERVER_GROUPS=ch8i4ug6lnn4g9hqv7m0",
		"TAILSCALE_LOCALAPI_SOCKET=/var/run/tailscale/tailscaled.sock", "TAILSCALE_CAPABILITY=example.com/cap/shellsetu",
	})
	defer stop()
	response, err := http.Get(base + "/api/v1/targets")
	if status, text := body(t, response, err); status != http.StatusServiceUnavailable || !strings.Contains(text, "misconfigured") {
		t.Errorf("the host list = %d %s", status, text)
	}
	if output := logs.String(); !strings.Contains(output, "are both set") || strings.Contains(output, meshTokenValue) {
		t.Errorf("unexpected log\n%s", output)
	}
}
