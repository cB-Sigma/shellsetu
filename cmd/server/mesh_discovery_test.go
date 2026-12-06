package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/logcontract"
)

// The settings of a sign-in with each gate, for discovery.
var (
	signInSettings   = []string{"PORT=0", "OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page"}
	netBirdSettings  = []string{"NETBIRD_API_URL=https://netbird.invalid", "NETBIRD_API_TOKEN=" + meshTokenValue, "NETBIRD_SERVER_GROUPS=ch8i4ug6lnn4g9hqv7m0"}
	tailnetSettings  = []string{"TAILSCALE_LOCALAPI_SOCKET=/tmp/no-tailscaled-here.sock", "TAILSCALE_CAPABILITY=example.com/cap/shellsetu"}
	netBirdDiscovery = "NETBIRD_TARGET_GROUPS=ch8i4ug6lnn4g9hqv7m1,ch8i4ug6lnn4g9hqv7m2"
	tailnetDiscovery = "TAILSCALE_TARGET_TAGS=tag:prod"
)

func settings(parts ...[]string) []string {
	var all []string
	for _, part := range parts {
		all = append(all, part...)
	}
	return all
}

// TestDiscoveryStartsAndSaysSo: discovery with its gate starts without asking the mesh, and says so in "mesh gate on"
// (discovery, its setting and how many it names) and in "relay targets come from the mesh"; both lines as
// docs/LOGS.md documents them, which every field of "mesh gate on" is produced for by the two meshes together.
func TestDiscoveryStartsAndSaysSo(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := logcontract.Seen{}
	cases := map[string]struct {
		environ []string
		want    string
	}{
		"netbird":   {settings(signInSettings, netBirdSettings, []string{netBirdDiscovery}), `"discovery":true,"discovery_source":"NETBIRD_TARGET_GROUPS","discovery_count":2,"server_groups":1`},
		"tailscale": {settings(signInSettings, tailnetSettings, []string{tailnetDiscovery}), `"discovery":true,"discovery_source":"TAILSCALE_TARGET_TAGS","discovery_count":1,"identity_claim"`},
	}
	for name, c := range cases {
		output := startedWithDiscovery(t, name, c.environ, c.want)
		for _, problem := range doc.Check(output, seen) {
			t.Errorf("%s: %s", name, problem)
		}
	}
	// The gates without discovery, for discovery=false.
	for _, environ := range [][]string{settings(signInSettings, netBirdSettings), settings(signInSettings, tailnetSettings)} {
		_, logs, stop := start(t, environ)
		stop()
		for _, problem := range doc.Check(logs.String(), seen) {
			t.Error(problem)
		}
	}
	for _, missing := range doc.Missing(seen, "mesh gate on", "relay targets come from the mesh") {
		t.Errorf("no scenario produced %s", missing)
	}
}

// startedWithDiscovery starts the server with environ, checks that it serves and says what it should (want, and
// that the servers come from the provider), and returns its log.
func startedWithDiscovery(t *testing.T, provider string, environ []string, want string) string {
	t.Helper()
	base, logs, stop := start(t, environ)
	response, err := http.Get(base + "/api/v1/targets")
	if status, _ := body(t, response, err); status != http.StatusUnauthorized {
		t.Errorf("%s: the host list without a sign-in: %d", provider, status)
	}
	stop()
	output := logs.String()
	for _, line := range []string{want, `"msg":"relay targets come from the mesh","provider":"` + provider + `"`} {
		if !strings.Contains(output, line) {
			t.Errorf("%s: the log does not say %q\n%s", provider, line, output)
		}
	}
	if strings.Contains(output, meshTokenValue) || strings.Contains(output, "misconfigured") || strings.Contains(output, "SSH_TARGETS is not set") {
		t.Errorf("%s: unexpected log\n%s", provider, output)
	}
	return output
}

// TestBrokenDiscoveryFailsClosed: discovery without its gate, with another source of servers, or with the other
// mesh's gate keeps the process running and the relay shut (503 misconfigured), never wider.
func TestBrokenDiscoveryFailsClosed(t *testing.T) {
	cases := map[string][]string{
		"groups without a gate":       settings(signInSettings, []string{netBirdDiscovery}),
		"tags without a gate":         settings(signInSettings, []string{tailnetDiscovery}),
		"groups with Tailscale":       settings(signInSettings, tailnetSettings, []string{netBirdDiscovery}),
		"groups and SSH_TARGETS":      settings(signInSettings, netBirdSettings, []string{netBirdDiscovery, "SSH_TARGETS=box=100.64.0.10"}),
		"tags and SSH_TARGETS":        settings(signInSettings, tailnetSettings, []string{tailnetDiscovery, "SSH_TARGETS=box=100.64.0.10"}),
		"groups and the access API":   settings(signInSettings, netBirdSettings, []string{netBirdDiscovery, "ACCESS_API_URL=https://access.example.com", "ACCESS_API_TOKEN=static-token-0123456789"}),
		"tags and the access API":     settings(signInSettings, tailnetSettings, []string{tailnetDiscovery, "ACCESS_API_URL=https://access.example.com", "ACCESS_API_TOKEN=static-token-0123456789"}),
		"groups without the sign-in":  settings([]string{"PORT=0"}, netBirdSettings, []string{netBirdDiscovery}),
		"tags given by name, no tag:": settings(signInSettings, tailnetSettings, []string{"TAILSCALE_TARGET_TAGS=prod"}),
	}
	for name, environ := range cases {
		base, logs, stop := start(t, environ)
		for _, path := range []string{"/api/v1/targets", "/api/v1/relay?target=nb:peer-1"} {
			response, err := http.Get(base + path)
			if status, text := body(t, response, err); status != http.StatusServiceUnavailable || !strings.Contains(text, "misconfigured") {
				t.Errorf("%s: %s = %d %s", name, path, status, text)
			}
		}
		stop()
		if output := logs.String(); strings.Contains(output, meshTokenValue) || strings.Contains(output, "mesh gate on") {
			t.Errorf("%s: unexpected log\n%s", name, output)
		}
	}
}

// TestDiscoveryIsWiredThroughTheRouter: with NETBIRD_TARGET_GROUPS the host list is the fake NetBird's peers in the
// target group that the gate leaves (meshGate put access.Discovery in place), under their nb: IDs and mesh names; a
// peer of the group that is in no server group is not offered.
func TestDiscoveryIsWiredThroughTheRouter(t *testing.T) {
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.User, issuer.Extra = "ada", map[string]any{"email": "ada@example.test", "email_verified": true}
	issuerServer := httptest.NewServer(issuer.Handler())
	defer issuerServer.Close()
	issuer.URL = issuerServer.URL
	const servers, targets = "ch8i4ug6lnn4g9hqv7m0", "ch8i4ug6lnn4g9hqv7m1"
	netBird := &devauth.NetBird{
		Token: meshTokenValue,
		Users: []devauth.NetBirdUser{{ID: "u-ada", Email: "ada@example.test"}},
		Peers: []devauth.NetBirdPeer{
			{ID: "nb-device", IP: "127.0.0.1", UserID: "u-ada"},
			{ID: "nb-web", IP: "100.64.0.10", Groups: []string{servers, targets}, DNSLabel: "web.netbird.cloud"},
			{ID: "nb-stray", IP: "100.64.0.11", Groups: []string{targets}, DNSLabel: "stray.netbird.cloud"},
		},
		Reach: map[string][]string{"nb-device": {"nb-web", "nb-stray"}},
	}
	netBirdServer := httptest.NewServer(netBird.Handler())
	defer netBirdServer.Close()

	base, _, stop := start(t, []string{
		"PORT=0", "OIDC_ISSUER=" + issuer.URL, "OIDC_CLIENT_ID=" + issuer.ClientID,
		"NETBIRD_API_URL=" + netBirdServer.URL, "NETBIRD_API_TOKEN=" + meshTokenValue, "NETBIRD_SERVER_GROUPS=" + servers, "NETBIRD_TARGET_GROUPS=" + targets,
	})
	defer stop()
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/targets", nil)
	req.Header.Set("Authorization", "Bearer "+issuer.UserToken())
	response, err := http.DefaultClient.Do(req)
	status, text := body(t, response, err)
	if want := `"targets":[{"id":"nb:nb-web","name":"web","host":"100.64.0.10","port":22}]`; status != http.StatusOK || !strings.Contains(text, want) {
		t.Errorf("the host list = %d %s; want %s", status, text, want)
	}
	if calls := netBird.Calls(); calls["peers"] == 0 {
		t.Errorf("NetBird was not asked: %v", calls)
	}
}
