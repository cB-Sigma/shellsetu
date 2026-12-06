package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// The agent settings through the real configuration and startup (S1-S3, S8, S11, S16 of the agent-access design):
// the relay is started as a container is, with a development issuer, SSH_TARGETS c and b, and the agent app.
const (
	relayHost   = "relay.test"
	relayOrigin = "https://" + relayHost
	agentApp    = "agent-app"
	cliApp      = "cli-app"
	agentsOff   = "agent access is off until it is fixed"
)

// agentServer is the relay as started from environ, and the issuer its tokens come from.
type agentServer struct {
	t      *testing.T
	base   string
	logs   *syncBuffer
	issuer *devauth.Issuer
}

// startAgents starts the relay with sign-in, the command-line and agent clients, and more settings.
func startAgents(t *testing.T, more ...string) *agentServer {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(issuer.Handler())
	t.Cleanup(server.Close)
	issuer.URL = server.URL
	environ := append([]string{
		"OIDC_ISSUER=" + issuer.URL, "OIDC_CLIENT_ID=" + issuer.ClientID, "PUBLIC_HOST=" + relayHost,
		"OIDC_CLI_CLIENT_ID=" + cliApp, "OIDC_AGENT_CLIENT_ID=" + agentApp, "OIDC_AGENT_ROLE=Agent",
		"SSH_TARGETS=c=10.1.0.5,b=10.1.0.7",
	}, more...)
	base, logs := startUntilCleanup(t, environ...)
	return &agentServer{t: t, base: base, logs: logs, issuer: issuer}
}

// token is a token of the test person for the relay's origin from client, with the agent role.
func (a *agentServer) token(client string) string {
	claims := a.issuer.Claims(a.issuer.User, relayOrigin, time.Hour)
	claims["azp"], claims["roles"] = client, []string{"Agent"}
	return a.issuer.Sign(claims)
}

// ticket asks for a ticket for target as client, saying kind, and returns the status and the refusal's code.
func (a *agentServer) ticket(client, target, kind string) (int, string) {
	a.t.Helper()
	request, _ := http.NewRequest(http.MethodPost, a.base+"/api/v1/relay/tickets", strings.NewReader(`{"target":"`+target+`","clientKind":"`+kind+`"}`))
	request.Host = relayHost
	request.Header.Set("Authorization", "Bearer "+a.token(client))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		a.t.Fatal(err)
	}
	defer response.Body.Close()
	var refusal struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(response.Body).Decode(&refusal)
	return response.StatusCode, refusal.Code
}

func (a *agentServer) expect(client, target, kind string, wantStatus int, wantCode string) {
	a.t.Helper()
	if status, code := a.ticket(client, target, kind); status != wantStatus || code != wantCode {
		a.t.Errorf("%s asking for %s as %s: %d %q, want %d %q\n%s", client, target, kind, status, code, wantStatus, wantCode, a.logs)
	}
}

// S1: agent access is off by default, for the agent app and for a person whose client says agent.
func TestAgentsAreOffByDefault(t *testing.T) {
	a := startAgents(t)
	a.expect(agentApp, "c", "agent", http.StatusForbidden, "agent_access_off")
	a.expect(cliApp, "c", "agent", http.StatusForbidden, "agent_access_off")
	a.expect(cliApp, "c", "cli", http.StatusOK, "")
}

// S2, S3, S5: on, with AGENT_TARGETS=c: c is allowed, b refused, whatever the agent app's client says.
func TestAgentTargetsFromTheSettings(t *testing.T) {
	a := startAgents(t, "AGENT_ACCESS=on", "AGENT_TARGETS=c")
	a.expect(agentApp, "c", "agent", http.StatusOK, "")
	a.expect(agentApp, "b", "agent", http.StatusForbidden, "agent_target_not_allowed")
	a.expect(agentApp, "b", "cli", http.StatusForbidden, "agent_target_not_allowed")
	a.expect(agentApp, "c", "browser", http.StatusBadRequest, "client_kind_invalid")
	a.expect(cliApp, "b", "cli", http.StatusOK, "")
	waitForLog(t, a.logs, `"msg":"agent access is on"`)
	waitForLog(t, a.logs, `"msg":"agents log in as the person`)
	request, _ := http.NewRequest(http.MethodGet, a.base+"/api/v1/config", nil)
	request.Host = relayHost
	response, err := http.DefaultClient.Do(request)
	if status, text := body(t, response, err); status != http.StatusOK || !strings.Contains(text, `"agentClientId":"`+agentApp+`"`) {
		t.Errorf("config: %d %s", status, text)
	}
}

// S8, S16: an agent setting that cannot be used leaves agents off, with a warning, and the rest of the relay works.
func TestUnusableAgentSettingsLeaveAgentsOff(t *testing.T) {
	cases := map[string][]string{
		"networks outside SSH_ALLOWED_NETWORKS": {"SSH_ALLOWED_NETWORKS=10.1.0.0/16", "AGENT_ALLOWED_NETWORKS=10.9.0.0/24"},
		"a session limit that is not one":       {"AGENT_MAX_SESSION=abc"},
		"a session limit of zero":               {"AGENT_MAX_SESSION=0"},
		"a session limit over 8h":               {"AGENT_MAX_SESSION=9h"},
		"a target pattern that is not one":      {"AGENT_TARGETS=["},
		"loopback networks":                     {"AGENT_ALLOWED_NETWORKS=127.0.0.0/8"},
		"a limit that is not a number":          {"AGENT_MAX_SESSIONS_PER_PERSON=many"},
	}
	for name, settings := range cases {
		t.Run(name, func(t *testing.T) {
			a := startAgents(t, append([]string{"AGENT_ACCESS=on", "AGENT_TARGETS=c"}, settings...)...)
			a.expect(agentApp, "c", "agent", http.StatusForbidden, "agent_access_off")
			a.expect(cliApp, "c", "cli", http.StatusOK, "")
			waitForLog(t, a.logs, agentsOff)
		})
	}
}

// S16: OIDC_AGENT_ROLE without OIDC_AGENT_CLIENT_ID leaves agents off.
func TestAnAgentRoleWithoutTheAgentAppLeavesAgentsOff(t *testing.T) {
	_, logs := startUntilCleanup(t, "OIDC_ISSUER=http://127.0.0.1:1/t", "OIDC_CLIENT_ID=page", "AGENT_ACCESS=on", "OIDC_AGENT_ROLE=Agent")
	waitForLog(t, logs, "OIDC_AGENT_ROLE is set without OIDC_AGENT_CLIENT_ID: "+agentsOff)
}

// S11: without sign-in, AGENT_ACCESS=on is warned about and changes nothing: the trial's servers for anyone.
func TestAgentsWithoutSignInChangeNothing(t *testing.T) {
	base, logs := startUntilCleanup(t, "SSH_TARGETS=c=10.1.0.5", "AGENT_ACCESS=on", "AGENT_TARGETS=none")
	waitForLog(t, logs, "AGENT_ACCESS=on needs sign-in")
	if status, text := get(t, base+"/api/v1/targets"); status != http.StatusOK || !strings.Contains(text, `"id":"c"`) {
		t.Errorf("targets: %d %s", status, text)
	}
	if strings.Contains(logs.String(), `"msg":"agent access is on"`) {
		t.Errorf("agents are on without sign-in\n%s", logs)
	}
}

// Without an agent app, agent access is warned to bind cooperative clients only; with one it is not.
func TestAgentsWithoutAnAgentAppAreWarnedAbout(t *testing.T) {
	a := startAgents(t, "AGENT_ACCESS=on", "AGENT_TARGETS=c", "OIDC_AGENT_CLIENT_ID=", "OIDC_AGENT_ROLE=")
	waitForLog(t, a.logs, "agent access binds cooperative clients only")
	a.expect(cliApp, "b", "agent", http.StatusForbidden, "agent_target_not_allowed")
	b := startAgents(t, "AGENT_ACCESS=on", "AGENT_TARGETS=c")
	// Answering a ticket means startup, where the warning would be, is over.
	b.expect(agentApp, "c", "agent", http.StatusOK, "")
	if strings.Contains(b.logs.String(), "cooperative clients only") {
		t.Errorf("warned with an agent app\n%s", b.logs)
	}
}
