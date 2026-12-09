package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

func TestToolCallsAtOnceInASessionAreLimited(t *testing.T) {
	relay := newFakeRelay(t)
	relay.targetsGate = make(chan struct{})
	w := newWorldWith(t, relay, func(s *Settings) { s.MaxConcurrentCalls = 1 })
	session, err := w.connect(t, relay.token(t, w.resource, "deploy", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_servers"})
		first <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for relay.shownCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_servers"})
	if err == nil && result.IsError {
		err = errorText(result)
	}
	if err == nil || !strings.Contains(err.Error(), "too many tool calls at once") {
		t.Errorf("a second call at once: %v", err)
	}
	close(relay.targetsGate)
	if err := <-first; err != nil {
		t.Errorf("the first call: %v", err)
	}
	if !strings.Contains(w.logged(), "tool=list_servers target=\"\" outcome=refused") {
		t.Errorf("log: %s", w.logged())
	}
}

func (r *fakeRelay) shownCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.shown)
}

func TestARequestThatMakesNoSessionGivesItsPlaceBack(t *testing.T) {
	w := newWorld(t, func(s *Settings) { s.MaxSessionsPerAgent = 1 })
	token := w.relay.token(t, w.resource, "deploy", nil, nil)
	req, _ := http.NewRequest(http.MethodPost, w.resource, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode < 400 {
		t.Fatalf("a malformed request: %d", response.StatusCode)
	}
	if _, err := w.connect(t, token); err != nil {
		t.Errorf("the place was kept: %v", err)
	}
}

func TestTheLogNamesOnlyKnownToolsAndShortTargets(t *testing.T) {
	w := newWorld(t, nil)
	session, err := w.connect(t, w.relay.token(t, w.resource, "deploy", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = session.CallTool(context.Background(), &mcp.CallToolParams{Name: "made\nup tool"})
	if logged := w.logged(); strings.Contains(logged, "made") || !strings.Contains(logged, "tool=unknown") {
		t.Errorf("log: %s", logged)
	}
	long := strings.Repeat("é", 200)
	arguments, _ := json.Marshal(map[string]string{"server": long})
	if target := targetOf(arguments); len(target) > logTargetLimit || !strings.HasPrefix(long, target) || len(target) < logTargetLimit-1 {
		t.Errorf("%d bytes", len(target))
	}
	if toolName("run_command") != "run_command" || toolName("other") != "unknown" {
		t.Error("tool names")
	}
}

func TestOnlyTheSessionsAgentsTokenIsTaken(t *testing.T) {
	session := &agentSession{agent: "wag:deploy"}
	call := func(info *auth.TokenInfo) *mcp.CallToolRequest {
		return &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "list_servers"}, Extra: &mcp.RequestExtra{TokenInfo: info}}
	}
	for name, request := range map[string]*mcp.CallToolRequest{
		"no token":        {Params: &mcp.CallToolParamsRaw{}},
		"another agent's": call(&auth.TokenInfo{UserID: "wag:backup", Extra: map[string]any{extraToken: "theirs"}}),
		"no raw token":    call(&auth.TokenInfo{UserID: "wag:deploy"}),
	} {
		if err := session.takeToken(request); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if token, err := session.currentToken(context.Background()); err == nil || token != "" {
		t.Errorf("a token was kept: %q", token)
	}
	if err := session.takeToken(call(&auth.TokenInfo{UserID: "wag:deploy", Extra: map[string]any{extraToken: "mine"}})); err != nil {
		t.Fatal(err)
	}
	if token, _ := session.currentToken(context.Background()); token != "mine" {
		t.Errorf("kept %q", token)
	}
}

func TestEachAgentTrustsHostKeysOfItsOwn(t *testing.T) {
	w := newWorld(t, nil)
	deploy, backup := w.service.knownHostsOf("wag:deploy"), w.service.knownHostsOf("wag:backup")
	if deploy == backup || w.service.knownHostsOf("wag:deploy") != deploy {
		t.Fatal("the agents share known hosts, or one agent has two")
	}
	key := sshclient.HostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:first", PublicKey: "AAAA"}
	if err := deploy.Trust("web-1", key); err != nil {
		t.Fatal(err)
	}
	if verdict, _, _ := backup.Check("web-1", key); verdict == "trusted" {
		t.Error("what one agent trusted first is trusted for another")
	}
}

func TestTheRelayAndTheHostAreNormalised(t *testing.T) {
	settings := Settings{Relay: "ssh.example.com", Resource: "https://mcp.example.com/mcp", Listen: "127.0.0.1:0"}.WithDefaults()
	if settings.Relay != "https://ssh.example.com" || settings.AuthorizationServer != "https://ssh.example.com" {
		t.Errorf("%q %q", settings.Relay, settings.AuthorizationServer)
	}
	bare := newWorld(t, func(s *Settings) { s.Relay = strings.TrimPrefix(s.Relay, "http://") })
	if response := bare.post(t, "/mcp", bare.relay.token(t, bare.resource, "deploy", nil, nil), nil); response.StatusCode != http.StatusOK {
		t.Errorf("a relay given without its scheme: %d", response.StatusCode)
	}
	for host, want := range map[string]string{"MCP.Example.com": "mcp.example.com", "mcp.example.com:443": "mcp.example.com", "mcp.example.com:8443": "mcp.example.com:8443"} {
		if got := canonicalHost(host, "https://mcp.example.com/mcp"); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
	for _, resource := range []string{"https://mcp.example.com/.well-known", "https://mcp.example.com/.well-known/mcp"} {
		if err := (Settings{Relay: "https://ssh.example.com", Resource: resource, Listen: "127.0.0.1:0"}).WithDefaults().Check(); err == nil {
			t.Errorf("%s was taken", resource)
		}
	}
}

// errorText is a tool's error answer as an error.
func errorText(result *mcp.CallToolResult) error {
	text := ""
	for _, content := range result.Content {
		if t, ok := content.(*mcp.TextContent); ok {
			text += t.Text
		}
	}
	return errors.New(text)
}

func TestTheKnownHostsOfAgentsWithoutSessionsAreForgotten(t *testing.T) {
	w := newWorld(t, nil)
	session, err := w.connect(t, w.relay.token(t, w.resource, "deploy", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	kept, gone := w.service.knownHostsOf("wag:deploy"), w.service.knownHostsOf("wag:backup")
	w.service.Prune()
	if w.service.knownHostsOf("wag:deploy") != kept {
		t.Error("an agent with a session lost its known hosts")
	}
	if w.service.knownHostsOf("wag:backup") == gone {
		t.Error("an agent without a session kept its known hosts")
	}
	_ = session.Close()
}
