package certs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestOnlyTheAgentsRoleIsAskedForAKeyID: KeyIDFromUser asks for the request's User as key_id (the agents' role, which
// allows user key IDs); without it nothing is asked and the role's own key ID stands.
func TestOnlyTheAgentsRoleIsAskedForAKeyID(t *testing.T) {
	for asked, want := range map[bool]string{true: "wag:deploy", false: ""} {
		var signed map[string]string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/login"):
				_, _ = w.Write([]byte(`{"auth":{"client_token":"t"}}`))
			case strings.HasSuffix(r.URL.Path, "/sign/agents"):
				_ = json.NewDecoder(r.Body).Decode(&signed)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":["stop here"]}`))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		vault := NewVault(VaultOptions{Addr: server.URL, JWTMount: "jwt-agents", JWTRole: "agents", SignPath: "ssh/sign/agents", KeyIDFromUser: asked})
		_, _ = vault.Sign(context.Background(), Request{IDToken: "token", User: "wag:deploy", PublicKey: testSigner(t).PublicKey()})
		server.Close()
		if signed == nil || signed["key_id"] != want {
			t.Errorf("KeyIDFromUser %v: asked %v", asked, signed)
		}
	}
}
