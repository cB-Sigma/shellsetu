package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// TestRealGatewayIssuers: in gateway mode the agents' path is the same, the relay's login tokens signed by
// WAG_GATEWAY_LOGIN_KEY: the GUIDE's agents' role in Vault and OpenBao, as written, signs a gateway agent's
// certificate.
func TestRealGatewayIssuers(t *testing.T) {
	realIssuersOrSkip(t)
	for _, v := range []vaultLike{{config.IssuerVault, "vault", "VAULT"}, {config.IssuerOpenBao, "bao", "BAO"}} {
		t.Run(v.name, func(t *testing.T) { checkRealVaultInGatewayMode(t, v) })
	}
}

func checkRealVaultInGatewayMode(t *testing.T, v vaultLike) {
	id, port := startIssuer(t, realIssuer{name: v.name, client: http.DefaultClient,
		env: func(port int) []string {
			return []string{v.env + "_DEV_ROOT_TOKEN_ID=root", fmt.Sprintf("%s_DEV_LISTEN_ADDRESS=127.0.0.1:%d", v.env, port), "SKIP_SETCAP=1"}
		},
		health: func(port int) string { return fmt.Sprintf("http://127.0.0.1:%d/v1/sys/health", port) }})
	addr := fmt.Sprintf("http://127.0.0.1:%d", port)
	g := gatewayRelayOn(t, func(principal string) certs.Issuer {
		return certs.NewVault(certs.VaultOptions{Name: v.name, Addr: addr, JWTMount: guideVaultMount, JWTRole: guideVaultRole,
			SignPath: guideVaultSignPath, Principals: principal, KeyIDFromUser: true})
	})
	recipe := guideBlock(t, "The agents' role in Vault or OpenBao", g.server.URL)
	if v.cli != "vault" {
		recipe = regexp.MustCompile(`(?m)\bvault (auth|write|secrets|policy|read)\b`).ReplaceAllString(recipe, v.cli+" $1")
	}
	docker(t, recipe, "exec", "-i", "-e", v.env+"_ADDR="+addr, "-e", v.env+"_TOKEN=root", id, "sh", "-eu")
	if principals := g.signedFor(t, g.agentToken(t, nil)); strings.Join(principals, ",") != "agent-deploy" {
		t.Errorf("principals %v\n%s", principals, g.logs)
	}
}

// gatewayRelayOn is a relay in gateway mode serving on a listener the issuer reaches, with a login key, its agents'
// path on perAgent's issuers and WAG_ISSUER_AUDIENCE the GUIDE's.
func gatewayRelayOn(t *testing.T, perAgent func(string) certs.Issuer) *gatewayRelay {
	t.Helper()
	gatewayServer := httptest.NewUnstartedServer(nil)
	gatewayServer.StartTLS()
	t.Cleanup(gatewayServer.Close)
	gateway, _ := devauth.NewGateway(gatewayServer.URL, true)
	gatewayServer.Config.Handler = gateway.Handler()
	listener := relayListener(t)
	relay := "http://" + listener.Addr().String()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	logs := &syncBuffer{}
	settings := &config.WAGGateway{Issuer: gatewayServer.URL, JWKSURL: gatewayServer.URL + "/jwks.json", Audiences: []string{testResource},
		RelayIssuer: relay, LoginKey: config.RelaySigningKey{Source: config.KeySourceFile, Private: config.NewSigningKey(key)},
		Agents: []config.WAGAgent{{Name: "deploy", Registration: "managed", AgentID: "agent-1", Principal: "agent-deploy", Targets: []string{"web-*"}}}}
	authority, err := agentauth.NewGateway(settings, gatewayServer.Client(), agentauth.Options{Logger: newLogger(logs)})
	if err != nil {
		t.Fatal(err)
	}
	access := &Access{Verifier: refuseEveryone{}, Certificates: certs.NewService(perAgent(""), newLogger(logs)),
		Agents:            &AgentPolicy{Targets: []string{"web-*"}, MaxSession: time.Minute, MaxPerPerson: 4, MaxSessions: 10, TicketsPerMinute: 4, CertificatesPerMinute: 6},
		AgentCertificates: certs.NewService(agentauth.NewCertificateIssuer(authority, guideAudience, perAgent(""), perAgent), newLogger(logs)), AgentCertificatesWAGOnly: true}
	server := httptest.NewUnstartedServer(NewRouter(Deps{Logger: newLogger(logs), Relay: NewRelay(newLogger(logs), nil, 8, nil), Access: access, WAG: authority}))
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return &gatewayRelay{agentWorld: &agentWorld{relay: relay, authority: authority, access: access, server: server, logs: logs}, gateway: gateway}
}
