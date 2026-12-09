package agentauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// fakeSigner stands in for the gateway's POST /ssh/sign: it signs the key for the principals asked (or, with extra,
// one more), valid for lifetime, and refuses with status when that is set.
type fakeSigner struct {
	ca       ssh.Signer
	extra    string
	lifetime time.Duration
	status   int
	token    string
}

func (f *fakeSigner) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	f.token = strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`{"error":"access_denied","error_description":"the agent's policy does not allow SSH certificates"}`))
		return
	}
	var body struct {
		PublicKey  string   `json:"public_key"`
		Principals []string `json:"principals"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)
	key, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
	principals := body.Principals
	if f.extra != "" {
		principals = append(principals, f.extra)
	}
	certificate := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "wag:agents:x", ValidPrincipals: principals,
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(f.lifetime).Unix())}
	_ = certificate.SignCert(rand.Reader, f.ca)
	_ = json.NewEncoder(w).Encode(map[string]string{"certificate": string(ssh.MarshalAuthorizedKey(certificate))})
}

// signingGatewayWorld is the gateway world whose gateway also signs, with signer.
func signingGatewayWorld(t *testing.T, signer *fakeSigner) *gatewayWorld {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGateway(server.URL, true)
	mux := http.NewServeMux()
	mux.Handle("/", gateway.Handler())
	mux.Handle("POST /ssh/sign", signer)
	server.Config.Handler = mux
	return startGatewayWorld(t, gateway, server, nil)
}

func TestTheGatewaySignsOnlyWhatTheMappingAllows(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(private)
	signer := &fakeSigner{ca: ca, lifetime: 4 * time.Minute}
	w := signingGatewayWorld(t, signer)
	issuer := NewGatewaySSHIssuer(w.authority, w.authority.gateway.keys.client)
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	agentToken, personToken := w.agentToken(t, nil), w.personToken(t, nil)
	agent := certs.Request{IDToken: agentToken, PublicKey: key, User: "wag:deploy", Agent: &certs.Agent{Name: "deploy"}}
	person := certs.Request{IDToken: personToken, PublicKey: key, User: "ada", Client: "app-1"}
	for name, request := range map[string]certs.Request{"agent": agent, "person": person} {
		certificate, err := issuer.Sign(context.Background(), request)
		if err != nil || signer.token != request.IDToken {
			t.Fatalf("%s: %v", name, err)
		}
		want := map[string]string{"agent": "agent-deploy", "person": "ops"}[name]
		if strings.Join(certificate.ValidPrincipals, ",") != want {
			t.Errorf("%s: principals %v", name, certificate.ValidPrincipals)
		}
	}
	refusals := map[string]func(){
		"a principal beyond the mapping": func() { signer.extra = "root" },
		"a certificate that outlives the token": func() {
			signer.extra, signer.lifetime = "", time.Hour
		},
		"the gateway's refusal": func() { signer.lifetime, signer.status = 4*time.Minute, http.StatusForbidden },
	}
	for _, name := range []string{"a principal beyond the mapping", "a certificate that outlives the token", "the gateway's refusal"} {
		refusals[name]()
		var refused *certs.Refused
		if _, err := issuer.Sign(context.Background(), agent); !errors.As(err, &refused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	signer.status = 0
	for name, request := range map[string]certs.Request{
		"another agent":           {IDToken: agentToken, PublicKey: key, Agent: &certs.Agent{Name: "backup"}},
		"another person":          {IDToken: personToken, PublicKey: key, User: "bob", Client: "app-1"},
		"an agent's token as one": {IDToken: agentToken, PublicKey: key, User: "ada", Client: "app-1"},
		"no one":                  {IDToken: agentToken, PublicKey: key},
	} {
		if _, err := issuer.Sign(context.Background(), request); err == nil {
			t.Errorf("%s was signed", name)
		}
	}
}
