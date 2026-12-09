package agentauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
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
	// extensions and critical are the certificate's (permit-pty when nil); host signs a host certificate; otherKey
	// signs another key than the one asked for.
	extensions, critical map[string]string
	host, otherKey       bool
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
	if f.otherKey {
		other, _, _ := ed25519.GenerateKey(rand.Reader)
		key, _ = ssh.NewPublicKey(other)
	}
	principals := body.Principals
	if f.extra != "" {
		principals = append(principals, f.extra)
	}
	extensions := f.extensions
	if extensions == nil {
		extensions = map[string]string{"permit-pty": ""}
	}
	certType := uint32(ssh.UserCert)
	if f.host {
		certType = ssh.HostCert
	}
	certificate := &ssh.Certificate{Key: key, CertType: certType, KeyId: "wag:agents:x", ValidPrincipals: principals,
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(f.lifetime).Unix()),
		Permissions: ssh.Permissions{Extensions: extensions, CriticalOptions: f.critical}}
	_ = certificate.SignCert(rand.Reader, f.ca)
	_ = json.NewEncoder(w).Encode(map[string]string{"certificate": string(ssh.MarshalAuthorizedKey(certificate))})
}

// signingGatewayWorld is the gateway world whose gateway also signs, with signer.
func signingGatewayWorld(t *testing.T, signer *fakeSigner, change ...func(*config.WAGGateway)) *gatewayWorld {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGateway(server.URL, true)
	mux := http.NewServeMux()
	mux.Handle("/", gateway.Handler())
	mux.Handle("POST /ssh/sign", signer)
	server.Config.Handler = mux
	var changed func(*config.WAGGateway)
	if len(change) > 0 {
		changed = change[0]
	}
	return startGatewayWorld(t, gateway, server, changed)
}

func TestTheGatewaySignsOnlyWhatTheMappingAllows(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(private)
	signer := &fakeSigner{ca: ca, lifetime: 4 * time.Minute}
	w := signingGatewayWorld(t, signer)
	issuer := NewGatewaySSHIssuer(w.authority, w.authority.gateway.keys.client, GatewaySSHOptions{})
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
		"another client":          {IDToken: personToken, PublicKey: key, User: "ada", Client: "app-2"},
		"an agent's token as one": {IDToken: agentToken, PublicKey: key, User: "ada", Client: "app-1"},
		"no one":                  {IDToken: agentToken, PublicKey: key},
	} {
		if _, err := issuer.Sign(context.Background(), request); err == nil {
			t.Errorf("%s was signed", name)
		}
	}
}

func TestEachGatewayUserHasItsOwnPrincipals(t *testing.T) {
	w := newGatewayWorld(t, true, func(cfg *config.WAGGateway) {
		cfg.People = append(cfg.People, config.GatewayPerson{User: "ada-entra", RelayUser: "ada", Principals: []string{"readonly"}})
	})
	for user, want := range map[string]string{"ada-gw": "ops", "ada-entra": "readonly"} {
		token, _ := w.gateway.PersonToken(user, "app-1", "corp", devauth.GatewayToken{Audience: testResource})
		person, err := w.authority.VerifyPersonToken(token)
		if err != nil || person.User != "ada" || strings.Join(person.Principals, ",") != want {
			t.Errorf("%s: %+v %v", user, person, err)
		}
	}
}

// fakeCA is a fresh Ed25519 CA.
func fakeCA(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(private)
	return ca
}

func TestACertificateFromTheGatewayIsOnlyWhatTheRelayGrants(t *testing.T) {
	ca := fakeCA(t)
	signer := &fakeSigner{ca: ca, lifetime: 4 * time.Minute}
	w := signingGatewayWorld(t, signer)
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	agent := certs.Request{IDToken: w.agentToken(t, nil), PublicKey: key, User: "wag:deploy", Agent: &certs.Agent{Name: "deploy"}}
	issuer := func(options GatewaySSHOptions) *GatewaySSHIssuer {
		return NewGatewaySSHIssuer(w.authority, w.authority.gateway.keys.client, options)
	}
	cases := map[string]struct {
		set     func()
		options GatewaySSHOptions
		ok      bool
	}{
		"permit-pty only":                {func() {}, GatewaySSHOptions{}, true},
		"port forwarding not granted":    {func() { signer.extensions = map[string]string{"permit-port-forwarding": ""} }, GatewaySSHOptions{}, false},
		"port forwarding opted into":     {func() { signer.extensions = map[string]string{"permit-port-forwarding": ""} }, GatewaySSHOptions{Extensions: []string{"permit-port-forwarding"}}, true},
		"agent forwarding":               {func() { signer.extensions = map[string]string{"permit-agent-forwarding": ""} }, GatewaySSHOptions{}, false},
		"a forced command":               {func() { signer.critical = map[string]string{"force-command": "/bin/true"} }, GatewaySSHOptions{}, false},
		"source-address, which narrows":  {func() { signer.critical = map[string]string{"source-address": "192.0.2.1/32"} }, GatewaySSHOptions{}, true},
		"the pinned CA":                  {func() {}, GatewaySSHOptions{CAKey: ca.PublicKey()}, true},
		"another CA than the pinned one": {func() {}, GatewaySSHOptions{CAKey: fakeCA(t).PublicKey()}, false},
		"a host certificate":             {func() { signer.host = true }, GatewaySSHOptions{}, false},
		"another key":                    {func() { signer.otherKey = true }, GatewaySSHOptions{}, false},
		"the gateway's 400 (an RSA key)": {func() { signer.status = http.StatusBadRequest }, GatewaySSHOptions{}, false},
	}
	for name, c := range cases {
		signer.extensions, signer.critical, signer.host, signer.otherKey, signer.status = nil, nil, false, false, 0
		c.set()
		_, err := issuer(c.options).Sign(context.Background(), agent)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		var refused *certs.Refused
		if name == "the gateway's 400 (an RSA key)" && !errors.As(err, &refused) {
			t.Errorf("a 400 is the gateway's refusal, not an outage: %v", err)
		}
	}
}

func TestTheGatewaysSigningIsCheckedAndFollowsNoRedirect(t *testing.T) {
	routes := map[string]int{"/ssh/sign": http.StatusMethodNotAllowed}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		status, ok := routes[req.URL.Path]
		if !ok {
			status = http.StatusNotFound
		}
		if status == http.StatusTemporaryRedirect {
			http.Redirect(w, req, "http://192.0.2.1/ssh/sign", status)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	w := newGatewayWorld(t, true, nil)
	w.authority.gateway.issuer = server.URL
	issuer := NewGatewaySSHIssuer(w.authority, server.Client(), GatewaySSHOptions{})
	if err := issuer.Check(context.Background()); err != nil {
		t.Errorf("405 is a signing route: %v", err)
	}
	routes["/ssh/sign"] = http.StatusNotFound
	if err := issuer.Check(context.Background()); err == nil {
		t.Error("404 passed for a signing route")
	}
	routes["/ssh/sign"] = http.StatusTemporaryRedirect
	if err := issuer.Check(context.Background()); err == nil {
		t.Error("a redirect was followed")
	}
}

func TestACertificateWhoseSignatureFailsIsNoCertificate(t *testing.T) {
	ca := fakeCA(t)
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	certificate := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"ops"},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(time.Minute).Unix())}
	_ = certificate.SignCert(rand.Reader, ca)
	good := string(ssh.MarshalAuthorizedKey(certificate))
	if _, err := (GatewaySSHOptions{Extensions: []string{"permit-pty"}}).check(good, key, []string{"ops"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("a good certificate: %v", err)
	}
	certificate.ValidPrincipals = []string{"ops", "root"}
	if _, err := (GatewaySSHOptions{}).check(string(ssh.MarshalAuthorizedKey(certificate)), key, []string{"ops", "root"}, time.Now().Add(time.Minute)); err == nil {
		t.Error("a certificate changed after it was signed was taken")
	}
	certificate.ValidPrincipals, certificate.ValidBefore = []string{"ops"}, ssh.CertTimeInfinity
	_ = certificate.SignCert(rand.Reader, ca)
	if _, err := (GatewaySSHOptions{}).check(string(ssh.MarshalAuthorizedKey(certificate)), key, []string{"ops"}, time.Now().Add(time.Minute)); err == nil {
		t.Error("a certificate valid forever was taken")
	}
}

// gatewayAsked is what the fake gateway was last asked to sign for.
type gatewayAsked struct {
	*fakeSigner
	principals []string
}

func (g *gatewayAsked) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Principals []string `json:"principals"`
	}
	raw, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(raw, &body)
	g.principals = body.Principals
	req.Body = io.NopCloser(bytes.NewReader(raw))
	g.fakeSigner.ServeHTTP(w, req)
}

func TestTheGatewayIsAskedOnlyForThePrincipalsAskedThatTheMappingAllows(t *testing.T) {
	signer := &gatewayAsked{fakeSigner: &fakeSigner{ca: fakeCA(t), lifetime: 4 * time.Minute}}
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	t.Cleanup(server.Close)
	gateway, _ := devauth.NewGateway(server.URL, true)
	mux := http.NewServeMux()
	mux.Handle("/", gateway.Handler())
	mux.Handle("POST /ssh/sign", signer)
	server.Config.Handler = mux
	w := startGatewayWorld(t, gateway, server, func(cfg *config.WAGGateway) { cfg.People[0].Principals = []string{"ops", "readonly"} })
	issuer := NewGatewaySSHIssuer(w.authority, w.authority.gateway.keys.client, GatewaySSHOptions{})
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	person := certs.Request{IDToken: w.personToken(t, nil), PublicKey: key, User: "ada", Client: "app-1"}
	agent := certs.Request{IDToken: w.agentToken(t, nil), PublicKey: key, User: "wag:deploy", Agent: &certs.Agent{Name: "deploy"}}
	signed := []struct {
		request certs.Request
		asked   []string
		want    string
	}{
		{person, nil, "ops,readonly"},
		{person, []string{"readonly", "root"}, "readonly"},
		{agent, nil, "agent-deploy"},
		{agent, []string{"agent-deploy"}, "agent-deploy"},
	}
	for _, c := range signed {
		c.request.Principals = c.asked
		signer.principals = nil
		certificate, err := issuer.Sign(context.Background(), c.request)
		if err != nil || strings.Join(signer.principals, ",") != c.want || strings.Join(certificate.ValidPrincipals, ",") != c.want {
			t.Errorf("asked %v: the gateway was asked for %v: %v", c.asked, signer.principals, err)
		}
	}
	// Nothing asked that the mapping allows is a refusal, never a request for no principals (every account, in OpenSSH).
	for name, c := range map[string]struct {
		request certs.Request
		asked   []string
	}{"a person": {person, []string{"root"}}, "an agent": {agent, []string{"root"}}} {
		c.request.Principals = c.asked
		signer.principals = []string{"untouched"}
		var refused *certs.Refused
		if _, err := issuer.Sign(context.Background(), c.request); !errors.As(err, &refused) || signer.principals[0] != "untouched" {
			t.Errorf("%s asking only for root: %v, and the gateway was asked for %v", name, err, signer.principals)
		}
	}
}

func TestAPersonMappedToNoPrincipalsIsNeverAskedFor(t *testing.T) {
	signer := &fakeSigner{ca: fakeCA(t), lifetime: 4 * time.Minute}
	w := signingGatewayWorld(t, signer, func(cfg *config.WAGGateway) { cfg.People[0].Principals = nil })
	issuer := NewGatewaySSHIssuer(w.authority, w.authority.gateway.keys.client, GatewaySSHOptions{})
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	signer.token = "untouched"
	_, err := issuer.Sign(context.Background(), certs.Request{IDToken: w.personToken(t, nil), PublicKey: key, User: "ada", Client: "app-1"})
	if err == nil || signer.token != "untouched" {
		t.Errorf("a person with no principals: %v, and the gateway was asked", err)
	}
}

func TestACertificateFromTheGatewayLivesNoLongerThanTheRelaysOwn(t *testing.T) {
	signer := &fakeSigner{ca: fakeCA(t), lifetime: 4 * time.Minute}
	w := signingGatewayWorld(t, signer)
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	agent := certs.Request{IDToken: w.agentToken(t, nil), PublicKey: key, User: "wag:deploy", Agent: &certs.Agent{Name: "deploy"}}
	for lifetime, ok := range map[time.Duration]bool{0: true, time.Hour: true, 2 * time.Minute: false} {
		issuer := NewGatewaySSHIssuer(w.authority, w.authority.gateway.keys.client, GatewaySSHOptions{MaxLifetime: lifetime})
		_, err := issuer.Sign(context.Background(), agent)
		if (err == nil) != ok {
			t.Errorf("a 4-minute certificate under a %v lifetime: %v", lifetime, err)
		}
	}
	if issuer := NewGatewaySSHIssuer(w.authority, nil, GatewaySSHOptions{}); issuer.options.MaxLifetime != DefaultGatewayCertificateLifetime {
		t.Errorf("the default lifetime: %v", issuer.options.MaxLifetime)
	}
}
