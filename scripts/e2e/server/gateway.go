package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
)

// Gateway mode (-wag-gateway): the relay takes a wag-gateway's tokens and issues none. The gateway is a stand-in
// (internal/devauth.Gateway) in this process, signing EdDSA tokens of the documented shapes, served over TLS on
// loopback with a certificate of its own (written to a file the suite gives the MCP service to trust). Its agent
// agent-1 of registration e2e-platform is the relay's deploy (agentbox, agent-deploy); its user ada-gw is the
// person ada, whose certificates the relay's own CA signs for root.
const (
	gatewayRegistration = "e2e-platform"
	gatewayUser         = "ada-gw"
	gatewayProvider     = "e2e-idp"
)

// newGatewayRelay builds gateway mode for the relay at origin, whose MCP service is resource. Its line says where the
// gateway is, where its tokens are minted (GET <mint>/agent?resource=… and <mint>/person?resource=…&client=…) and
// where its TLS certificate is.
func newGatewayRelay(origin, resource, caKeyFile string, logger *slog.Logger) (*wagRelay, error) {
	ca, err := readCA(caKeyFile)
	if err != nil {
		return nil, err
	}
	issuer, client, certFile, listener, err := gatewayTLS()
	if err != nil {
		return nil, err
	}
	gateway, err := devauth.NewGateway(issuer, true)
	if err != nil {
		return nil, err
	}
	go func() { _ = http.Serve(listener, gateway.Handler()) }()
	settings := &config.WAGGateway{Issuer: issuer, JWKSURL: issuer + "/jwks.json", Audiences: []string{resource}, RelayIssuer: origin,
		Agents: []config.WAGAgent{{Name: "deploy", Registration: gatewayRegistration, AgentID: wagAgentID, Principal: wagPrincipal, Targets: []string{wagTarget}}},
		People: []config.GatewayPerson{{User: gatewayUser, RelayUser: "ada"}}}
	authority, err := agentauth.NewGateway(settings, client, agentauth.Options{Logger: logger})
	if err != nil {
		return nil, err
	}
	mint, err := serve(gatewayMinter(gateway))
	if err != nil {
		return nil, err
	}
	perAgent := func(principal string) certs.Issuer {
		var principals []string
		if principal != "" {
			principals = []string{principal}
		}
		return certs.NewLocal(certs.LocalOptions{Signer: ca, TTL: 5 * time.Minute, Principals: principals})
	}
	access := &httpapi.Access{
		Verifier: noPeople{},
		Instance: "e2e-gateway-relay",
		Agents: &httpapi.AgentPolicy{Targets: []string{wagTarget, "dev"}, MaxSession: 10 * time.Minute, MaxPerPerson: 8, MaxSessions: 16,
			TicketsPerMinute: 60, CertificatesPerMinute: 30},
		Certificates:             certs.NewService(perAgent(""), logger),
		AgentCertificates:        certs.NewService(agentauth.NewCertificateIssuer(authority, "", perAgent(""), perAgent), logger),
		AgentCertificatesWAGOnly: true,
		ClientCertificates:       certs.NewService(agentauth.NewPersonCertificateIssuer(authority, "", nil, perAgent(idjagPrincipal)), logger),
	}
	return &wagRelay{authority: authority, access: access, line: "gateway " + issuer + " " + mint + " " + certFile}, nil
}

// gatewayMinter mints the gateway's tokens for the suite.
func gatewayMinter(gateway *devauth.Gateway) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent", func(w http.ResponseWriter, req *http.Request) {
		token, err := gateway.AgentToken(gatewayRegistration, "wimse://e2e/agent-1", map[string]any{"agent_id": wagAgentID},
			devauth.GatewayToken{Audience: req.URL.Query().Get("resource")})
		answer(w, token, err)
	})
	mux.HandleFunc("GET /person", func(w http.ResponseWriter, req *http.Request) {
		token, err := gateway.PersonToken(gatewayUser, req.URL.Query().Get("client"), gatewayProvider,
			devauth.GatewayToken{Audience: req.URL.Query().Get("resource")})
		answer(w, token, err)
	})
	return mux
}

// answer writes token, or the error.
func answer(w http.ResponseWriter, token string, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write([]byte(token))
}

// gatewayTLS listens on loopback with a fresh self-signed certificate for 127.0.0.1, and answers the gateway's issuer
// (https://<address>), a client that trusts that certificate only, the file it is written to, and the listener.
func gatewayTLS() (string, *http.Client, string, net.Listener, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, "", nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", nil, "", nil, err
	}
	dir, err := os.MkdirTemp("", "e2e-gateway-")
	if err != nil {
		return "", nil, "", nil, err
	}
	certFile := filepath.Join(dir, "gateway.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return "", nil, "", nil, err
	}
	parsed, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		return "", nil, "", nil, err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	return "https://" + listener.Addr().String(), client, certFile, listener, nil
}
