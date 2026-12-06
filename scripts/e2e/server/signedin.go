package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

const (
	accessServiceAudience = "fake-access-service"
	relayClient           = "fake-relay"
	relayCredential       = "fake-relay-credential"
	pageUser              = "ada@example.test"
)

// signedIn is the suite's stand-in for a production deployment's surroundings: an issuer in place of Entra ID, a
// Vault that signs with the development SSH servers' CA, and an access service that offers the targets. Each listens on its
// own port, as the real ones are other origins to the page, and the relay talks to them through the real clients.
type signedIn struct {
	access *httpapi.Access
	// aws is where the fake AWS keeps people's keychains (signingOptions.aws); nil without it.
	aws *httpapi.AWSKeychainSettings
	// gcp is where the fake Google keeps people's keychains (signingOptions.gcp); nil without it.
	gcp *httpapi.GCPKeychainSettings
	// lines are printed after "listening": where the suite finds the fakes' controls.
	lines []string
}

// serve starts handler on a free loopback port and returns its base URL.
func serve(handler http.Handler) (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() { _ = http.Serve(listener, handler) }()
	return "http://" + listener.Addr().String(), nil
}

// lateHandler lets a server start before the handler that needs the server's own address exists.
type lateHandler struct{ handler http.Handler }

func (l *lateHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	l.handler.ServeHTTP(w, req)
}

// signingOptions say where the relay's certificates come from.
type signingOptions struct {
	// stepCA: a fake step-ca signs, and there is no Vault at all.
	stepCA bool
	// relayVaultUnreachable: the relay cannot reach the fake Vault (the page can).
	relayVaultUnreachable bool
	// netBird: the relay asks a fake NetBird about every decision (the mesh access check).
	netBird bool
	// tailscale: the relay asks a fake tailscaled instead (signedin_tailscale.go).
	tailscale bool
	// discovery: with netBird or tailscale, the servers are found in that fake mesh, and the access service is not asked.
	discovery bool
	// aws: a fake AWS (STS and Secrets Manager) keeps people's keychains, and the issuer signs in whoever the
	// browser's "devauth_user" cookie names, so that a second person can sign in from a second browser context.
	aws bool
	// gcp: as aws, with a fake Google (STS and Secret Manager) in place of AWS.
	gcp bool
	// localCA: the relay signs with the CA key itself (CERT_ISSUER=local, read by internal/config as in production),
	// granting the principal root only; there is no Vault.
	localCA bool
}

// newSignedIn starts the three fakes for a page served at pageOrigin. caKeyFile is the development SSH server's CA
// key, so the certificates the fake Vault signs are ones that server accepts.
//
// With keychain the fake Vault also has a KV version 2 mount at "secret" with the keychain policy for everybody
// (which the suite takes away and gives back through /_admin/keychain), and the page is told where it is, as
// VAULT_KEYCHAIN_MOUNT and VAULT_KEYCHAIN_PREFIX do in production. Without it the page is told of no keychain.
func newSignedIn(pageOrigin, caKeyFile string, targets []httpapi.Target, keychain bool, options signingOptions) (*signedIn, error) {
	caText, err := os.ReadFile(caKeyFile)
	if err != nil {
		return nil, err
	}
	ca, err := ssh.ParsePrivateKey(caText)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caKeyFile, err)
	}
	issuer, err := devauth.NewIssuer()
	if err != nil {
		return nil, err
	}
	issuerHandler := &lateHandler{}
	if issuer.URL, err = serve(issuerHandler); err != nil {
		return nil, err
	}
	issuer.User, issuer.RedirectURI, issuer.AllowOrigin = pageUser, pageOrigin+"/", pageOrigin
	issuer.RelayID, issuer.RelayCredential, issuer.RelayRoles = relayClient, relayCredential, []string{devauth.RelayRole}
	issuerHandler.handler = issuer.Handler()

	var certificates *httpapi.CertificateSettings
	var signer *certs.Service
	var issuerLine string
	switch {
	case options.stepCA:
		signer, issuerLine, err = startStepCA(issuer, ca)
	case options.localCA:
		signer, issuerLine, err = startLocalCA(issuer, caKeyFile)
	default:
		certificates, signer, issuerLine, err = startVault(issuer, ca, pageOrigin, keychain, options.relayVaultUnreachable)
	}
	if err != nil {
		return nil, err
	}

	service := &devauth.AccessService{Issuer: issuer, Audience: accessServiceAudience, Email: pageUser}
	for _, target := range targets {
		service.Targets = append(service.Targets, devauth.AccessServiceTarget{ID: "peer-" + target.Name, Name: target.Name, Host: target.Host, Kind: "PEER"})
	}
	accessServiceURL, err := serve(service.Handler())
	if err != nil {
		return nil, err
	}

	verifier := oidc.Options{Issuer: issuer.URL, Audience: issuer.ClientID, ClientID: issuer.ClientID, UserClaim: "preferred_username"}
	if options.netBird || options.tailscale {
		verifier.IdentityClaim = "email"
		issuer.Extra = map[string]any{"email": pageUser, "email_verified": true}
	}
	if options.localCA {
		verifier.KeepClaims = []string{localCAClaim}
	}
	provider := oidc.New(verifier)
	access := &httpapi.Access{
		Verifier: provider,
		Instance: "e2e-relay",
		Page: httpapi.PageSettings{
			Issuer: issuer.URL, ClientID: issuer.ClientID, Scopes: "openid profile offline_access", TokenUse: "id_token", UserClaim: "preferred_username",
			Certificates: certificates,
		},
		Certificates: signer,
		Directory: accessapi.New(accessapi.Options{
			APIURL: accessServiceURL, ClientID: relayClient, Scope: accessServiceAudience + "/.default",
			TokenURL:   func(context.Context) (string, error) { return issuer.URL + "/token", nil },
			Credential: func() string { return relayCredential },
		}),
	}
	lines := []string{"issuer " + issuer.URL, issuerLine, "access " + accessServiceURL}
	if lines, err = startMesh(access, targets, options, lines); err != nil {
		return nil, err
	}
	// Checked once before the page can load, as production does shortly after it starts.
	signer.CheckNow(context.Background())
	fakes := &signedIn{access: access, lines: lines}
	if err := fakes.startCloud(issuer, options); err != nil {
		return nil, err
	}
	return fakes, nil
}

// startCloud starts the fake AWS and the fake Google keychains the options ask for.
func (fakes *signedIn) startCloud(issuer *devauth.Issuer, options signingOptions) error {
	var err error
	if options.aws {
		issuer.UserCookie = "devauth_user"
		if fakes.aws, err = startAWS(issuer); err != nil {
			return err
		}
		fakes.lines = append(fakes.lines, "aws "+fakes.aws.TestEndpoint)
	}
	if options.gcp {
		issuer.UserCookie = "devauth_user"
		if fakes.gcp, err = startGCP(issuer); err != nil {
			return err
		}
		fakes.lines = append(fakes.lines, "gcp "+fakes.gcp.TestEndpoint)
	}
	return nil
}

// startMesh starts the fake mesh the options ask for (NetBird or tailscaled, -netbird or -tailscale), if any, as
// the relay's mesh access check, and adds the line naming its address to lines.
func startMesh(access *httpapi.Access, targets []httpapi.Target, options signingOptions, lines []string) ([]string, error) {
	switch {
	case options.netBird:
		netBirdURL, err := startNetBird(access, targets, options.discovery)
		return append(lines, "netbird "+netBirdURL), err
	case options.tailscale:
		controls, err := startTailscale(access, targets, options.discovery)
		return append(lines, "tailscale "+controls), err
	}
	return lines, nil
}

// The fake NetBird's token and server group.
const (
	netBirdToken = "nbp_e2e-relay-token-0123456789"
	netBirdGroup = "e2e-servers"
	// netBirdTargets is the target group of -discovery.
	netBirdTargets = "e2e-targets"
	// strayAddress is the mesh address of -discovery's stray node, which the mesh's check refuses.
	strayAddress = "100.64.0.30"
	// netBirdDevice is the browser's peer: the suite's browser connects from 127.0.0.1.
	netBirdDevice = "nb-browser"
)

// startNetBird starts a fake NetBird in which the browser's address (127.0.0.1) is Ada's device, every target whose
// address is not 127.0.0.1 is a server peer (nb-<name>) she may reach, and the relay asks it as the mesh access
// check. A target at 127.0.0.1 is the device itself, in no server group: the mesh leaves it out. /_admin/revoke on it
// takes a reach away (from=nb-browser&to=nb-<name>). With discovery, the server peers are also in a target group, as
// <name>.netbird.cloud, with a stray peer in no server group (nb-stray), and the servers come from there; /_admin/groups
// changes a peer's groups (peer=nb-<name>&groups=e2e-servers).
func startNetBird(access *httpapi.Access, targets []httpapi.Target, discovery bool) (string, error) {
	fake := &devauth.NetBird{
		Token: netBirdToken,
		Users: []devauth.NetBirdUser{{ID: "u-ada", Email: pageUser}},
		Peers: []devauth.NetBirdPeer{{ID: netBirdDevice, IP: "127.0.0.1", UserID: "u-ada"}},
		Reach: map[string][]string{},
	}
	for _, target := range targets {
		if target.Host == "127.0.0.1" {
			continue
		}
		id := "nb-" + target.Name
		fake.Peers = append(fake.Peers, devauth.NetBirdPeer{ID: id, IP: target.Host, Groups: []string{netBirdGroup, netBirdTargets}, DNSLabel: target.Name + ".netbird.cloud"})
		fake.Reach[netBirdDevice] = append(fake.Reach[netBirdDevice], id)
	}
	fake.Peers = append(fake.Peers, devauth.NetBirdPeer{ID: "nb-stray", IP: strayAddress, Groups: []string{netBirdTargets}, DNSLabel: "stray.netbird.cloud"})
	fake.Reach[netBirdDevice] = append(fake.Reach[netBirdDevice], "nb-stray")
	address, err := serve(fake.Handler())
	if err != nil {
		return "", err
	}
	gate, err := mesh.NewNetBird(mesh.NetBirdOptions{
		APIURL: address, Token: func() string { return netBirdToken }, ServerGroups: []string{netBirdGroup}, RatePerMinute: 1200,
	})
	if err != nil {
		return "", err
	}
	if discovery {
		if access.Discovery, err = gate.Discover([]string{netBirdTargets}); err != nil {
			return "", err
		}
		access.Directory = nil
	}
	// Rechecked twice a second, so that the suite sees a cut within its patience.
	access.Gate, access.MeshRecheckEvery, access.MeshSilenceLimit = gate, 500*time.Millisecond, 10*time.Second
	return address, nil
}

// startAWS starts the fake AWS on loopback and returns what the page is told of the AWS keychain: production's
// settings, with the fake's address as the test endpoint (which the relay passes on only because it is itself on
// loopback, and the page uses only because it is too; cmd/server has no way to set it).
func startAWS(issuer *devauth.Issuer) (*httpapi.AWSKeychainSettings, error) {
	settings := &httpapi.AWSKeychainSettings{Region: "eu-central-1", RoleARN: "arn:aws:iam::123456789012:role/shellsetu-keychain", SecretPrefix: "shellsetu/kc/"}
	fake := devauth.NewAWS(issuer, issuer.ClientID, settings.Region, settings.RoleARN, settings.SecretPrefix)
	address, err := serve(fake.Handler())
	if err != nil {
		return nil, err
	}
	settings.TestEndpoint = address
	return settings, nil
}

// startGCP starts the fake Google on loopback and returns what the page is told of the GCP keychain: production's
// settings, with the fake's address as the test endpoint (passed on, and used, only on loopback, as startAWS's).
func startGCP(issuer *devauth.Issuer) (*httpapi.GCPKeychainSettings, error) {
	settings := &httpapi.GCPKeychainSettings{
		Project: "shellsetu-e2e", QuotaProject: "shellsetu-e2e", Pool: "shellsetu-people", Provider: "e2e-issuer",
		SecretPrefix: "shellsetu-kc-", SubjectClaim: "sub",
	}
	fake := devauth.NewGCP(issuer, issuer.ClientID, settings.Project, settings.Pool, settings.Provider, settings.Location, settings.SecretPrefix)
	address, err := serve(fake.Handler())
	if err != nil {
		return nil, err
	}
	settings.TestEndpoint = address
	return settings, nil
}

// startVault starts the fake Vault, signing with ca, and returns what the page is told of it, the relay's signer and
// the line that says where its controls are. relayCannotReach gives the relay an address where nothing listens, as
// a relay whose network does not reach Vault: the page then signs by itself.
func startVault(issuer *devauth.Issuer, ca ssh.Signer, pageOrigin string, keychain, relayCannotReach bool) (*httpapi.CertificateSettings, *certs.Service, string, error) {
	vault := &devauth.Vault{
		Issuer: issuer, Audience: issuer.ClientID, Mount: "jwt", Role: "ssh-administrator", SignPath: "ssh/sign/administrator-access",
		CA: ca, Principal: "root", AllowOrigin: pageOrigin,
	}
	certificates := &httpapi.CertificateSettings{JWTMount: vault.Mount, JWTRole: vault.Role, SignPath: vault.SignPath}
	if keychain {
		vault.KeychainMount, vault.KeychainPrefix = "secret", "shellsetu"
		certificates.KeychainMount, certificates.KeychainPrefix = vault.KeychainMount, vault.KeychainPrefix
	}
	vaultMux := http.NewServeMux()
	vaultMux.Handle("/", vault.Handler())
	// The suite shortens the certificates' lifetime to watch a renewal.
	vaultMux.HandleFunc("POST /_admin/ttl", func(w http.ResponseWriter, req *http.Request) {
		seconds, _ := strconv.Atoi(req.URL.Query().Get("seconds"))
		vault.SetTTL(time.Duration(seconds) * time.Second)
		w.WriteHeader(http.StatusNoContent)
	})
	vaultURL, err := serve(vaultMux)
	if err != nil {
		return nil, nil, "", err
	}
	certificates.VaultAddr = vaultURL
	relaysVault := vaultURL
	if relayCannotReach {
		relaysVault = "http://127.0.0.1:1"
	}
	signer := certs.NewService(certs.NewVault(certs.VaultOptions{
		Addr: relaysVault, JWTMount: vault.Mount, JWTRole: vault.Role, SignPath: vault.SignPath,
	}), nil)
	return certificates, signer, "vault " + vaultURL, nil
}

// The claim the local CA requires in the suite, and the group the issuer puts the person in.
const (
	localCAClaim = "groups"
	localCAGroup = "ssh-admins"
)

// startLocalCA has the relay sign with the CA key file itself, configured exactly as CERT_ISSUER=local with
// LOCAL_CA_KEY_FILE, LOCAL_CA_PRINCIPALS=root and LOCAL_CA_REQUIRED_CLAIM=groups=ssh-admins configure it in
// production (the issuer puts the person in that group). The line names the CA's fingerprint.
func startLocalCA(issuer *devauth.Issuer, caKeyFile string) (*certs.Service, string, error) {
	issuer.Groups = []string{localCAGroup}
	settings := map[string]string{
		"OIDC_ISSUER": issuer.URL, "OIDC_CLIENT_ID": issuer.ClientID, "CERT_ISSUER": "local",
		"LOCAL_CA_KEY_FILE": caKeyFile, "LOCAL_CA_PRINCIPALS": "root", "LOCAL_CA_REQUIRED_CLAIM": localCAClaim + "=" + localCAGroup,
	}
	cfg, warnings := config.Load(func(key string) string { return settings[key] })
	local := cfg.Access.LocalCA
	if cfg.Access.Mode != config.AccessOn || local == nil || local.Key.Signer() == nil || len(warnings) != 0 {
		return nil, "", fmt.Errorf("the local CA's settings: %q %q", cfg.Access.Problems, warnings)
	}
	signer := local.Key.Signer()
	issuerCA := certs.NewLocal(certs.LocalOptions{
		Signer: signer, KeyFile: local.KeyFile, TTL: local.TTL, Principals: local.Principals, Extensions: local.Extensions,
		RequiredClaim: certs.RequiredClaim{Name: local.RequiredClaim.Name, Value: local.RequiredClaim.Value},
	})
	return certs.NewService(issuerCA, nil), "localca " + ssh.FingerprintSHA256(signer.PublicKey()), nil
}

// startStepCA starts the fake step-ca, signing with ca, over TLS with its own root, which the relay pins by its
// fingerprint. The page is told of no Vault. Its controls are served over plain http as well, on another port,
// for the suite; the line says where.
func startStepCA(issuer *devauth.Issuer, ca ssh.Signer) (*certs.Service, string, error) {
	fake, err := devauth.NewStepCA(issuer, issuer.ClientID, ca)
	if err != nil {
		return nil, "", err
	}
	server := fake.Start()
	controls, err := serve(fake.Handler())
	if err != nil {
		return nil, "", err
	}
	signer := certs.NewService(certs.NewStepCA(certs.StepCAOptions{
		URL: server.URL, Provisioner: "e2e", RootFingerprint: fake.RootFingerprint(),
	}), nil)
	return signer, "stepca " + controls, nil
}

// run starts the relay's reporting with timings a test can wait for.
func (s *signedIn) run(relay *httpapi.Relay, logger *slog.Logger) {
	relay.SetDirectoryTiming(500*time.Millisecond, 10*time.Second)
	logger.Debug("signed-in mode")
	go relay.Run(context.Background(), time.Second)
}
