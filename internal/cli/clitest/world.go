// Package clitest builds, for the command-line client's tests, everything a real deployment has around it, from the
// stand-ins: the sign-in issuer, Vault and the access service of internal/devauth, the real relay (internal/http)
// in front of them, and the development SSH server (internal/devsshd) that trusts Vault's CA. Development only:
// nothing but tests imports it.
package clitest

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/devsshd"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// The servers the access service lists for the person.
const (
	WebName = "web-1"
	WebID   = "peer-1"
	DBName  = "db-1"
	DBID    = "peer-2"
)

// userClaim is the claim that names the person.
const userClaim = "preferred_username"

// World is a relay with sign-in, certificates from Vault and an access service, and one SSH server behind every
// target.
type World struct {
	Issuer        *devauth.Issuer
	Vault         *devauth.Vault
	AccessService *devauth.AccessService
	SSHD          *devsshd.Server
	// Relay is the relay's address; Dir the client's configuration directory (SHELLSETU_CONFIG_DIR).
	Relay   string
	Dir     string
	logs    *lockedBuffer
	options Options
}

// Options change the world.
type Options struct {
	// Password lets the SSH server's user log in with it too.
	Password string
	// NoCertificates: the relay signs no certificates (people log in with their own key or a password).
	NoCertificates bool
	// NoAccessService: the relay has no access service; the servers are its own SSH_TARGETS (web-1 and db-1).
	NoAccessService bool
	// NoSignIn: the relay has no sign-in at all (the trial): SSH_TARGETS for anyone, keys of one's own.
	NoSignIn bool
	// NoCLI: the relay offers no command-line sign-in (OIDC_CLI_CLIENT_ID unset).
	NoCLI bool
	// Device allows the device sign-in (OIDC_CLI_DEVICE=on).
	Device bool
	// PersonalNetworks are SSH_ALLOWED_NETWORKS.
	PersonalNetworks []netip.Prefix
	// NoAgents: agent access is off (AGENT_ACCESS unset). Otherwise agents may reach every listed server.
	NoAgents bool
	// NoAgentPath: the relay signs no certificate for agents. Otherwise the world's Vault stands in for a
	// certificate issuer's agent path (httpapi.Access.AgentCertificates), so that agents get certificates.
	NoAgentPath bool
	// AgentApp: the relay has an agent app (OIDC_AGENT_CLIENT_ID = AgentClientID), and shellsetu mcp signs in with it.
	AgentApp bool
}

// CLIClientID is the command-line client's client ID at the world's issuer, AgentClientID the agent app's.
const (
	CLIClientID   = "shellsetu-cli"
	AgentClientID = "shellsetu-agent"
)

// New starts the world and points the client's configuration directory at a temporary one, with sign-ins kept in
// files (SHELLSETU_TOKEN_STORE=file): a test never touches the machine's keychain.
func New(t *testing.T, options ...Options) *World {
	t.Helper()
	var chosen Options
	if len(options) > 0 {
		chosen = options[0]
	}
	w := &World{Dir: t.TempDir(), logs: &lockedBuffer{}, options: chosen}
	t.Setenv("SHELLSETU_CONFIG_DIR", w.Dir)
	t.Setenv("SHELLSETU_TOKEN_STORE", "file")
	t.Setenv("SHELLSETU_SERVER", "")

	state := t.TempDir()
	sshd, err := devsshd.Start(devsshd.Options{StateDir: state, Password: chosen.Password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sshd.Close)
	w.SSHD = sshd
	caText, err := os.ReadFile(filepath.Join(state, "ca_key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.ParsePrivateKey(caText)
	if err != nil {
		t.Fatal(err)
	}
	w.startIssuer(t)
	w.startVault(t, ca)
	w.startAccessService(t)
	w.startRelay(t)
	return w
}

func serve(t *testing.T, handler http.Handler) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL
}

func (w *World) startIssuer(t *testing.T) {
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.RelayID, issuer.RelayCredential, issuer.RelayRoles = "relay-client", "relay-credential", []string{devauth.RelayRole}
	issuer.CLIClientID = CLIClientID
	if w.options.AgentApp {
		issuer.AgentClientID = AgentClientID
	}
	issuer.URL = serve(t, issuer.Handler())
	w.Issuer = issuer
}

func (w *World) startVault(t *testing.T, ca ssh.Signer) {
	w.Vault = &devauth.Vault{
		Issuer: w.Issuer, Audience: w.Issuer.ClientID, Mount: "jwt", Role: "ssh-administrator",
		SignPath: "ssh/sign/administrator-access", CA: ca, Principal: "root",
	}
}

func (w *World) startAccessService(t *testing.T) {
	w.AccessService = &devauth.AccessService{Issuer: w.Issuer, Audience: "access-app", Email: w.Issuer.User, Targets: []devauth.AccessServiceTarget{
		{ID: WebID, Name: WebName, Host: "100.64.0.10", Kind: "PEER"},
		{ID: DBID, Name: DBName, Host: "100.64.0.11", Kind: "PEER"},
	}}
}

func (w *World) startRelay(t *testing.T) {
	// The relay's address is known before it serves: it is its PUBLIC_HOST, whose origin the command-line tokens are
	// for.
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	w.Relay = "http://" + server.Listener.Addr().String()
	w.Vault.MoreAudiences = []string{w.Relay}
	vaultURL := serve(t, w.Vault.Handler())
	accessServiceURL := serve(t, w.AccessService.Handler())
	logger := slog.New(slog.NewTextHandler(w.logs, nil))
	signer := certs.NewService(certs.NewVault(certs.VaultOptions{
		Addr: vaultURL, JWTMount: w.Vault.Mount, JWTRole: w.Vault.Role, SignPath: w.Vault.SignPath, Logger: logger,
	}), logger)
	verifier := oidc.Options{Issuer: w.Issuer.URL, Audience: w.Issuer.ClientID, ClientID: w.Issuer.ClientID, UserClaim: userClaim}
	if !w.options.NoCLI {
		verifier.CLIAudience, verifier.CLIClientID = w.Relay, CLIClientID
	}
	if w.options.AgentApp {
		verifier.AgentClientID = AgentClientID
	}
	access := &httpapi.Access{
		Verifier: oidc.New(verifier),
		Instance: "relay-cli-test",
		Page: httpapi.PageSettings{
			Issuer: w.Issuer.URL, ClientID: w.Issuer.ClientID, Scopes: "openid profile offline_access", TokenUse: signin.UseIDToken,
			UserClaim: userClaim,
		},
		Certificates: signer,
		Directory: accessapi.New(accessapi.Options{
			APIURL: accessServiceURL, ClientID: "relay-client", Scope: "access-app/.default",
			TokenURL:   func(context.Context) (string, error) { return w.Issuer.URL + "/token", nil },
			Credential: func() string { return "relay-credential" },
		}),
	}
	signer.CheckNow(context.Background())
	w.adjust(access)
	w.adjustAgents(access, signer)
	sshAddress := w.SSHD.Addr.String()
	targets := []httpapi.Target{{Name: WebName, Host: "100.64.0.10"}, {Name: DBName, Host: "100.64.0.11"}}
	relay := httpapi.NewRelay(logger, targets, 16, func(ctx context.Context, _ httpapi.Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", sshAddress)
	})
	if w.options.NoSignIn {
		access = nil
	}
	server.Config.Handler = httpapi.NewRouter(httpapi.Deps{
		Logger: logger, Relay: relay, Access: access, PublicHost: strings.TrimPrefix(w.Relay, "http://"),
		PersonalNetworks: w.options.PersonalNetworks,
	})
	server.Start()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay.Run(ctx, time.Second)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// adjust takes out of the relay's settings what the options say it lacks, and adds the command-line sign-in.
func (w *World) adjust(access *httpapi.Access) {
	if w.options.NoCertificates {
		access.Certificates = nil
	}
	if w.options.NoAccessService {
		access.Directory = nil
	}
	if !w.options.NoCLI {
		access.Page.CLI = &httpapi.CLISettings{ClientID: CLIClientID, Scopes: "openid offline_access", Resource: w.Relay, Device: w.options.Device}
	}
}

// adjustAgents gives the relay its agent policy: every listed server, limits no test reaches, and an access service
// that is not asked for an agent policy (the stand-in states none).
func (w *World) adjustAgents(access *httpapi.Access, signer *certs.Service) {
	if w.options.AgentApp && access.Page.CLI != nil {
		access.Page.CLI.AgentClientID = AgentClientID
	}
	if w.options.NoAgents {
		return
	}
	access.Agents = &httpapi.AgentPolicy{
		Targets: []string{"*"}, Networks: w.options.PersonalNetworks, MaxSession: time.Hour, MaxPerPerson: 16, MaxSessions: 16,
		TicketsPerMinute: 600, CertificatesPerMinute: 600,
	}
	if !w.options.NoAgentPath {
		access.AgentCertificates = signer
	}
}

// AgentSettings are the agent app's sign-in settings the world's relay publishes (Options.AgentApp).
func (w *World) AgentSettings() signin.Settings {
	settings := w.CLISettings()
	settings.ClientID = AgentClientID
	return settings
}

// SignInAgent signs the test person in with the agent app, as `shellsetu login --agent --trust-server` does.
func (w *World) SignInAgent(t *testing.T) *signin.Session {
	t.Helper()
	return w.signInAs(t, w.AgentSettings(), signin.AgentKey(w.Relay))
}

// CLISettings are the command-line sign-in settings the world's relay publishes.
func (w *World) CLISettings() signin.Settings {
	return signin.Settings{
		State: "on", Issuer: w.Issuer.URL, ClientID: CLIClientID, Scopes: "openid offline_access",
		TokenUse: signin.UseAccessToken, UserClaim: userClaim, Resource: w.Relay,
	}
}

// RelayLog is what the relay logged so far.
func (w *World) RelayLog() string { return w.logs.String() }

// Browser plays the person's browser at the sign-in page: it follows the issuer's redirect back to the loopback
// address, which is what a browser does once the person has signed in.
func Browser(address string) error {
	go func() {
		response, err := http.Get(address)
		if err == nil {
			_ = response.Body.Close()
		}
	}()
	return nil
}

// SignIn signs the test person in at the world's relay through the command-line client's loopback flow, and keeps
// the sign-in and what was trusted, as `shellsetu login --trust-server` does.
func (w *World) SignIn(t *testing.T) *signin.Session {
	t.Helper()
	return w.signInAs(t, w.CLISettings(), w.Relay)
}

// signInAs signs in with settings and keeps the sign-in and the trust under key.
func (w *World) signInAs(t *testing.T, settings signin.Settings, key string) *signin.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := &http.Client{}
	endpoints, err := signin.Discover(ctx, client, w.Issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	flow := &signin.Flow{Server: key, HTTP: client, Endpoints: endpoints, OpenBrowser: Browser, Settings: settings}
	session, err := flow.Loopback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signin.NewStore(w.Dir).Save(session); err != nil {
		t.Fatal(err)
	}
	if err := signin.SaveTrust(w.Dir, key, signin.TrustOf(settings)); err != nil {
		t.Fatal(err)
	}
	return session
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
