// Command server is ShellSetu: the SSH relay, its small API and the React app, served by one binary.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/certs/kms"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/events"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/logging"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/internal/privacy"
	"github.com/cb-sigma/shellsetu/internal/runtimeenv"
	"github.com/cb-sigma/shellsetu/web"
)

func main() {
	// Kubernetes stops a pod with SIGTERM; Ctrl+C sends SIGINT locally. Either cancels ctx and starts a graceful shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Environ(), os.Stdout, nil); err != nil {
		slog.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// run starts the service and blocks until ctx is cancelled or the server fails. It takes the environment as environ
// (os.Environ() form) and logs to out, so tests can start it exactly as a container does. onListen, when set,
// receives the address the server listens on.
// keyMaxSessions is the log key for a limit on sessions at once.
const keyMaxSessions = "max_sessions"

func run(ctx context.Context, environ []string, out io.Writer, onListen func(net.Addr)) error {
	env := map[string]string{}
	for _, kv := range environ {
		if key, value, ok := strings.Cut(kv, "="); ok {
			env[key] = value
		}
	}
	cfg, warnings := config.Load(func(key string) string { return env[key] })
	logger := logging.New(out, cfg.LogLevel)
	slog.SetDefault(logger)
	for _, warning := range warnings {
		logger.Warn(warning)
	}

	// Since Go 1.25 the runtime sets GOMAXPROCS from the container's CPU limit (cgroup CPU quota, rounded up, at
	// least 2) and follows changes to it, so goroutine scheduling never assumes the node's CPU count. Logged so it
	// can be checked in a pod's logs.
	logger.Info("starting", "go", runtime.Version(), "gomaxprocs", runtime.GOMAXPROCS(0), "cpus", runtime.NumCPU())

	deps := httpapi.Deps{Logger: logger, Web: web.Dist(), PublicHost: cfg.PublicHost}
	webhook := integrations(logger, cfg, &deps)
	if cfg.PublicHost == "" {
		logger.Warn("PUBLIC_HOST is not set: the relay accepts any host name that matches its Origin")
	} else {
		logger.Info("serving one host name only", "public_host", cfg.PublicHost)
	}

	targets := make([]httpapi.Target, 0, len(cfg.SSHTargets))
	for _, target := range cfg.SSHTargets {
		targets = append(targets, httpapi.Target{ID: target.Name, Name: target.Name, Host: target.Host, Port: target.Port})
	}
	deps.Relay = httpapi.NewRelay(logger, targets, cfg.RelayMaxSessions, nil)
	deps.Access = newAccess(ctx, logger, cfg.Access)
	deps.Assist = newAssist(logger, cfg.Assist, cfg.Access.Mode)
	deps.TrustedProxies = cfg.Access.TrustedProxies
	agentPolicy(logger, cfg, deps.Access)
	deps.WAG = newWAG(ctx, logger, cfg.WAG, cfg.IDJAG)
	if cfg.Gateway != nil {
		deps.WAG = newGateway(ctx, logger, cfg.Gateway)
	}
	agentCertificates(logger, cfg, deps.WAG, deps.Access)
	clientCertificates(logger, cfg, deps.WAG, deps.Access)
	if cfg.Personal.Mode == config.PersonalRestricted {
		deps.PersonalNetworks = cfg.Personal.Networks
		logger.Info("personal connections are on: people may connect to addresses that are not listed servers",
			"networks", len(cfg.Personal.Networks), "access_service_asked", false)
	}
	logKeychain(logger, cfg)
	logTargets(logger, cfg, len(targets))

	// The React app's runtime configuration, from this process's VITE_* variables (values aren't logged: they're
	// public, but can be long).
	script, names := runtimeenv.Script(environ)
	deps.RuntimeEnv = script
	logger.Info("runtime env for the web app", "variables", names)
	if _, err := fs.Stat(deps.Web, "index.html"); err != nil {
		logger.Warn("the web app isn't built (web/dist has no index.html): / answers 503 until `npm run build` in web/")
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.Port))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", cfg.Port, err)
	}
	server := &http.Server{
		Handler:           httpapi.NewRouter(deps),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	// Reports the sessions to the access service while the server runs, and ends and reports them when it stops.
	reported := make(chan struct{})
	go func() {
		defer close(reported)
		deps.Relay.Run(ctx, cfg.ShutdownTimeout/2)
	}()

	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	logger.Info("listening", "addr", listener.Addr().String())
	if onListen != nil {
		onListen(listener.Addr())
	}

	select {
	case err := <-served:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutting down", "timeout", cfg.ShutdownTimeout.String())
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("shutdown: %w", err)
	}
	<-reported
	// Every session still carried (without an access service none was ended above) is ended now, and its handler
	// waited for, so that its "relay closed" line and session.closed event exist before the webhook stops; the
	// events then go out within what is left of the shutdown time.
	deps.Relay.Shutdown(shutdownCtx)
	webhook.Close(shutdownCtx)
	logger.Info("stopped")
	return nil
}

// logKeychain makes a valid but unusual keychain choice visible: only KEYCHAIN_DRIVER=local keeps keychains in
// browsers while Vault is configured (auto with Vault is vault or off).
func logKeychain(logger *slog.Logger, cfg config.Config) {
	if cfg.Keychain.Driver == config.KeychainLocal && cfg.Access.Vault != nil {
		logger.Info("keychains are kept in browsers although Vault is configured (KEYCHAIN_DRIVER=local)")
	}
}

// integrations applies the settings through which other systems see the relay: how much of a client address is
// logged, the "Show logs" link, and the session events, whose sender it returns (nil without EVENTS_WEBHOOK_URL).
func integrations(logger *slog.Logger, cfg config.Config, deps *httpapi.Deps) *events.Webhook {
	deps.LogClientAddress, deps.LogSearchURL = cfg.ClientAddressLog, cfg.LogSearchURL
	deps.Keychain = keychainSettings(logger, cfg.Keychain)
	if cfg.ClientAddressLog != privacy.Full {
		logger.Info("client addresses in the log are limited", logSetting, "LOG_CLIENT_ADDRESS", logValue, cfg.ClientAddressLog.String())
	}
	webhook := newWebhook(logger, cfg.Webhook)
	if webhook != nil {
		deps.Events = webhook
	}
	return webhook
}

// logSetting and logValue are the log fields that name the setting a line is about, and its value.
const (
	logSetting = "setting"
	logValue   = "value"
)

// awsExperimental is said at every start with the AWS keychain: it has only been tested against a stand-in for AWS.
const awsExperimental = "experimental: not yet tested against real AWS; complete the administrator checks in docs/KEYCHAIN.md before relying on the AWS keychain"

// gcpExperimental is said at every start with the GCP keychain: it has only been tested against a stand-in for Google.
const gcpExperimental = "experimental: not yet tested against real Google Cloud; complete the administrator checks in docs/KEYCHAIN.md before relying on the GCP keychain"

// keychainSettings is what the page is told about its keychain. With a cloud driver it says, once, where the keychain
// is: the page reaches the cloud's STS and secret store itself, and the relay never does.
func keychainSettings(logger *slog.Logger, cfg config.Keychain) httpapi.KeychainSettings {
	settings := httpapi.KeychainSettings{Driver: string(cfg.Driver), AutoLockMinutes: cfg.AutoLockMinutes}
	if aws := cfg.AWS; cfg.Driver == config.KeychainAWS && aws != nil {
		settings.AWS = &httpapi.AWSKeychainSettings{Region: aws.Region, RoleARN: aws.RoleARN, SecretPrefix: aws.SecretPrefix, KMSKeyID: aws.KMSKeyID}
		logger.Info("keychains are kept in AWS Secrets Manager", "region", aws.Region, "role_arn", aws.RoleARN, "secret_prefix", aws.SecretPrefix, "kms_key", aws.KMSKeyID != "")
		logger.Warn(awsExperimental, logSetting, "KEYCHAIN_DRIVER", logValue, string(config.KeychainAWS))
	}
	if gcp := cfg.GCP; cfg.Driver == config.KeychainGCP && gcp != nil {
		settings.GCP = &httpapi.GCPKeychainSettings{
			Project: gcp.Project, QuotaProject: gcp.QuotaProject, Pool: gcp.Pool, Provider: gcp.Provider,
			Location: gcp.Location, SecretPrefix: gcp.SecretPrefix, SubjectClaim: gcp.SubjectClaim,
		}
		logger.Info("keychains are kept in GCP Secret Manager", "project", gcp.Project, "quota_project", gcp.QuotaProject, "workforce_pool", gcp.Pool,
			"workforce_provider", gcp.Provider, "location", gcp.Location, "secret_prefix", gcp.SecretPrefix, "subject_claim", gcp.SubjectClaim)
		logger.Warn(gcpExperimental, logSetting, "KEYCHAIN_DRIVER", logValue, string(config.KeychainGCP))
	}
	return settings
}

// newWebhook starts sending session events when EVENTS_WEBHOOK_URL is set; nil otherwise.
func newWebhook(logger *slog.Logger, cfg *config.Webhook) *events.Webhook {
	if cfg == nil {
		return nil
	}
	receiver, _ := url.Parse(cfg.URL)
	if !cfg.Secret.IsSet() {
		logger.Warn("EVENTS_WEBHOOK_SECRET is not set: session events are sent unsigned", "receiver", receiver.Host)
	}
	// The receiver's host only: a query may hold a token of the receiver's.
	logger.Info("session events are sent to a webhook", "receiver", receiver.Host, "signed", cfg.Secret.IsSet())
	return events.New(events.Options{URL: cfg.URL, Secret: cfg.Secret.Reveal(), Logger: logger})
}

// newAccess builds the sign-in the relay requires from the configuration: nil when none is configured, and one that
// refuses everything when the settings are incomplete (the reasons were logged as warnings).
func newAccess(ctx context.Context, logger *slog.Logger, cfg config.Access) *httpapi.Access {
	switch cfg.Mode {
	case config.AccessOff:
		return nil
	case config.AccessBroken:
		logger.Error("sign-in is misconfigured: the relay refuses every session until the settings are fixed", "problems", len(cfg.Problems))
		return &httpapi.Access{Broken: true}
	}
	provider := oidc.New(signInOptions(cfg))
	access := &httpapi.Access{
		Verifier:       provider,
		TrustedProxies: cfg.TrustedProxies,
		Instance:       cfg.RelayInstance,
		Page: httpapi.PageSettings{
			Issuer: cfg.SignIn.Issuer, ClientID: cfg.SignIn.ClientID, Scopes: cfg.SignIn.Scopes, TokenUse: cfg.SignIn.TokenUse, UserClaim: cfg.SignIn.UserClaim,
			MaxAuthAge: cfg.SignIn.MaxAuthAge,
		},
	}
	if cli := cfg.CLI; cli != nil {
		access.Page.CLI = &httpapi.CLISettings{ClientID: cli.ClientID, Scopes: cli.Scopes, Resource: cli.Resource, Device: cli.Device, AgentClientID: cli.AgentClientID}
	}
	if vault := cfg.Vault; vault != nil {
		access.Page.Certificates = &httpapi.CertificateSettings{
			VaultAddr: vault.Addr, JWTMount: vault.JWTMount, JWTRole: vault.JWTRole, SignPath: vault.SSHSignPath, Principals: vault.Principals,
			KeychainMount: vault.KeychainMount, KeychainPrefix: vault.KeychainPrefix,
		}
	}
	if cfg.AccessService != nil {
		access.Directory = accessapi.New(directoryOptions(cfg.AccessService, provider))
	}
	if !meshGate(logger, cfg.Mesh, access) {
		return &httpapi.Access{Broken: true}
	}
	if issuer := certificateIssuer(logger, cfg); issuer != nil {
		access.Certificates = certs.NewService(issuer, logger)
		// Checked in the background, never waited for: the page signs by itself (Vault) until the relay has reached
		// the issuer, and the check is repeated every few minutes, logging only a change.
		go access.Certificates.Run(ctx, certs.CheckEvery)
	}
	// Read ahead, not waited for: the first sign-in then finds the issuer's endpoints and keys known. Startup does
	// not depend on it; an issuer that cannot be reached now is asked again when someone needs it.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := provider.Metadata(ctx); err != nil {
			logger.Warn("the sign-in issuer can't be reached yet", "err", err)
		}
	}()
	logger.Info("sign-in required",
		"issuer", cfg.SignIn.Issuer, "certificate_issuer", cfg.CertIssuer, "access_service", cfg.AccessService != nil,
		"access_service_static_token", cfg.AccessService != nil && cfg.AccessService.Token.IsSet(),
		"trusted_proxies", len(cfg.TrustedProxies), "relay_instance", cfg.RelayInstance, "cli_sign_in", cfg.CLI != nil, "mesh", cfg.Mesh != nil)
	return access
}

// The log fields main writes in more than one line.
const (
	keyProvider  = "provider"
	keyKeySource = "key_source"
)

// logTargets says where the relay's servers come from: the access service, the mesh (discovery) or SSH_TARGETS.
func logTargets(logger *slog.Logger, cfg config.Config, configured int) {
	switch {
	case cfg.Access.AccessService != nil:
		logger.Info("relay targets come from the access service", keyMaxSessions, cfg.RelayMaxSessions)
	case cfg.Access.Mesh.Discovery() && cfg.Access.Mode == config.AccessOn:
		logger.Info("relay targets come from the mesh", keyProvider, cfg.Access.Mesh.Provider, keyMaxSessions, cfg.RelayMaxSessions)
	case configured == 0:
		logger.Warn("SSH_TARGETS is not set: the relay refuses every connection")
	default:
		logger.Info("relay targets", "count", configured, keyMaxSessions, cfg.RelayMaxSessions)
	}
}

// agentPolicy gives the relay its agent policy (AGENT_*), with a working sign-in only: without one, or with broken
// settings, agent sessions are refused as every other is, or there is nobody to tell apart from an agent.
func agentPolicy(logger *slog.Logger, cfg config.Config, access *httpapi.Access) {
	agents := cfg.Agents
	if agents == nil || access == nil || access.Broken {
		return
	}
	access.Agents = &httpapi.AgentPolicy{
		Targets: agents.Targets, Networks: agents.Networks, MaxSession: agents.MaxSession,
		MaxPerPerson: agents.MaxPerPerson, MaxSessions: agents.MaxSessions,
		TicketsPerMinute: agents.TicketsPerMinute, CertificatesPerMinute: agents.CertificatesPerMinute,
		RequireAccessPolicy: agents.RequireAccessPolicy,
	}
	agentApp := cfg.Access.CLI != nil && cfg.Access.CLI.AgentClientID != ""
	logger.Info("agent access is on", "targets", len(agents.Targets), "networks", len(agents.Networks), "max_session", agents.MaxSession.String(),
		"max_per_person", agents.MaxPerPerson, keyMaxSessions, agents.MaxSessions, "agent_app", agentApp,
		"require_access_policy", agents.RequireAccessPolicy)
	logger.Warn("agents log in as the person: no certificate issuer path for agents, so an agent uses the person's own key and is that person on the server")
	if !agentApp {
		logger.Warn(logCooperativeOnly)
	}
}

// logCooperativeOnly is the warning for agent access without an agent app (docs/GUIDE.md, "Agents").
const logCooperativeOnly = "agent access binds cooperative clients only: without OIDC_AGENT_CLIENT_ID an agent is known by its client's word, and a client that says cli escapes the agent policy"

// meshGate sets up the mesh access check (docs/GUIDE.md, "Mesh access check (NetBird)" and "(Tailscale)") when it is
// configured. It reports false when the gate cannot be built from settings that passed internal/config, which cannot
// happen; the relay then refuses everything rather than run without the check it was told to make.
func meshGate(logger *slog.Logger, cfg *config.Mesh, access *httpapi.Access) bool {
	if cfg == nil {
		return true
	}
	var gate mesh.Gate
	var source mesh.Source
	var err error
	if cfg.Provider == config.MeshTailscale {
		gate, source, err = tailscaleGate(logger, cfg)
	} else {
		gate, source, err = netBirdGate(logger, cfg)
	}
	if err != nil {
		logger.Error("sign-in is misconfigured: the relay refuses every session until the settings are fixed", "problems", 1)
		return false
	}
	access.Gate, access.Discovery, access.MeshRecheckEvery, access.MeshSilenceLimit = gate, source, cfg.RecheckEvery, cfg.SilenceLimit
	return true
}

// The values of the discovery_source field of "mesh gate on".
const (
	discoveryGroups = "NETBIRD_TARGET_GROUPS"
	discoveryTags   = "TAILSCALE_TARGET_TAGS"
)

// discoveryFields are the fields of "mesh gate on" that say where the servers come from: discovery, and with it its
// setting and how many groups or tags that names.
func discoveryFields(source string, count int) []any {
	if count == 0 {
		return []any{"discovery", false}
	}
	return []any{"discovery", true, "discovery_source", source, "discovery_count", count}
}

// netBirdGate is the NetBird gate, and with NETBIRD_TARGET_GROUPS the source of the servers too.
func netBirdGate(logger *slog.Logger, cfg *config.Mesh) (mesh.Gate, mesh.Source, error) {
	gate, err := mesh.NewNetBird(mesh.NetBirdOptions{
		APIURL: cfg.NetBird.APIURL, Token: cfg.NetBird.Token.Reveal, UserMode: cfg.NetBird.Device == config.DeviceUser,
		ServerGroups: cfg.NetBird.ServerGroups, CacheTTL: cfg.CacheTTL, RatePerMinute: cfg.RatePerMinute, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	var source mesh.Source
	if groups := cfg.NetBird.TargetGroups; len(groups) > 0 {
		if source, err = gate.Discover(groups); err != nil {
			return nil, nil, err
		}
	}
	apiHost, _ := url.Parse(cfg.NetBird.APIURL)
	fields := append([]any{keyProvider, gate.Name(), "api_host", apiHost.Host, "device_mode", cfg.NetBird.Device},
		discoveryFields(discoveryGroups, len(cfg.NetBird.TargetGroups))...)
	logger.Info("mesh gate on", append(fields, "server_groups", len(cfg.NetBird.ServerGroups), "identity_claim", cfg.IdentityClaim,
		"email_verified_required", cfg.RequireEmailVerified, "api_rate", cfg.RatePerMinute, "silence_limit", cfg.SilenceLimit.String())...)
	if cfg.NetBird.Device == config.DeviceUser {
		logger.Warn("NETBIRD_DEVICE=user: any of the person's NetBird peers counts as their device, not only the one they connect from")
	}
	return gate, source, nil
}

// tailscaleGate is the Tailscale gate, and with TAILSCALE_TARGET_TAGS the source of the servers too. It does not wait
// for tailscaled: until the socket answers, nothing is allowed or listed.
func tailscaleGate(logger *slog.Logger, cfg *config.Mesh) (mesh.Gate, mesh.Source, error) {
	gate, err := mesh.NewTailscale(mesh.TailscaleOptions{Socket: cfg.Tailscale.Socket, Capability: cfg.Tailscale.Capability, Logger: logger})
	if err != nil {
		return nil, nil, err
	}
	var source mesh.Source
	if tags := cfg.Tailscale.TargetTags; len(tags) > 0 {
		if source, err = gate.Discover(tags, cfg.CacheTTL); err != nil {
			return nil, nil, err
		}
	}
	fields := append([]any{keyProvider, gate.Name(), "socket", cfg.Tailscale.Socket, "capability", cfg.Tailscale.Capability, "device_mode", config.DevicePeer},
		discoveryFields(discoveryTags, len(cfg.Tailscale.TargetTags))...)
	logger.Info("mesh gate on", append(fields, "identity_claim", cfg.IdentityClaim,
		"email_verified_required", cfg.RequireEmailVerified, "silence_limit", cfg.SilenceLimit.String())...)
	return gate, source, nil
}

// signInOptions are the token verifier's settings: the page's and the command line's clients, and the claims the
// local CA reads.
func signInOptions(cfg config.Access) oidc.Options {
	options := oidc.Options{Issuer: cfg.SignIn.Issuer, Audience: cfg.SignIn.Audience, ClientID: cfg.SignIn.ClientID, UserClaim: cfg.SignIn.UserClaim}
	if cfg.CLI != nil {
		options.CLIAudience, options.CLIClientID = cfg.CLI.Audience, cfg.CLI.ClientID
		options.AgentClientID, options.AgentRole = cfg.CLI.AgentClientID, cfg.CLI.AgentRole
	}
	options.MaxAuthAge = cfg.SignIn.MaxAuthAge
	if cfg.Mesh != nil {
		options.IdentityClaim, options.RequireEmailVerified = cfg.Mesh.IdentityClaim, cfg.Mesh.RequireEmailVerified
	}
	options.KeepClaims = keepClaims(cfg.LocalCA)
	return options
}

// certificateIssuer is the issuer the relay signs with: nil when certificates are not configured.
func certificateIssuer(logger *slog.Logger, cfg config.Access) certs.Issuer {
	switch {
	case (cfg.CertIssuer == config.IssuerVault || cfg.CertIssuer == config.IssuerOpenBao) && cfg.Vault != nil:
		return vaultIssuer(logger, cfg.Vault, cfg.CertIssuer)
	case cfg.CertIssuer == config.IssuerStepCA && cfg.StepCA != nil:
		step := cfg.StepCA
		logger.Info("certificates come from step-ca", "addr", step.URL, "people_provisioner", step.Provisioner)
		return certs.NewStepCA(certs.StepCAOptions{URL: step.URL, Provisioner: step.Provisioner, RootFingerprint: step.RootFingerprint, Principals: step.Principals})
	case cfg.CertIssuer == config.IssuerLocal && cfg.LocalCA != nil:
		return localIssuer(logger, cfg.LocalCA)
	}
	return nil
}

// vaultIssuer signs with Vault, or with OpenBao, which answers the same requests: name is the issuer's name.
func vaultIssuer(logger *slog.Logger, vault *config.Vault, name string) certs.Issuer {
	options := certs.VaultOptions{
		Name: name, Addr: vault.Addr, JWTMount: vault.JWTMount, JWTRole: vault.JWTRole, SignPath: vault.SSHSignPath,
		Principals: vault.Principals, Logger: logger,
	}
	if ca := vault.CA; ca != nil {
		options.ExtraRoots, options.Misconfigured = ca.Certificates, ca.Problem
		logVaultCAs(logger, ca.Certificates)
	}
	return certs.NewVault(options)
}

// localIssuer signs with the relay's own CA key: one the configuration has read once from a file, or one a cloud key
// service holds. The log names the CA by its public key's fingerprint, the one servers must trust (GET
// /api/v1/certificates/ca); never the key itself. A key in a key service is named at startup and its fingerprint
// logged once the service has answered (the background check).
func localIssuer(logger *slog.Logger, local *config.LocalCA) certs.Issuer {
	options := localOptions(local)
	fields := []any{keyKeySource, local.KeySource, "ttl", local.TTL.String(), "principals", strings.Join(local.Principals, ","),
		"user_principal", local.UserPrincipal, "required_claim", local.RequiredClaim.Name,
		"extensions", strings.Join(local.Extensions, ","), "source_address", local.SourceAddress}
	if local.KeySource == config.KeySourceFile {
		signer := local.Key.Signer()
		if signer == nil {
			return nil
		}
		options.Signer = signer
		fields = append(fields, "key_file", local.KeyFile, "ca_key_type", signer.PublicKey().Type(), "ca_fingerprint", ssh.FingerprintSHA256(signer.PublicKey()))
	} else {
		options.Source = keySource(logger, local)
		fields = append(fields, "key", local.KeyRef)
		logger.Info("the CA key is in a cloud key service; its fingerprint is logged once it has been read", keyKeySource, local.KeySource, "key", local.KeyRef)
		logger.Warn("a CA key in a cloud key service is experimental: it has been tested against stand-ins, not the real service; check one signature end to end before relying on it", keyKeySource, local.KeySource)
	}
	logger.Info("certificates are signed by the relay's own CA", fields...)
	return certs.NewLocal(options)
}

// localOptions is the local CA's policy from its settings: everything but the key itself, which localIssuer adds.
func localOptions(local *config.LocalCA) certs.LocalOptions {
	return certs.LocalOptions{
		KeyFile: local.KeyFile, TTL: local.TTL, Principals: local.Principals, UserPrincipal: local.UserPrincipal,
		UserDomain: local.UserDomain, VerifiedEmail: local.VerifiedEmail, DenyUsers: local.DenyUsers,
		RequiredClaim: certs.RequiredClaim{Name: local.RequiredClaim.Name, Value: local.RequiredClaim.Value},
		Extensions:    local.Extensions, SourceAddress: local.SourceAddress,
	}
}

// keepClaims are the token claims the sign-in keeps for the issuer to read: the local CA's required claim, if any.
func keepClaims(local *config.LocalCA) []string {
	if local == nil || local.RequiredClaim.Name == "" {
		return nil
	}
	return []string{local.RequiredClaim.Name}
}

// keySource is the CA key in its cloud key service; in a build without that provider, a source that always says so
// (the relay then signs nothing: it fails closed).
func keySource(logger *slog.Logger, local *config.LocalCA) certs.KeySource {
	backend := kms.New(local.KeySource, local.KeyRef)
	if backend == nil {
		return kms.Unsupported(local.KeySource, local.KeyRef)
	}
	return kms.NewSource(backend, logger)
}

// logVaultCAs says once which CA certificates from VAULT_CA_CERT the relay's Vault client trusts besides the system's
// roots: each one's common name and SHA-256, never the certificate.
func logVaultCAs(logger *slog.Logger, extra []*x509.Certificate) {
	if len(extra) == 0 {
		return
	}
	described := make([]string, 0, len(extra))
	for _, certificate := range extra {
		described = append(described, certs.DescribeCA(certificate))
	}
	logger.Info("the Vault client trusts extra CA certificates besides the system's", logSetting, "VAULT_CA_CERT", "cas", strings.Join(described, "; "))
}

// directoryOptions says how the relay signs in to the access service: with its static token when one is configured,
// otherwise with client credentials at the configured token endpoint or, without one, at the sign-in issuer's.
func directoryOptions(service *config.AccessService, provider *oidc.Provider) accessapi.Options {
	if service.Token.IsSet() {
		return accessapi.Options{APIURL: service.APIURL, Token: service.Token.Reveal}
	}
	tokenURL := func(context.Context) (string, error) { return service.TokenURL, nil }
	if service.TokenURL == "" {
		tokenURL = func(ctx context.Context) (string, error) {
			metadata, err := provider.Metadata(ctx)
			return metadata.TokenEndpoint, err
		}
	}
	return accessapi.Options{
		APIURL: service.APIURL, TokenURL: tokenURL, ClientID: service.ClientID, Scope: service.Scope,
		Credential: service.ClientSecret.Reveal,
	}
}

// newAssist turns the AI suggestions on where AI_PROVIDER is set completely (docs/GUIDE.md, "AI suggestions"): nil, and no
// route, otherwise. They need sign-in unless AI_ALLOW_WITHOUT_SIGN_IN=on; with broken sign-in settings they stay off.
// The key is never logged.
func newAssist(logger *slog.Logger, cfg *config.Assist, access config.AccessMode) *assist.Service {
	if cfg == nil {
		return nil
	}
	switch {
	case access == config.AccessBroken:
		logger.Warn("AI suggestions are off: sign-in is misconfigured")
		return nil
	case access == config.AccessOff && !cfg.AllowWithoutSignIn:
		logger.Warn("AI suggestions are off: there is no sign-in and AI_ALLOW_WITHOUT_SIGN_IN is not on")
		return nil
	case access == config.AccessOff:
		logger.Warn("AI suggestions are on without sign-in: limits are per client address")
	}
	address, _ := url.Parse(cfg.URL)
	logger.Info("AI suggestions are on", "provider", cfg.Provider, "model", cfg.Model, "url_host", address.Host, "kinds", cfg.Kinds,
		"rate_per_hour", cfg.RatePerHour, "tokens_per_day", cfg.TokensPerDay, "tokens_per_day_total", cfg.TokensPerDayTotal,
		"max_input_bytes", cfg.MaxInputBytes, "timeout_s", int(cfg.Timeout.Seconds()), "sign_in_required", !cfg.AllowWithoutSignIn || access != config.AccessOff)
	return assist.FromConfig(cfg, logger)
}
