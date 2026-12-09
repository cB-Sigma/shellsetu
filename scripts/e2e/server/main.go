// Command server is the end-to-end suite's stand-in for cmd/server: the real router (so the real relay, security
// headers, compression and file serving) over the built web app in web/dist, with one difference: the relay's dialer
// sends each named target of -targets to an address given on the command line, because the suite's servers stand at
// loopback addresses that a listed server's host (or a personal connection, which never reaches loopback) stands in
// for. The address it listens on is its public host (PUBLIC_HOST in
// production), so it must be opened under exactly that address: http://127.0.0.1:<port>, not http://localhost:<port>.
//
//	go run ./scripts/e2e/server -dist web/dist -targets dev=127.0.0.1:2201,down=127.0.0.1:1
//
// With -signed-in <CA key file> it also stands in for a production deployment's surroundings (signedin.go): a fake
// sign-in issuer, a fake Vault that signs with that CA, and a fake access service that offers the targets; the relay then
// requires a sign-in exactly as it does with the real ones. It prints their addresses after "listening". With
// -keychain as well, that Vault keeps people's keychains (docs/KEYCHAIN.md) and the page is told where. With
// -keychain-aws instead, a fake AWS (internal/devauth, AWS) keeps them, as KEYCHAIN_DRIVER=aws does in production, and
// the page is told its loopback address as the AWS keychain's test endpoint; with -keychain-gcp, a fake Google
// (internal/devauth, GCP) keeps them, as KEYCHAIN_DRIVER=gcp does, and the page is told its address likewise. The relay
// signs the certificates with that Vault, as production does; with -relay-vault-unreachable it cannot reach it and
// the page signs by itself, with -step-ca a fake step-ca signs instead (printed as "stepca", in place of "vault"),
// and with -local-ca the relay signs with the CA key file itself (printed as "localca <fingerprint>").
//
// With -netbird as well, the relay asks a fake NetBird (the mesh access check, internal/mesh) after the access service: the
// browser's address is the signed-in person's device, and every target given another address with -hosts is a server
// peer that device may reach. Its address is printed as "netbird", after "access". With -tailscale instead, the
// relay asks a fake tailscaled's LocalAPI over a unix socket (signedin_tailscale.go) the same way; the address of that
// fake's controls is printed as "tailscale", after "access". With -discovery as well, the relay asks no access service: the
// servers are found in the fake mesh (NETBIRD_TARGET_GROUPS or TAILSCALE_TARGET_TAGS), each named after its target,
// next to a stray one the mesh's check refuses, and the relay checks each one as it does any other.
//
// With -ssh-targets <SSH_TARGETS> the listed servers are read from that value by internal/config, as production reads
// SSH_TARGETS (name=host:port included), and dialled by the production dialer (httpapi.DialSSH) on their own ports;
// -targets is then not used for them.
//
// With -allowed-networks <networks> the relay carries personal connections as SSH_ALLOWED_NETWORKS makes it (the
// value is read by internal/config, as in production), and -addresses says where the dialer sends each address that
// a person may type (an address with a port other than 22 is written address:port, [address]:port for IPv6); -hosts gives a listed target another address than the loopback one it is dialled at, so that
// the suite has a listed server whose address is one a person could type.
//
// With -ai, AI suggestions are on without sign-in (AI_ALLOW_WITHOUT_SIGN_IN), read from the AI_* settings as in
// production but pointed at a fake Anthropic API (ai.go) that answers from a script; its address is printed as "ai".
//
// It prints "listening <addr>" once it serves. Test tooling only: the Dockerfile builds ./cmd/server and nothing
// else, so this never reaches the image.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/internal/config"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/runtimeenv"
)

// options are the command line's flags.
type options struct {
	listen, dist, targetList, caKey, allowed, addressList, hostList, keychainDriver, autoLock, sshTargets, wag, wagCA, wagGateway, policy string
	wagGatewaySSH                                                                                                                         bool
	maxSessions                                                                                                                           int
	keychain, stepCA, localCA, vaultUnreachable, netBird, tailscale, discovery, keychainAWS, keychainGCP, ai, verbose                     bool
}

func parseFlags() options {
	var o options
	flag.StringVar(&o.listen, "listen", "127.0.0.1:0", "address to serve on")
	flag.StringVar(&o.dist, "dist", "web/dist", "the built web app")
	flag.StringVar(&o.targetList, "targets", "", "name=host:port,... ; where the relay dials each target")
	flag.IntVar(&o.maxSessions, "max-sessions", 0, "the relay's session limit (0: its default)")
	flag.StringVar(&o.caKey, "signed-in", "", "require sign-in, with fakes for the issuer, Vault and the access service; the value is the SSH CA key file the fake Vault signs with")
	flag.BoolVar(&o.keychain, "keychain", false, "with -signed-in: the fake Vault also keeps people's keychains, and the page is told where")
	flag.BoolVar(&o.stepCA, "step-ca", false, "with -signed-in: a fake step-ca signs the certificates instead of a fake Vault, and there is no Vault")
	flag.BoolVar(&o.keychainGCP, "keychain-gcp", false, "with -signed-in: KEYCHAIN_DRIVER=gcp, kept by a fake Google STS and Secret Manager on loopback (printed as \"gcp\", after \"access\")")
	flag.BoolVar(&o.keychainAWS, "keychain-aws", false, "with -signed-in: KEYCHAIN_DRIVER=aws, kept by a fake AWS on loopback (printed as \"aws\", after \"access\")")
	flag.BoolVar(&o.localCA, "local-ca", false, "with -signed-in: the relay signs with the CA key file itself (CERT_ISSUER=local), and there is no Vault")
	flag.BoolVar(&o.vaultUnreachable, "relay-vault-unreachable", false, "with -signed-in: the relay cannot reach the fake Vault, so the page signs by itself")
	flag.BoolVar(&o.netBird, "netbird", false, "with -signed-in: the relay asks a fake NetBird about every decision (the mesh access check); its address is printed as \"netbird\" after \"access\"")
	flag.BoolVar(&o.tailscale, "tailscale", false, "with -signed-in: the relay asks a fake tailscaled's LocalAPI about every decision (the mesh access check); its controls' address is printed as \"tailscale\" after \"access\"")
	flag.BoolVar(&o.discovery, "discovery", false, "with -netbird or -tailscale: the servers are found in the fake mesh (NETBIRD_TARGET_GROUPS, TAILSCALE_TARGET_TAGS) instead of the access service")
	flag.StringVar(&o.allowed, "allowed-networks", "", "SSH_ALLOWED_NETWORKS: the networks personal connections may reach (empty: none)")
	flag.StringVar(&o.sshTargets, "ssh-targets", "", "SSH_TARGETS: listed servers read as production reads them, dialled on their own ports by the production dialer")
	flag.StringVar(&o.addressList, "addresses", "", "address=host:port,... ; where the relay dials an address a person typed")
	flag.StringVar(&o.hostList, "hosts", "", "name=address,... ; the address a listed target shows instead of the one it is dialled at")
	flag.BoolVar(&o.ai, "ai", false, "AI suggestions on, without sign-in, answered by a fake Anthropic API (printed as \"ai\")")
	flag.StringVar(&o.keychainDriver, "keychain-driver", "", "KEYCHAIN_DRIVER: auto (also when empty), vault, local or off")
	flag.StringVar(&o.autoLock, "keychain-autolock", "", "KEYCHAIN_AUTOLOCK_MIN: minutes an unlocked browser keychain stays open (empty: 15)")
	flag.StringVar(&o.wag, "wag", "", "WAG mode: the relay's own agents (a stand-in platform's grants, the agent deploy for agentbox), whose remote MCP service is this resource; the grant minter's address is printed as \"wag\"")
	flag.StringVar(&o.wagCA, "wag-ca", "", "with -wag or -wag-gateway: the SSH CA key file the relay signs the agents' certificates with")
	flag.StringVar(&o.wagGateway, "wag-gateway", "", "gateway mode: the relay takes a stand-in wag-gateway's tokens for this resource (the remote MCP service's); printed as \"gateway <issuer> <minter> <TLS certificate file>\"")
	flag.StringVar(&o.policy, "policy", "", "with -wag: the external policy, a stand-in decision point speaking authzen or opa (printed as \"policy <address>\" after \"wag\"), and a person of the page's (signed in with a fixed token) asked about too")
	flag.BoolVar(&o.wagGatewaySSH, "wag-gateway-ssh", false, "with -wag-gateway: the stand-in gateway signs the certificates (WAG_GATEWAY_SSH_SIGN)")
	flag.BoolVar(&o.verbose, "verbose", false, "log at info level: the relay's opened and closed lines, with how a session ended (for running it by hand; the suite does not)")
	flag.Parse()
	return o
}

func main() {
	o := parseFlags()
	level := slog.LevelWarn
	if o.verbose {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	addresses := pairs(o.addressList)
	targets := listTargets(o.targetList, pairs(o.hostList), addresses)
	var ai *fakeAI
	if o.ai {
		ai = newFakeAI()
		defer ai.server.Close()
	}
	personal := loadSettings(o, ai, logger)
	listed := map[string]bool{}
	for _, target := range personal.SSHTargets {
		targets = append(targets, httpapi.Target{ID: target.Name, Name: target.Name, Host: target.Host, Port: target.Port})
		listed[target.Name] = true
	}
	// A listed target is dialled by its name, an address a person typed by the address (which is its name too, with
	// its port when that is not 22); one of -ssh-targets as production dials it.
	dial := func(ctx context.Context, target httpapi.Target) (net.Conn, error) {
		if listed[target.ID] {
			// A listed server at a documentation address (a port of the person's choosing is never dialled on
			// loopback) is sent where -addresses says; any other as production dials it.
			if address, ok := addresses[endpointText(target)]; ok {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "tcp", address)
			}
			return httpapi.DialSSH(ctx, target)
		}
		address, ok := addresses[target.Name]
		if !ok {
			return nil, fmt.Errorf("the suite has no server at %s", target.Host)
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", address)
	}
	relay := httpapi.NewRelay(logger, targets, o.maxSessions, dial)

	listener, err := net.Listen("tcp", o.listen)
	if err != nil {
		fail(err)
	}
	fakes := startFakes(o, "http://"+listener.Addr().String(), targets)
	access, wag := accessOf(o, fakes, listener.Addr().String(), logger)
	script, _ := runtimeenv.Script(os.Environ())
	handler := httpapi.NewRouter(httpapi.Deps{
		Logger:     logger,
		Web:        os.DirFS(o.dist),
		RuntimeEnv: script,
		Relay:      relay,
		// As with PUBLIC_HOST in production: only this address is answered, and the relay accepts only its origin.
		PublicHost: listener.Addr().String(),
		Access:     access,
		// As with SSH_ALLOWED_NETWORKS in production: none unless the flag names networks.
		PersonalNetworks: personal.Personal.Networks,
		Assist:           assistant(personal, ai, logger),
		Keychain:         keychainSettings(o, personal, fakes),
		WAG:              wagAuthority(wag),
	})
	if fakes != nil {
		fakes.run(relay, logger)
	}
	announce(fakes, wag, ai)
	// The suite reads this line to learn the port; in signed-in and WAG modes it comes after the fakes' addresses.
	fmt.Printf("listening %s\n", listener.Addr())
	_ = http.Serve(listener, handler)
}

// announce prints where the suite finds the fakes: WAG mode's grant minter, the signed-in fakes, the fake AI.
func announce(fakes *signedIn, wag *wagRelay, ai *fakeAI) {
	if wag != nil {
		fmt.Println(wag.line)
	}
	if fakes != nil {
		for _, line := range fakes.lines {
			fmt.Println(line)
		}
	}
	if ai != nil {
		fmt.Println("ai " + ai.server.URL)
	}
}

// accessOf is the relay's access settings: the signed-in fakes', WAG mode's (with its authorization server), or none.
func accessOf(o options, fakes *signedIn, address string, logger *slog.Logger) (*httpapi.Access, *wagRelay) {
	if o.wagGateway != "" {
		gateway, err := newGatewayRelay(wagOrigin(address), o.wagGateway, o.wagCA, o.wagGatewaySSH, logger)
		if err != nil {
			fail(err)
		}
		return gateway.access, gateway
	}
	if o.wag != "" {
		wag, err := newWAGRelay(wagOrigin(address), o.wag, o.wagCA, o.policy, logger)
		if err != nil {
			fail(err)
		}
		return wag.access, wag
	}
	if fakes != nil {
		return fakes.access, nil
	}
	return nil, nil
}

// wagAuthority is WAG mode's authorization server; nil without it.
func wagAuthority(wag *wagRelay) *agentauth.Authority {
	if wag == nil {
		return nil
	}
	return wag.authority
}

// keychainSettings is as with KEYCHAIN_DRIVER and KEYCHAIN_AUTOLOCK_MIN in production; with -keychain-aws or
// -keychain-gcp, that keychain.
func keychainSettings(o options, personal config.Config, fakes *signedIn) httpapi.KeychainSettings {
	return e2eKeychain(httpapi.KeychainSettings{Driver: e2eKeychainDriver(o.keychainDriver, personal.Keychain.Driver), AutoLockMinutes: personal.Keychain.AutoLockMinutes}, fakes)
}

// assistant is the AI service the relay is given: none without AI settings, and never a real one with -ai (without
// the fake's address the suite does not start).
func assistant(personal config.Config, ai *fakeAI, logger *slog.Logger) *assist.Service {
	if ai != nil && (personal.Assist == nil || personal.Assist.URL != ai.server.URL) {
		fmt.Fprintln(os.Stderr, "e2e server: -ai: the AI settings do not point at the fake")
		os.Exit(2)
	}
	if personal.Assist == nil {
		return nil
	}
	return assist.FromConfig(personal.Assist, logger)
}

// endpointText is how -addresses names where target is dialled: its host, with ":port" when the port is not 22.
func endpointText(target httpapi.Target) string {
	if target.Port == 0 || target.Port == 22 {
		return target.Host
	}
	return net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
}

// fail ends the program over a setup error.
func fail(err error) {
	fmt.Fprintln(os.Stderr, "e2e server:", err)
	os.Exit(1)
}

// listTargets reads -targets: each target shows the address -hosts gives it, else the one it is dialled at, and is
// dialled (addresses, by its name) at the address given.
func listTargets(list string, shown, addresses map[string]string) []httpapi.Target {
	var targets []httpapi.Target
	for _, entry := range strings.Split(list, ",") {
		name, address, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok {
			continue
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			fmt.Fprintf(os.Stderr, "e2e server: target %q: %v\n", entry, err)
			os.Exit(2)
		}
		if other, ok := shown[name]; ok {
			host = other
		}
		targets = append(targets, httpapi.Target{Name: name, Host: host})
		addresses[name] = address
	}
	return targets
}

// loadSettings reads the settings the flags stand in for through config.Load, as production reads the environment.
// With -ai, the AI settings production reads are pointed at the fake: a plain-http loopback address is allowed for
// testing.
func loadSettings(o options, ai *fakeAI, logger *slog.Logger) config.Config {
	settings := map[string]string{"SSH_TARGETS": o.sshTargets, "SSH_ALLOWED_NETWORKS": o.allowed, "KEYCHAIN_DRIVER": o.keychainDriver, "KEYCHAIN_AUTOLOCK_MIN": o.autoLock}
	if ai != nil {
		for key, value := range map[string]string{
			"AI_PROVIDER": "anthropic", "AI_API_URL": ai.server.URL, "AI_API_KEY": "e2e-fake-key-not-real", "AI_DISPLAY_NAME": "Fake AI (e2e)",
			"AI_ALLOW_WITHOUT_SIGN_IN": "on", "AI_RATE_PER_HOUR": "50",
		} {
			settings[key] = value
		}
	}
	loaded, warnings := config.Load(func(key string) string { return settings[key] })
	for _, warning := range warnings {
		logger.Warn(warning)
	}
	return loaded
}

// startFakes starts the signed-in surroundings (-signed-in); nil without them.
func startFakes(o options, origin string, targets []httpapi.Target) *signedIn {
	if o.caKey == "" {
		return nil
	}
	fakes, err := newSignedIn(origin, o.caKey, targets, o.keychain, signingOptions{stepCA: o.stepCA, localCA: o.localCA, relayVaultUnreachable: o.vaultUnreachable, netBird: o.netBird, tailscale: o.tailscale, discovery: o.discovery, aws: o.keychainAWS, gcp: o.keychainGCP})
	if err != nil {
		fail(err)
	}
	return fakes
}

// pairs reads "key=value,key=value".
func pairs(list string) map[string]string {
	found := map[string]string{}
	for _, entry := range strings.Split(list, ",") {
		if key, value, ok := strings.Cut(strings.TrimSpace(entry), "="); ok {
			found[key] = value
		}
	}
	return found
}

// e2eKeychain is settings, or with -keychain-aws or -keychain-gcp that fake's keychain in their place.
func e2eKeychain(settings httpapi.KeychainSettings, fakes *signedIn) httpapi.KeychainSettings {
	switch {
	case fakes == nil:
	case fakes.aws != nil:
		settings.Driver, settings.AWS = "aws", fakes.aws
	case fakes.gcp != nil:
		settings.Driver, settings.GCP = "gcp", fakes.gcp
	}
	return settings
}

// e2eKeychainDriver is the driver the relay is given. The suite's Vault is a fake that config.Load does not see, so
// auto and vault are left to the relay, which decides them from its access settings as config.Load does from the
// environment; the other values are what config.Load read.
func e2eKeychainDriver(flag string, loaded config.KeychainDriver) string {
	switch strings.TrimSpace(flag) {
	case "", string(config.KeychainAuto):
		return string(config.KeychainAuto)
	case string(config.KeychainVault):
		return string(config.KeychainVault)
	}
	return string(loaded)
}
