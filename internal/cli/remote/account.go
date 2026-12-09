// Package remote is what the command-line client and its MCP server do on the person's own machine that the page does
// in the browser: it signs in to the relay with the stored sign-in, makes an Ed25519 key in memory and has the relay
// sign it, asks for a ticket, and runs SSH over the relay's WebSocket with internal/sshclient. The relay only carries
// encrypted bytes; the private key is never written anywhere.
package remote

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/relayclient"
	"github.com/cb-sigma/shellsetu/internal/cli/signin"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// Account is a person at one relay: their sign-in, the relay, and what has been trusted there.
type Account struct {
	Relay  *relayclient.Client
	Config relayclient.Config
	// Server is the relay's address as text, the key of the sign-in and the known hosts.
	Server     string
	KnownHosts *KnownHosts
	// Identity, when set, is the person's own key (and certificate) to log in with instead of a certificate the
	// relay signs ("My key" in the page).
	Identity *sshclient.Identity

	store signin.Store
	http  *http.Client
	now   func() time.Time

	mu      sync.Mutex
	session *signin.Session
	issued  *issued
	// certificateUser logs in as the signed certificate's one principal when a request names no user (ForAgent).
	certificateUser bool
}

// AgentOptions are what ForAgent needs: the relay, the agent's bearer token, and the host keys to trust.
type AgentOptions struct {
	Server string
	HTTP   *http.Client
	// UserAgent names the program in requests to the relay.
	UserAgent string
	// Token answers the agent's current access token: the relay's own (WAG), which the relay checks itself.
	Token func(ctx context.Context) (string, error)
	// KnownHosts are the host keys trusted; in memory (NewMemoryKnownHosts), never a file.
	KnownHosts *KnownHosts
}

// ForAgent is an account for one of the relay's own agents (WAG) that the remote MCP service acts for: no stored
// sign-in and nothing written; the bearer token is the agent's access token, every request says clientKind "agent",
// and a connection logs in as the one principal of the certificate the relay signs for the agent.
func ForAgent(ctx context.Context, options AgentOptions) (*Account, error) {
	server, err := relayclient.ParseServer(options.Server)
	if err != nil {
		return nil, err
	}
	if options.HTTP == nil {
		options.HTTP = relayclient.HTTPClient()
	}
	token := options.Token
	account := &Account{
		Relay: &relayclient.Client{Server: server, HTTP: options.HTTP, Kind: relayclient.KindAgent, UserAgent: options.UserAgent,
			Token: func(ctx context.Context, _ bool) (string, error) { return token(ctx) }},
		Server: relayclient.Name(server), KnownHosts: options.KnownHosts, http: options.HTTP, now: time.Now, certificateUser: true,
	}
	if account.Config, err = account.Relay.Config(ctx); err != nil {
		return nil, err
	}
	if !account.Config.SignsCertificates() {
		return nil, errors.New("the relay signs no certificates: its agents cannot log in through this service")
	}
	return account, nil
}

// certificatePrincipal is the one principal of the certificate signed last; empty when there is none, or several.
func (a *Account) certificatePrincipal() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.issued == nil || len(a.issued.principals) != 1 {
		return ""
	}
	return a.issued.principals[0]
}

// Options are what Open needs.
type Options struct {
	Server string
	// Dir is the configuration directory (signin.ConfigDir).
	Dir   string
	Store signin.Store
	// Kind is what the relay is told this client is (relayclient.KindCLI or KindAgent). With KindAgent, where the
	// relay has an agent app (OIDC_AGENT_CLIENT_ID), the agent app's sign-in is used (`shellsetu login --agent`), never
	// the person's.
	Kind string
	HTTP *http.Client
	// UserAgent names the program in requests to the relay.
	UserAgent string
}

// Open reads the relay's settings and the stored sign-in. A relay that asks for a sign-in nobody has made here is
// signin.ErrSignedOut: the person runs `shellsetu login`, nothing here starts a sign-in.
func Open(ctx context.Context, options Options) (*Account, error) {
	server, err := relayclient.ParseServer(options.Server)
	if err != nil {
		return nil, err
	}
	if options.HTTP == nil {
		options.HTTP = relayclient.HTTPClient()
	}
	name := relayclient.Name(server)
	// An organisation's list of relays is checked before the relay is asked anything, whatever its sign-in.
	if _, err := signin.ListedRelay(options.Dir, name); err != nil {
		return nil, err
	}
	account := &Account{
		Relay:      &relayclient.Client{Server: server, HTTP: options.HTTP, Kind: options.Kind, UserAgent: options.UserAgent},
		Server:     name,
		KnownHosts: NewKnownHosts(options.Dir, name),
		store:      options.Store,
		http:       options.HTTP,
		now:        time.Now,
	}
	if account.Config, err = account.Relay.Config(ctx); err != nil {
		return nil, err
	}
	switch account.Config.SignIn.State {
	case "off":
		return account, nil
	case "on":
	case "misconfigured":
		return nil, errors.New("sign-in is not set up completely on this server; nothing can be opened until its administrator fixes it")
	default:
		return nil, errors.New("this server cannot reach its sign-in service right now; try again shortly")
	}
	settings, key, err := signInOf(account.Config, server, options.Kind)
	if err != nil {
		return nil, err
	}
	// What the person confirmed at their first sign-in here must still hold, before a token is shown to the relay.
	if err := signin.CheckTrust(options.Dir, key, settings); err != nil {
		return nil, signedOutAs(err, key != name)
	}
	if account.session, err = options.Store.Load(key); err != nil {
		return nil, err
	}
	if account.session == nil || signin.TrustOf(sessionSettings(account.session)) != signin.TrustOf(settings) {
		return nil, signedOutAs(signin.ErrSignedOut, key != name)
	}
	account.Relay.Token = account.token
	return account, nil
}

// signInOf is the sign-in a client of kind uses at the relay, and the key it is kept under: the agent app's for an
// agent where the relay has one, the command-line client's otherwise.
func signInOf(config relayclient.Config, server *url.URL, kind string) (signin.Settings, string, error) {
	name := relayclient.Name(server)
	if kind == relayclient.KindAgent && config.CLI != nil && config.CLI.AgentClientID != "" {
		settings, err := relayclient.AgentSignIn(config, server)
		return settings, signin.AgentKey(name), err
	}
	settings, err := relayclient.CLISignIn(config, server)
	return settings, name, err
}

// signedOutAs says, for the agent app's sign-in, which login is missing.
func signedOutAs(err error, agent bool) error {
	if agent && errors.Is(err, signin.ErrSignedOut) {
		return signin.ErrAgentSignedOut
	}
	return err
}

// sessionSettings are the settings a stored sign-in was made with.
func sessionSettings(session *signin.Session) signin.Settings {
	return signin.Settings{Issuer: session.Issuer, ClientID: session.ClientID, Resource: session.Resource, Scopes: session.Scopes}
}

// User is who is signed in; empty without sign-in.
func (a *Account) User() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session == nil {
		return ""
	}
	return a.session.User
}

// token is the bearer token to present, renewed with the refresh token when it is close to expiry, or when fresh asks
// for one the issuer has just issued (step-ca takes each ID token once). A renewal is saved where the sign-in is kept.
func (a *Account) token(ctx context.Context, fresh bool) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !fresh && a.session.Usable(now) {
		return a.session.Bearer(), nil
	}
	if err := a.session.Refresh(ctx, a.http, now); err != nil {
		// An issuer that could not be asked leaves a token that is still valid usable.
		if !fresh && !errors.Is(err, signin.ErrSignedOut) && a.session.Expiry.After(now) {
			return a.session.Bearer(), nil
		}
		return "", err
	}
	if _, err := a.store.Save(a.session); err != nil {
		return "", err
	}
	return a.session.Bearer(), nil
}

// Find is the server the person called name: a listed server whose ID, name or address (host, or host:port when its
// port is not 22) is name (letter case aside), or, where the relay allows personal connections, an IP address with an
// optional port ("192.0.2.10", "192.0.2.10:2222", "[2001:db8::1]:2222", optionally after "addr:"). A listed server's
// ID or name followed by ":<port>" is that server on a port of the person's choosing (relayclient.Target.OnPort).
func (a *Account) Find(ctx context.Context, name string) (relayclient.Target, error) {
	return a.FindOn(ctx, name, 0)
}

// FindOn is Find, on port when it is not 0 (shellsetu ssh -p): the port chosen for a listed server, or the port of an
// address written without one. A port written in name that is not port is refused.
func (a *Account) FindOn(ctx context.Context, name string, port int) (relayclient.Target, error) {
	targets, err := a.Relay.Targets(ctx)
	if err != nil {
		return relayclient.Target{}, err
	}
	wanted := strings.TrimSpace(name)
	found, err := listedAs(targets, wanted, name, func(t relayclient.Target) []string { return []string{t.ID, t.Name, t.Address()} })
	if err != nil || found != nil {
		return chosen(found, 0, port, err)
	}
	if base, typed, ok := cutPort(wanted); ok {
		found, err = listedAs(targets, base, name, func(t relayclient.Target) []string { return []string{t.ID, t.Name} })
		if err != nil || found != nil {
			return chosen(found, typed, port, err)
		}
	}
	// Personal connections are not the access service's to authorize or record, so an agent never gets one.
	if endpoint, ok := sshaddr.ParseTyped(wanted); ok && a.Config.PersonalConnections && a.Relay.Kind != relayclient.KindAgent {
		address := endpoint.Addr().String()
		typed := int(endpoint.Port())
		if typed == sshaddr.DefaultPort {
			typed = 0
		}
		personal := relayclient.Target{ID: relayclient.PersonalPrefix + sshaddr.PersonalText(endpoint), Name: address, Host: address, Port: int(endpoint.Port())}
		return chosen(&personal, typed, port, nil)
	}
	return relayclient.Target{}, fmt.Errorf("%q is not among the servers you can reach through %s (`shellsetu ls` lists them)", name, a.Server)
}

// listedAs is the one listed server one of whose names (as names gives them) is wanted, letter case aside; nil when
// there is none, an error when there are several.
func listedAs(targets []relayclient.Target, wanted, asked string, names func(relayclient.Target) []string) (*relayclient.Target, error) {
	var found []relayclient.Target
	for _, target := range targets {
		if slices.ContainsFunc(names(target), func(n string) bool { return strings.EqualFold(n, wanted) }) {
			found = append(found, target)
		}
	}
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
		return &found[0], nil
	}
	return nil, fmt.Errorf("%q names more than one server; use its ID (`shellsetu ls` lists them)", asked)
}

// cutPort reads "<name>:<port>": the name and the port, written as sshaddr.ParsePort reads it.
func cutPort(text string) (string, int, bool) {
	at := strings.LastIndex(text, ":")
	if at <= 0 {
		return "", 0, false
	}
	port, ok := sshaddr.ParsePort(text[at+1:])
	return text[:at], port, ok
}

// chosen is found on the port the person chose: typed (written after the name; 0 when none was) or flag (-p; 0 when
// not given), which must agree when both are given.
func chosen(found *relayclient.Target, typed, flag int, err error) (relayclient.Target, error) {
	switch {
	case err != nil:
		return relayclient.Target{}, err
	case typed != 0 && flag != 0 && typed != flag:
		return relayclient.Target{}, fmt.Errorf("the server is written with port %d and -p says %d; give one", typed, flag)
	}
	return found.OnPort(max(typed, flag)), nil
}

// issued is a key the relay signed, kept in memory only, and reused while it has time left (see reusable).
type issued struct {
	principals  []string
	identity    sshclient.Identity
	claim       relayclient.Claim
	validBefore time.Time
	lifetime    time.Duration
}

// reusable: as the page does, a certificate is replaced a fifth of its lifetime before it expires, at least 30
// seconds and at most 5 minutes before.
func (i *issued) reusable(now time.Time) bool {
	margin := min(max(i.lifetime/5, 30*time.Second), 5*time.Minute)
	return i.validBefore.Sub(now) > margin
}

// login is the identity a connection logs in with and what its ticket says about it.
func (a *Account) login(ctx context.Context, password bool) (sshclient.Identity, relayclient.Claim, error) {
	switch {
	case password:
		return sshclient.Identity{}, relayclient.Claim{}, nil
	case a.Identity != nil:
		return ownIdentity(*a.Identity, a.now())
	case !a.Config.SignsCertificates():
		return sshclient.Identity{}, relayclient.Claim{}, errors.New("this server's relay does not sign certificates; log in with your own key (--identity <file>) or a password (--password)")
	}
	return a.certificate(ctx)
}

// certificate is a key made in memory and signed by the relay, reused while it has time left.
func (a *Account) certificate(ctx context.Context) (sshclient.Identity, relayclient.Claim, error) {
	a.mu.Lock()
	cached := a.issued
	a.mu.Unlock()
	if cached != nil && cached.reusable(a.now()) {
		return cached.identity, cached.claim, nil
	}
	private, public, err := sshclient.GenerateKey()
	if err != nil {
		return sshclient.Identity{}, relayclient.Claim{}, err
	}
	signed, err := a.Relay.Sign(ctx, public, a.Config.StepCA())
	if err != nil {
		return sshclient.Identity{}, relayclient.Claim{}, fmt.Errorf("no certificate: %w", err)
	}
	identity := sshclient.Identity{PrivateKey: private, Certificate: signed.Certificate}
	_, info, failure := sshclient.ParseIdentity(identity)
	if failure != nil || info.Certificate == nil {
		return sshclient.Identity{}, relayclient.Claim{}, errors.New("the relay answered with a certificate that is not for the key it was sent")
	}
	next := &issued{
		identity: identity, claim: relayclient.Claim{Serial: info.Certificate.Serial, Fingerprint: info.Fingerprint},
		validBefore: time.Unix(info.Certificate.ValidBefore, 0), principals: info.Certificate.Principals,
	}
	next.lifetime = next.validBefore.Sub(time.Unix(info.Certificate.ValidAfter, 0))
	a.mu.Lock()
	a.issued = next
	a.mu.Unlock()
	return identity, next.claim, nil
}

// ownIdentity checks the person's own key and says what its ticket claims: the certificate's serial and key
// fingerprint when there is a certificate, nothing otherwise. An expired certificate is stopped here, as the page
// stops it, before it reaches a server.
func ownIdentity(identity sshclient.Identity, now time.Time) (sshclient.Identity, relayclient.Claim, error) {
	_, info, failure := sshclient.ParseIdentity(identity)
	if failure != nil {
		return sshclient.Identity{}, relayclient.Claim{}, errors.New(failure.Message)
	}
	if info.Certificate == nil {
		return identity, relayclient.Claim{}, nil
	}
	if info.Certificate.ValidBefore != 0 && now.Unix() >= info.Certificate.ValidBefore {
		return sshclient.Identity{}, relayclient.Claim{}, fmt.Errorf("the certificate of your key expired at %s", time.Unix(info.Certificate.ValidBefore, 0).Format(time.RFC1123))
	}
	return identity, relayclient.Claim{Serial: info.Certificate.Serial, Fingerprint: info.Fingerprint}, nil
}
