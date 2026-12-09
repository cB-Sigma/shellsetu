package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/mesh"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/internal/policy"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// Verifier checks the token a person signed in with (internal/oidc.Provider).
type Verifier interface {
	// Verify returns what a valid token says; the error wraps oidc.ErrInvalidToken or oidc.ErrUnavailable.
	Verify(ctx context.Context, token string) (oidc.Claims, error)
	// Metadata returns the issuer's endpoints, reading them when they are not cached.
	Metadata(ctx context.Context) (oidc.Metadata, error)
	// Known returns the issuer's endpoints only if they are cached.
	Known() (oidc.Metadata, bool)
}

// Directory says which servers a person may reach and keeps the record of the sessions (internal/accessService.Client).
type Directory interface {
	Targets(ctx context.Context, who accessapi.Person) ([]accessapi.Target, error)
	Authorize(ctx context.Context, who accessapi.Person, targetID string) (accessapi.Target, error)
	Open(ctx context.Context, session accessapi.Session, dialled string) error
	Heartbeat(ctx context.Context, instance string, open []string, closed []accessapi.Closed) ([]string, error)
}

// PageSettings is what the page needs to sign a person in and get them a certificate. All of it is public.
type PageSettings struct {
	// Issuer is the sign-in issuer's URL; its origin is always among the page's connect sources.
	Issuer   string
	ClientID string
	Scopes   string
	// TokenUse is "id_token" or "access_token": which token the page presents to the relay and to Vault.
	TokenUse string
	// UserClaim is the claim the page shows as the person's name.
	UserClaim string
	// MaxAuthAge is OIDC_MAX_AUTH_AGE (0: none): published so that the page and the command-line client ask the issuer
	// for a sign-in no older (max_age), rather than get tokens the relay refuses.
	MaxAuthAge time.Duration
	// Certificates is nil when people import a key themselves.
	Certificates *CertificateSettings
	// CLI is the command-line client's sign-in; nil when it is off.
	CLI *CLISettings
}

// CLISettings is what the command-line client (cmd/shellsetu) needs to sign in (config.CLISignIn). All of it is public.
// The client refuses a relay whose Resource is not the origin it was given: a token is asked for this relay only.
type CLISettings struct {
	ClientID string `json:"clientId"`
	Scopes   string `json:"scopes"`
	Resource string `json:"resource"`
	// Device is true where the device authorization grant is allowed (OIDC_CLI_DEVICE=on).
	Device bool `json:"device,omitempty"`
	// AgentClientID is the agent app's client (OIDC_AGENT_CLIENT_ID), which `shellsetu login --agent` and
	// `shellsetu mcp` sign in with: same scopes, same resource, another client. Empty: there is none.
	AgentClientID string `json:"agentClientId,omitempty"`
}

// CertificateSettings is how the page gets its certificate: from the relay, or while the relay cannot reach Vault,
// from Vault directly; and where Vault is, for that and for a keychain.
type CertificateSettings struct {
	// Issuer is "vault" or "step-ca"; empty is "vault" (a relay that signs nothing itself).
	Issuer string `json:"issuer,omitempty"`
	// Signing is "relay" (POST /api/v1/certificates) or "browser" (the page logs in to Vault itself); empty is
	// "browser". With step-ca it is always "relay". It says nothing about why.
	Signing string `json:"signing,omitempty"`
	// Vault's settings: empty when Vault is not configured (step-ca without a Vault for a keychain).
	VaultAddr  string `json:"vaultAddr,omitempty"`
	JWTMount   string `json:"jwtMount,omitempty"`
	JWTRole    string `json:"jwtRole,omitempty"`
	SignPath   string `json:"signPath,omitempty"`
	Principals string `json:"principals,omitempty"`
	// KeychainMount and KeychainPrefix say where a person's keychain would be in the same Vault (a KV version 2
	// mount and a folder in it). Empty: the page has no keychain. Set, the page still asks Vault whether the
	// signed-in person may use their folder before it shows one.
	KeychainMount  string `json:"keychainMount,omitempty"`
	KeychainPrefix string `json:"keychainPrefix,omitempty"`
}

// Access is the sign-in the relay requires. A nil *Access is the trial: no sign-in, servers from the configuration.
type Access struct {
	// Broken means the sign-in settings are incomplete or invalid: the relay refuses every session.
	Broken bool
	// Verifier checks a person's token. Required unless Broken.
	Verifier Verifier
	// Directory, when set, is asked for the servers and told about the sessions. Nil: the configured targets, for
	// everyone who signed in, and no record beyond the log.
	Directory Directory
	// Page is what GET /api/v1/config tells the page.
	Page PageSettings
	// TrustedProxies are the proxies whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix
	// Instance names this relay in what it reports to the Directory.
	Instance string
	// Certificates, when set, signs the public keys pages make (POST /api/v1/certificates). Nil: the relay signs
	// nothing; the page then signs with Vault by itself where Page.Certificates says how, or people import a key.
	Certificates *certs.Service
	// Gate, when set, is the mesh access check (internal/mesh): asked after every decision above, it can only take
	// access away. Nil: no mesh, and the relay decides exactly as without it.
	Gate mesh.Gate
	// Discovery, when set, is where the servers come from (NETBIRD_TARGET_GROUPS, TAILSCALE_TARGET_TAGS), in place of
	// the configured targets: the gate's own source, never with a Directory or without the Gate (discovery.go).
	Discovery mesh.Source
	// MeshRecheckEvery and MeshSilenceLimit are how often running sessions are asked about again, and how long they
	// last without an answer (MESH_RECHECK_EVERY, MESH_SILENCE_LIMIT); zero means the defaults.
	MeshRecheckEvery time.Duration
	MeshSilenceLimit time.Duration
	// Agents is the relay's policy for agents' sessions (agents.go, config.Agents). Nil: every agent session is
	// refused (AGENT_ACCESS off).
	Agents *AgentPolicy
	// AgentCertificates, when set, signs agents' certificates on a path of their own (a separate CA, one server's
	// principal, a few minutes): the seam of a certificate issuer's agent path. Nil: no certificate is signed for an
	// agent, which then logs in with a key of its own (docs/GUIDE.md, "Agents").
	AgentCertificates *certs.Service
	// AgentCertificatesWAGOnly: AgentCertificates signs only for the relay's own agents (WAG), so an agent of the
	// agent app (OIDC_AGENT_CLIENT_ID) is refused before it is asked.
	AgentCertificatesWAGOnly bool
	// ClientCertificates, when set, signs the certificates of people acting through a client (ID-JAG): the person
	// policy on a path of its own, never AgentCertificates. Without it such a person gets no certificate.
	ClientCertificates *certs.Service
	// GatewaySigns: the wag-gateway signs agents' and people via clients' certificates (WAG_GATEWAY_SSH_SIGN), so
	// those paths exist although Certificates, the people's own, may not.
	GatewaySigns bool
	// Policy, when set, is the external policy decision point (POLICY_DECISION_POINT): asked, after every rule of the
	// relay's own, before a ticket is issued or a certificate signed, for people, agents and people via clients.
	Policy *policy.Point

	tickets ticketBox
	// signings bounds how often one person has a certificate signed; issued remembers what was signed for whom.
	signings signingLimit
	issued   issuedBook
}

// The error codes the page tells apart in a refusal's body.
const (
	codeSignInRequired    = "sign_in_required"
	codeSignInUnavailable = "sign_in_unavailable"
	codeMisconfigured     = "misconfigured"
	codeAccessRefused     = "access_refused"
	codeAccessUnavailable = "access_unavailable"
	codeUnknownTarget     = "unknown_target"
	codeRelayBusy         = "relay_busy"
)

const (
	messageMisconfigured = "sign-in is not set up completely on this service; nothing can be opened until it is"
	messageUnknownTarget = "unknown target"
	headerCacheControl   = "Cache-Control"
	noStore              = "no-store"
)

// SignInBody is the sign-in part of the /api/v1/config response.
type SignInBody struct {
	// State is "off" (no sign-in: import a key), "on", "misconfigured" (nothing works until an administrator fixes
	// the settings) or "unavailable" (the issuer cannot be reached right now).
	State string `json:"state"`
	// Issuer is the sign-in issuer's URL ("iss"). The page does not need it; the command-line client reads the
	// issuer's discovery document from it (its endpoints) and pins it at its first sign-in.
	Issuer                string `json:"issuer,omitempty"`
	ClientID              string `json:"clientId,omitempty"`
	Scopes                string `json:"scopes,omitempty"`
	TokenUse              string `json:"tokenUse,omitempty"`
	UserClaim             string `json:"userClaim,omitempty"`
	AuthorizationEndpoint string `json:"authorizationEndpoint,omitempty"`
	TokenEndpoint         string `json:"tokenEndpoint,omitempty"`
	EndSessionEndpoint    string `json:"endSessionEndpoint,omitempty"`
	// MaxAuthAge is the oldest sign-in the relay takes, in whole seconds (OIDC_MAX_AUTH_AGE); left out without one.
	MaxAuthAge int64 `json:"maxAuthAge,omitempty"`
}

// ConfigBody is the /api/v1/config response: the page's public settings.
type ConfigBody struct {
	Success      bool                 `json:"success"`
	SignIn       SignInBody           `json:"signIn"`
	Certificates *CertificateSettings `json:"certificates,omitempty"`
	// PersonalConnections is true where the relay carries connections to addresses a person types
	// (SSH_ALLOWED_NETWORKS). The networks themselves are not told.
	PersonalConnections bool `json:"personalConnections,omitempty"`
	// CLI is the command-line client's sign-in, with sign-in on and only where it is configured.
	CLI *CLISettings `json:"cli,omitempty"`
	// LogSearchURL is the template of a link to a session's logs (LOG_SEARCH_URL, docs/LOGS.md); the page fills
	// its placeholders. Left out when not configured.
	LogSearchURL string `json:"logSearchUrl,omitempty"`
	// Assist is the AI suggestions (docs/GUIDE.md, "AI suggestions"); left out while they are off.
	Assist *AssistBody `json:"assist,omitempty"`
	// Keychain says where the page keeps a person's keychain; always sent, with sign-in and without.
	Keychain KeychainSettings `json:"keychain"`
}

// KeychainSettings is the keychain part of the page's settings (KEYCHAIN_DRIVER, KEYCHAIN_AUTOLOCK_MIN, and
// KEYCHAIN_AWS_* or KEYCHAIN_GCP_* for the cloud drivers). Public.
type KeychainSettings struct {
	// Driver is "vault", "local", "aws", "gcp" or "off" (docs/KEYCHAIN.md). "auto" is decided before the page is told
	// (config.Load, and keychainSettings for a relay built without settings); "aws" and "gcp" only when chosen.
	Driver string `json:"driver"`
	// AutoLockMinutes is how long an unlocked browser keychain stays open without being used.
	AutoLockMinutes int `json:"autoLockMinutes"`
	// AWS is where the AWS Secrets Manager keychain is; only with Driver "aws" (config.AWSKeychain, already checked).
	AWS *AWSKeychainSettings `json:"aws,omitempty"`
	// GCP is where the GCP Secret Manager keychain is; only with Driver "gcp" (config.GCPKeychain, already checked).
	GCP *GCPKeychainSettings `json:"gcp,omitempty"`
}

// AWSKeychainSettings tells the page where the AWS keychain is. Nothing here is a credential: the page gets those
// from STS with the person's own ID token.
type AWSKeychainSettings struct {
	Region       string `json:"region"`
	RoleARN      string `json:"roleArn"`
	SecretPrefix string `json:"secretPrefix"`
	KMSKeyID     string `json:"kmsKeyId,omitempty"`
	// TestEndpoint is the end-to-end suite's fake AWS (scripts/e2e/server), http://127.0.0.1:<port>; never set by
	// cmd/server, and honoured only on a loopback relay (KeychainSettings.checkedFor, keychain_endpoint.go).
	TestEndpoint string `json:"testEndpoint,omitempty"`
}

// GCPKeychainSettings tells the page where the GCP keychain is. Nothing here is a credential: the page gets its
// access token from Google's STS with the person's own ID token.
type GCPKeychainSettings struct {
	Project      string `json:"project"`
	QuotaProject string `json:"quotaProject"`
	Pool         string `json:"pool"`
	Provider     string `json:"provider"`
	// Location is the region of regional secrets; left out for global ones.
	Location     string `json:"location,omitempty"`
	SecretPrefix string `json:"secretPrefix"`
	SubjectClaim string `json:"subjectClaim"`
	// TestEndpoint is the end-to-end suite's fake Google (scripts/e2e/server), http://127.0.0.1:<port>; never set by
	// cmd/server, and honoured only on a loopback relay (KeychainSettings.checkedFor, keychain_endpoint.go).
	TestEndpoint string `json:"testEndpoint,omitempty"`
}

// connectSources are the origins the page's keychain talks to: with a cloud driver, its STS and secret store
// endpoints, exactly; nothing for any other driver (Vault's origin comes with the certificate settings).
func (k KeychainSettings) connectSources() []string {
	switch {
	case k.Driver == keychainAWS && k.AWS != nil && k.AWS.Region != "":
		if k.AWS.TestEndpoint != "" {
			return []string{strings.TrimSuffix(k.AWS.TestEndpoint, "/")}
		}
		return []string{"https://sts." + k.AWS.Region + ".amazonaws.com", "https://secretsmanager." + k.AWS.Region + ".amazonaws.com"}
	case k.Driver == keychainGCP && k.GCP != nil && gcpLocation(k.GCP.Location):
		if k.GCP.TestEndpoint != "" {
			return []string{strings.TrimSuffix(k.GCP.TestEndpoint, "/")}
		}
		// Workforce pools are global, so STS is; regional secrets are reached at their region's own endpoint.
		secretManager := "https://secretmanager.googleapis.com"
		if k.GCP.Location != "" {
			secretManager = "https://secretmanager." + k.GCP.Location + ".rep.googleapis.com"
		}
		return []string{"https://sts.googleapis.com", secretManager}
	}
	return nil
}

// The keychain drivers the page is told about.
const (
	keychainLocal = "local"
	keychainVault = "vault"
	keychainOff   = "off"
	keychainAWS   = "aws"
	keychainGCP   = "gcp"
)

// defaultKeychain is what a relay built without settings tells the page: config.Load's defaults.
var defaultKeychain = KeychainSettings{Driver: "auto", AutoLockMinutes: 15}

// pageConfig answers GET /api/v1/config.
func (r *Relay) pageConfig(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	body := ConfigBody{Success: true, SignIn: SignInBody{State: "off"}, LogSearchURL: r.logSearchURL, Assist: r.assistBody(),
		Keychain: r.keychainSettings()}
	access := r.access
	body.PersonalConnections = r.personalOn() && (access == nil || !access.Broken)
	switch {
	case access == nil:
	case access.Broken:
		body.SignIn.State = "misconfigured"
	default:
		metadata, err := access.Verifier.Metadata(req.Context())
		if err != nil {
			r.logger.Warn("sign-in issuer unreachable", "err", err)
			body.SignIn.State = "unavailable"
			break
		}
		body.SignIn = SignInBody{
			State: "on", Issuer: access.Page.Issuer, ClientID: access.Page.ClientID, Scopes: access.Page.Scopes, TokenUse: access.Page.TokenUse,
			UserClaim:             access.Page.UserClaim,
			AuthorizationEndpoint: metadata.AuthorizationEndpoint, TokenEndpoint: metadata.TokenEndpoint,
			EndSessionEndpoint: metadata.EndSessionEndpoint, MaxAuthAge: int64(access.Page.MaxAuthAge / time.Second),
		}
		body.Certificates = access.certificateSettings()
		body.CLI = access.Page.CLI
	}
	respond.JSON(w, http.StatusOK, body)
}

// keychainSettings is what the page is told about its keychain: the configured settings, or the defaults, with "auto"
// decided here from the access settings, never left to the page.
func (r *Relay) keychainSettings() KeychainSettings {
	settings := r.keychain
	if settings.Driver == "" {
		settings = defaultKeychain
	}
	if settings.Driver == "auto" {
		settings.Driver = r.access.autoKeychain()
	}
	return settings
}

// autoKeychain is what "auto" means for these access settings: the browser keychain only where Vault is not
// configured at all; Vault where it is and its keychain settings are valid; otherwise none. Broken settings have none.
//
// In production the relay is told the decided driver (config.resolvedDriver), and this runs only for a relay built
// without one (tests, the e2e server). The two must agree for every access shape this one can see: change both
// together. resolvedDriver also sees settings this cannot (VAULT_KEYCHAIN_* or VAULT_CA_CERT without Vault: off).
func (a *Access) autoKeychain() string {
	switch {
	case a == nil:
		return keychainLocal
	case a.Broken:
		return keychainOff
	case a.Page.Certificates == nil:
		return keychainLocal
	case a.Page.Certificates.KeychainMount != "" && a.Page.Certificates.KeychainPrefix != "":
		return keychainVault
	}
	return keychainOff
}

// certificateSettings is the certificates part of the page's settings: the configured one, with who signs now.
func (a *Access) certificateSettings() *CertificateSettings {
	if a.Certificates == nil {
		return a.Page.Certificates
	}
	settings := CertificateSettings{}
	if a.Page.Certificates != nil {
		settings = *a.Page.Certificates
	}
	settings.Issuer, settings.Signing = a.Certificates.Name(), a.Certificates.Signing()
	return &settings
}

// connectSources are the origins, besides this one, that the page may talk to: the issuer (its token endpoint) and
// Vault. Empty without sign-in, which leaves the Content-Security-Policy exactly as it was.
func (a *Access) connectSources() []string {
	if a == nil || a.Broken {
		return nil
	}
	var sources []string
	add := func(address string) {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Host == "" {
			return
		}
		origin := parsed.Scheme + "://" + parsed.Host
		for _, have := range sources {
			if have == origin {
				return
			}
		}
		sources = append(sources, origin)
	}
	// The issuer's own origin is known from the settings, so the first page served already has it; a token endpoint
	// on another origin joins once the discovery document has been read.
	add(a.Page.Issuer)
	if metadata, ok := a.Verifier.Known(); ok {
		add(metadata.TokenEndpoint)
	}
	if a.Page.Certificates != nil {
		add(a.Page.Certificates.VaultAddr)
	}
	return sources
}

// person verifies the request's bearer token and returns who sent it, from which address. When it cannot, it has
// answered: 503 for broken settings or an unreachable issuer, 401 for a missing or invalid token.
func (r *Relay) person(w http.ResponseWriter, req *http.Request) (accessapi.Person, bool) {
	who, _, ok := r.signedIn(w, req)
	return who, ok
}

// signedIn is person, with what the verified token says besides (the certificate issuer needs its expiry and claims).
func (r *Relay) signedIn(w http.ResponseWriter, req *http.Request) (accessapi.Person, oidc.Claims, bool) {
	access := r.access
	if access.Broken {
		respond.Refusal(w, http.StatusServiceUnavailable, codeMisconfigured, messageMisconfigured)
		return accessapi.Person{}, oidc.Claims{}, false
	}
	scheme, token, _ := strings.Cut(req.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		respond.Refusal(w, http.StatusUnauthorized, codeSignInRequired, "sign in to use this service")
		return accessapi.Person{}, oidc.Claims{}, false
	}
	if r.wag != nil && r.wag.ActsForPerson(strings.TrimSpace(token)) {
		return r.signedInViaClient(w, req, strings.TrimSpace(token))
	}
	if r.wag != nil && r.wag.IsAccessToken(strings.TrimSpace(token)) {
		return r.signedInAgent(w, req, strings.TrimSpace(token))
	}
	claims, err := access.Verifier.Verify(req.Context(), strings.TrimSpace(token))
	if errors.Is(err, oidc.ErrUnavailable) {
		r.logger.Warn("sign-in issuer unreachable", "err", err)
		respond.Refusal(w, http.StatusServiceUnavailable, codeSignInUnavailable, "the sign-in service can't be reached to check your sign-in; try again shortly")
		return accessapi.Person{}, oidc.Claims{}, false
	}
	if err != nil {
		// Anyone can send a bad token: not worth a line at the usual level.
		r.logger.Debug("sign-in refused", "err", err)
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		respond.Refusal(w, http.StatusUnauthorized, codeSignInRequired, refusedSignIn(err))
		return accessapi.Person{}, oidc.Claims{}, false
	}
	who := accessapi.Person{
		Email: claims.User, Identity: claims.Identity, Principal: claims.Principal, ClientAddress: clientAddress(req, access.TrustedProxies),
	}
	return who, claims, !r.reservedForAgents(w, who)
}

// codeUserNameReserved refuses a person whose sign-in name is one the relay's agents are known by.
const codeUserNameReserved = "user_name_reserved"

// agentLookalike: name reads as one of the relay's agents' names. It is folded first (NFKC: full-width letters and
// colons become plain ones), and a name with a format character (a zero-width one, a direction mark) passes for
// whatever it looks like, so it is taken as one too; then leading space is dropped and case ignored.
func agentLookalike(name string) bool {
	if strings.IndexFunc(name, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) >= 0 {
		return true
	}
	folded := strings.ToLower(strings.TrimSpace(norm.NFKC.String(name)))
	return strings.HasPrefix(folded, agentauth.SubjectPrefix)
}

// reservedForAgents refuses, while WAG is on, a person whose sign-in name starts with "wag:" (agentLookalike): the relay's agents are
// known by such names in logs, events, limits and the certificates it vouches for, and a name a person can edit at
// some issuers must never pass for one. It reports whether it refused, and has then answered.
func (r *Relay) reservedForAgents(w http.ResponseWriter, who accessapi.Person) bool {
	if r.wag == nil || !agentLookalike(who.Email) {
		return false
	}
	r.logger.Warn("sign-in refused: the name is reserved for agents", r.personFields(who)...)
	respond.Refusal(w, http.StatusForbidden, codeUserNameReserved, "this sign-in name is reserved for the service's agents; ask an administrator")
	return true
}

// refusedSignIn is what a person is told about a token the relay refused: why, where it is their sign-in's age.
func refusedSignIn(err error) string {
	if errors.Is(err, oidc.ErrSignInTooOld) {
		return "your sign-in is older than this service allows (OIDC_MAX_AUTH_AGE), or your token does not say when you signed in " +
			"(auth_time; at Entra ID the relay's app registration must add that optional claim); sign in again"
	}
	return "your sign-in is not valid any more; sign in again"
}

// clientAddress is the address the browser connected from: the connection's own peer, unless that peer is one of
// the trusted proxies, in which case it is the last X-Forwarded-For entry, which is the address that proxy itself
// saw (a proxy appends, so nothing a browser sends can end up last). The header is ignored from anyone else.
//
// The entry is taken whatever network it is in: the proxies and the people may share one (an ingress on the nodes of
// a private network that the devices are on too), so "skip the addresses that look like proxies" would skip the
// person. The price is one proxy layer: with two in a row the last entry is the inner proxy's view of the outer one,
// and it is the outer proxy's job to pass the client's address on.
func clientAddress(req *http.Request, trusted []netip.Prefix) string {
	peer := parseAddress(req.RemoteAddr)
	if !peer.IsValid() || !isTrusted(peer, trusted) {
		return addressText(peer)
	}
	forwarded := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	if seen := parseAddress(strings.TrimSpace(forwarded[len(forwarded)-1])); seen.IsValid() {
		return addressText(seen)
	}
	return addressText(peer)
}

func parseAddress(text string) netip.Addr {
	if host, _, err := net.SplitHostPort(text); err == nil {
		text = host
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

func addressText(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ticketFor is how long a ticket can be redeemed: the time between the page's POST and its WebSocket handshake.
const ticketFor = 30 * time.Second

// maxTickets bounds the tickets waiting to be redeemed, and maxTicketsEach those of one person on one device: asking
// for more replaces that person's oldest, so nobody can use up the tickets of everyone else.
const (
	maxTickets     = 2048
	maxTicketsEach = 8
)

// ticket is the right to open one session: who asked, for which server, from which address.
type ticket struct {
	person accessapi.Person
	target Target
	// personal: the target is an address the person typed (personal.go), not a listed server.
	personal bool
	// certificate is what the page said the session will log in with (certificate.go). It is bound to the ticket
	// here: the WebSocket request that redeems the ticket has no way to say anything else.
	certificate certificateClaim
	// kind is what kind of client asked for the ticket (clientkind.go) and whether its credential is an agent's
	// (agents.go): bound here like the certificate.
	kind sessionKind
	// pinned are the only addresses the session dials: an agent's (agents.go, agentPin) and one on a chosen port
	// (portchoice.go, chosenPortPin); empty: the target's host.
	pinned []netip.Addr
	// portChosen: target.Port is the port the person chose (portchoice.go), bound here like the rest.
	portChosen bool
	expires    time.Time
	// issued orders one person's tickets.
	issued uint64
}

// ticketBox holds the tickets that have been issued and not yet used. A browser cannot set headers on a WebSocket
// handshake, so the page first POSTs with its token and gets a ticket: a random value that works once, for half a
// minute, for one server, from the same address. The token itself never appears in a URL.
type ticketBox struct {
	mu      sync.Mutex
	waiting map[string]ticket
	counter uint64
}

// issue stores t and returns its value; false when too many tickets are waiting.
func (b *ticketBox) issue(t ticket, now time.Time) (string, bool) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	value := base64.RawURLEncoding.EncodeToString(raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.makeRoomLocked(t.person, now)
	if len(b.waiting) >= maxTickets {
		return "", false
	}
	if b.waiting == nil {
		b.waiting = map[string]ticket{}
	}
	b.counter++
	t.expires, t.issued = now.Add(ticketFor), b.counter
	b.waiting[value] = t
	return value, true
}

// makeRoomLocked drops the expired tickets and, when who already has maxTicketsEach waiting, their oldest.
func (b *ticketBox) makeRoomLocked(who accessapi.Person, now time.Time) {
	held, oldest := 0, ""
	for key, waiting := range b.waiting {
		if !now.Before(waiting.expires) {
			delete(b.waiting, key)
			continue
		}
		if waiting.person != who {
			continue
		}
		held++
		if oldest == "" || waiting.issued < b.waiting[oldest].issued {
			oldest = key
		}
	}
	if held >= maxTicketsEach {
		delete(b.waiting, oldest)
	}
}

// redeem returns the ticket with that value and forgets it: a ticket works once.
func (b *ticketBox) redeem(value string, now time.Time) (ticket, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.waiting[value]
	if !ok {
		return ticket{}, false
	}
	delete(b.waiting, value)
	return t, now.Before(t.expires)
}

// TicketBody is the POST /api/v1/relay/tickets response.
type TicketBody struct {
	Success bool   `json:"success"`
	Ticket  string `json:"ticket"`
	// ExpiresIn is how many seconds the ticket can be redeemed.
	ExpiresIn int `json:"expiresIn"`
	// Port is the port the session will be dialled on: the one authorized now (the access service's answer, 22 when
	// it gives none), which the page and the command-line client show and key the server's host key by, whatever
	// the host list said.
	Port int `json:"port"`
}

// issueTicket answers POST /api/v1/relay/tickets with {"target": "<id>"} and the person's token in the Authorization
// header: it verifies the token, asks whether that person may reach the server, and answers a ticket for the relay's
// WebSocket. Refusals: 403 (another site's page; or the access service said no, with its reason), 401 (no valid
// sign-in), 404 (unknown server, or no sign-in on this service), 503 (settings broken, issuer or access service
// unreachable).
//
// The body may also carry "certificateSerial" and "certificateFingerprint": what the page says about the OpenSSH
// user certificate the session will log in with (certificate.go). Both are optional; one that is given in another
// shape is refused with 400 before anything is asked or issued. They are kept with the ticket and reported, as the
// browser's claim, when the session opens.
//
// "port" is optional: a whole number from 1 to 65535, the port to dial a listed server on instead of its own
// (portchoice.go). It changes nothing about whether the person may open the server; it counts toward the personal
// limit (429 personal_limit), is bound to the ticket, and the answer's "port" is that port. Any other value, or one
// with a personal connection's addr: ID, is a 400 (port_invalid).
//
// "clientKind" is optional too: "browser" (what absent means; the page sends nothing), "cli" or "agent"
// (clientkind.go). Any other value is a 400. It is kept with the ticket and reported with the session.
func (r *Relay) issueTicket(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	if !r.originAllowed(req) {
		respond.Error(w, http.StatusForbidden, messageOwnPageOnly)
		return
	}
	if r.access == nil {
		respond.Error(w, http.StatusNotFound, "this service has no sign-in")
		return
	}
	who, claims, ok := r.signedIn(w, req)
	if !ok {
		return
	}
	var body struct {
		Target                 string          `json:"target"`
		CertificateSerial      json.RawMessage `json:"certificateSerial"`
		CertificateFingerprint json.RawMessage `json:"certificateFingerprint"`
		ClientKind             json.RawMessage `json:"clientKind"`
		Port                   json.RawMessage `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(req.Body, 4<<10)).Decode(&body); err != nil || body.Target == "" || len(body.Target) > 128 {
		respond.Error(w, http.StatusBadRequest, `the body must be {"target": "<server>"}`)
		return
	}
	claim, ok := claimFrom(w, body.CertificateSerial, body.CertificateFingerprint)
	if !ok {
		return
	}
	port, ok := portFromBody(w, body.Port)
	if !ok {
		return
	}
	kind, ok := r.sessionKindFrom(w, body.ClientKind, claims)
	// The agent policy first, before any service is asked about the server (agents.go).
	if !ok || (kind.agent() && !r.agentAllows(w, who, body.Target)) {
		return
	}
	// Still the browser's claim, but one this relay can vouch for: it signed that certificate for this person.
	claim.verified = r.access.issued.vouches(claim, who, time.Now())
	held, ok := r.ticketTarget(w, req, &who, ticketAsk{targetID: body.Target, port: port, kind: kind})
	if !ok {
		return
	}
	// The external policy last: it can only narrow what the relay's own rules and the access service allowed.
	if _, ok := r.policyAllows(w, req, r.connectAsk(who, kind, held)); !ok {
		return
	}
	held.person, held.certificate = who, claim
	value, ok := r.access.tickets.issue(held, time.Now())
	if !ok {
		respond.Refusal(w, http.StatusServiceUnavailable, codeRelayBusy, messageFull)
		return
	}
	respond.JSON(w, http.StatusOK, TicketBody{Success: true, Ticket: value, ExpiresIn: int(ticketFor.Seconds()), Port: held.target.port()})
}

// sessionKindFrom reads the request's clientKind and, with the verified token, the session's kind. When it cannot it
// has answered.
func (r *Relay) sessionKindFrom(w http.ResponseWriter, raw json.RawMessage, claims oidc.Claims) (sessionKind, bool) {
	claimed, ok := clientKindFrom(w, raw)
	if !ok {
		return sessionKind{}, false
	}
	return kindOf(w, claimed, claims)
}

// ticketAsk is what a ticket is asked for: the server's ID, the port chosen (0: the server's own, portchoice.go) and
// the kind of session.
type ticketAsk struct {
	targetID string
	port     int
	kind     sessionKind
}

// ticketTarget decides where a ticket's session goes: a personal address or a listed server (the access service
// asked, then the port chosen, which counts toward the personal limit first), the network bound of an agent's
// session, the rules of a chosen port (portchoice.go, chosenPortPin), then the mesh, which can only refuse and is asked about the port that will be dialled. When it cannot, it
// has answered.
func (r *Relay) ticketTarget(w http.ResponseWriter, req *http.Request, who *accessapi.Person, ask ticketAsk) (ticket, bool) {
	personal := r.isPersonal(ask.targetID)
	target, views, ok := r.ticketServer(w, req, who, ask, personal)
	if !ok {
		return ticket{}, false
	}
	var pinned []netip.Addr
	if ask.kind.agent() && !personal {
		if pinned, ok = r.agentPin(w, req, *who, target); !ok {
			return ticket{}, false
		}
	}
	// A chosen port: never on the relay's own machine or link, never another known server (portchoice.go).
	if ask.port != 0 && !personal {
		if pinned, ok = r.chosenPortPin(w, req, who, target, pinned, true, views); !ok {
			return ticket{}, false
		}
	}
	// Whatever the server's source, the mesh is asked after it (mesh.go): it can only refuse.
	if !r.meshAllows(w, req, *who, target) {
		return ticket{}, false
	}
	return ticket{target: target, personal: personal, kind: ask.kind, pinned: pinned, portChosen: ask.port != 0}, true
}

// ticketServer is the server a ticket is for: the personal address (counted first, personal.go), or the listed
// server the access check allows, on the port chosen (counted first when one is, portchoice.go), and the views of
// the person's servers a listed one needs (ticketViews), read before the access check is asked. A listed server the
// person may not see (the mesh hides it from their host list) is refused as an ID nobody lists (hidden.go), and the
// gate is not asked about it, as it is not about such an ID. When it cannot, it has answered.
func (r *Relay) ticketServer(w http.ResponseWriter, req *http.Request, who *accessapi.Person, ask ticketAsk, personal bool) (Target, serverViews, bool) {
	if personal {
		target, ok := r.personalTicketServer(w, req, who, ask)
		return target, serverViews{}, ok
	}
	if !r.portChosen(w, req, who, ask.port) {
		return Target{}, serverViews{}, false
	}
	views, ok := r.ticketViews(w, req, *who, ask.port)
	if !ok {
		return Target{}, serverViews{}, false
	}
	target, ok := r.authorize(w, req, *who, ask.targetID)
	if !ok {
		return Target{}, serverViews{}, false
	}
	if !views.shows(ask.targetID) {
		r.refuseAsUnknown(w, *who, target)
		return Target{}, serverViews{}, false
	}
	return onPort(target, ask.port), views, true
}

// personalTicketServer is the address of a personal connection's ticket (counted first). When it cannot, it has
// answered.
func (r *Relay) personalTicketServer(w http.ResponseWriter, req *http.Request, who *accessapi.Person, ask ticketAsk) (Target, bool) {
	if ask.port != 0 {
		refusePortOnPersonal(w)
		return Target{}, false
	}
	if !r.personalAllowed(w, req, who) {
		return Target{}, false
	}
	return r.personalTarget(w, req, who, ask.targetID)
}

// authorize says whether who may open a session to the server with that ID, and where it is. Without a directory
// that is every configured target. When it may not, it has answered.
func (r *Relay) authorize(w http.ResponseWriter, req *http.Request, who accessapi.Person, targetID string) (Target, bool) {
	if r.access.Discovery != nil {
		return r.discoveredTarget(w, req, who, targetID)
	}
	if r.access.Directory == nil {
		target, ok := r.targets[targetID]
		if !ok {
			respond.Refusal(w, http.StatusNotFound, codeUnknownTarget, messageUnknownTarget)
		}
		return target, ok
	}
	allowed, err := r.access.Directory.Authorize(req.Context(), who, targetID)
	if err != nil {
		r.refuseForDirectory(w, err)
		return Target{}, false
	}
	return Target{ID: targetID, Name: allowed.Name, Host: allowed.Host, Port: allowed.Port}, true
}

// RefusalBody is a refusal by the access service: the usual error body plus the service's reason code.
type RefusalBody struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// refuseForDirectory answers for an error of the directory: 403 with its reason when it said no, 503 otherwise.
func (r *Relay) refuseForDirectory(w http.ResponseWriter, err error) {
	var refused *accessapi.Refused
	if errors.As(err, &refused) {
		r.logger.Info("access refused", "reason", refused.Reason)
		respond.JSON(w, http.StatusForbidden, RefusalBody{Code: codeAccessRefused, Reason: refused.Reason, Message: messageNotFromDevice})
		return
	}
	r.logger.Warn("access service unreachable", "err", err)
	respond.Refusal(w, http.StatusServiceUnavailable, codeAccessUnavailable, "the access service can't be asked right now; try again shortly")
}

// newSessionID returns a random (version 4) UUID.
func newSessionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	text := hex.EncodeToString(raw[:])
	return text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:], nil
}
