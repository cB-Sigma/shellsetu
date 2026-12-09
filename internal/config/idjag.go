package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	wagconfig "github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"golang.org/x/text/unicode/norm"

	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

// IDJAG is the relay's token endpoint for agents acting for a person: a client (an AI agent's application) presents an
// Identity Assertion JWT Authorization Grant (ID-JAG) the person's identity provider issued it, authenticated as
// itself, and gets an access token of the relay's for that person via that client (docs/GUIDE.md, "Agents acting for a
// person (ID-JAG)"). Off (nil) unless IDJAG_CONFIG is set, WAG is on, and every part can be used; any setting that
// cannot be used leaves it off, never wider, and WAG as it is.
type IDJAG struct {
	// Verifier is oauth-wag's verifier object for ID-JAG (its issuer is the relay's, its resources within
	// WAG_RELAY_RESOURCES); Registrations are the trusted identity providers, in oauth-wag's shape. Both are checked
	// by idjag.FromConfig.
	Verifier      json.RawMessage
	Registrations []json.RawMessage
	// RegistrationNames are the registrations' ids, for the log; Resources the verifier's resources.
	RegistrationNames []string
	Resources         []string
	// Clients are the clients the relay authenticates itself; CIMD, when set, is oauth-wag's CIMD settings for
	// clients whose client_id is a URL (private_key_jwt only).
	Clients []IDJAGClient
	CIMD    json.RawMessage
	// Links say which person of the relay's sign-in each identity provider's user is.
	Links []IDJAGLink
	// Certificates is how a person-via-client certificate is signed by Vault, OpenBao or step-ca (IDJAG_ISSUER_AUDIENCE,
	// IDJAG_VAULT_*); nil with the relay's own CA or none.
	Certificates *WAGCertificates
}

// The client authentication methods IDJAG_CONFIG takes.
const (
	ClientAuthPrivateKeyJWT = "private_key_jwt"
	ClientAuthSecretBasic   = "client_secret_basic"
)

// IDJAGClient is a client the relay authenticates: by its key (private_key_jwt: jwks or an https jwks_uri) or by a
// secret whose Argon2id hash it keeps (client_secret_basic).
type IDJAGClient struct {
	ClientID   string          `json:"client_id"`
	Auth       string          `json:"auth"`
	JWKS       json.RawMessage `json:"jwks"`
	JWKSURI    string          `json:"jwks_uri"`
	SecretHash string          `json:"secret_hash"`
}

// IDJAGLink says that the identity provider's user (registration, tenant, sub; or, where the registration trusts
// email and the link says so, a verified email) is the relay's person User: the value of their own sign-in's user
// claim.
type IDJAGLink struct {
	Registration string `json:"registration"`
	Tenant       string `json:"tenant"`
	Subject      string `json:"sub"`
	ByEmail      bool   `json:"by_email"`
	Email        string `json:"email"`
	User         string `json:"user"`
}

// The ID-JAG settings.
const (
	keyIDJAGConfig         = "IDJAG_CONFIG"
	keyIDJAGIssuerAudience = "IDJAG_ISSUER_AUDIENCE"
	keyIDJAGVaultMount     = "IDJAG_VAULT_JWT_MOUNT"
	keyIDJAGVaultRole      = "IDJAG_VAULT_JWT_ROLE"
	keyIDJAGVaultSignPath  = "IDJAG_VAULT_SSH_SIGN_PATH"
	// idjagOff ends the warnings that leave ID-JAG off.
	idjagOff = ": ID-JAG is off until it is fixed (WAG is not affected)"
)

// idjagKeys are the settings that mean nothing without IDJAG_CONFIG.
var idjagKeys = []string{keyIDJAGConfig, keyIDJAGIssuerAudience, keyIDJAGVaultMount, keyIDJAGVaultRole, keyIDJAGVaultSignPath}

// idjagMembers are IDJAG_CONFIG's members; idjagClientMembers and idjagLinkMembers an entry's.
var (
	idjagMembers       = map[string]bool{"verifier": true, "registrations": true, "clients": true, "links": true, "cimd": true}
	idjagClientMembers = map[string]bool{"client_id": true, "auth": true, "jwks": true, "jwks_uri": true, "secret_hash": true}
	idjagLinkMembers   = map[string]bool{"registration": true, "tenant": true, "sub": true, "by_email": true, "email": true, "user": true}
)

// idjagFile is IDJAG_CONFIG's shape.
type idjagFile struct {
	Verifier      json.RawMessage   `json:"verifier"`
	Registrations []json.RawMessage `json:"registrations"`
	Clients       []json.RawMessage `json:"clients"`
	Links         []json.RawMessage `json:"links"`
	CIMD          json.RawMessage   `json:"cimd"`
}

// idjag reads the ID-JAG settings for cfg, whose WAG settings are read already.
func (l *loader) idjag(cfg Config) *IDJAG {
	if l.text(keyIDJAGConfig) == "" {
		if l.anySet(idjagKeys) && !l.gatewayAsked() {
			l.warn("IDJAG_* settings are set but " + keyIDJAGConfig + " is not: they do nothing")
		}
		return nil
	}
	problems := &problemList{}
	if cfg.WAG == nil {
		problems.add("%s needs WAG on (WAG_ACCESS=on and its settings): ID-JAG shares its token endpoint, key and resources", keyIDJAGConfig)
	}
	certs := l.issuerLogin(cfg.Access, loginKeys{keyIDJAGIssuerAudience, keyIDJAGVaultMount, keyIDJAGVaultRole, keyIDJAGVaultSignPath}, problems)
	var settings *IDJAG
	if cfg.WAG != nil {
		settings = l.idjagFile(cfg, problems)
	}
	if settings != nil {
		settings.Certificates = certs
		idjagCertificatesProblems(settings, cfg, problems)
	}
	if len(problems.found) > 0 {
		for _, problem := range problems.found {
			l.warn(problem + idjagOff)
		}
		return nil
	}
	return settings
}

// idjagFile reads IDJAG_CONFIG and checks every part of it against the relay's settings.
func (l *loader) idjagFile(cfg Config, problems *problemList) *IDJAG {
	path := l.text(keyIDJAGConfig)
	file, problem := readIDJAGFile(path)
	var settings *IDJAG
	if problem == "" {
		settings, problem = idjagSettings(file, cfg.WAG)
	}
	if problem != "" {
		problems.add("%s=%s %s", keyIDJAGConfig, path, problem)
		return nil
	}
	return settings
}

// readIDJAGFile reads IDJAG_CONFIG: one JSON object with exactly its members, each once, nothing after it.
func readIDJAGFile(path string) (idjagFile, string) {
	// It holds the clients' secret hashes: its owner's (and group's) only.
	contents, problem := readRegularFileMode(path, wagConfigLimit, privateFileForbidden)
	if problem != "" {
		return idjagFile{}, problem
	}
	const shape = `is not one JSON object of "verifier", "registrations", "clients", "links" and optionally "cimd"`
	if !exactMembers(contents, idjagMembers) {
		return idjagFile{}, shape
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var file idjagFile
	if err := decoder.Decode(&file); err != nil {
		return idjagFile{}, shape
	}
	if _, err := decoder.Token(); err != io.EOF {
		return idjagFile{}, shape
	}
	if len(file.Verifier) == 0 || len(file.Registrations) == 0 || len(file.Clients) == 0 || len(file.Links) == 0 {
		return idjagFile{}, "needs a verifier, and at least one registration, client and link"
	}
	return file, ""
}

// verifierShape is what the relay reads of oauth-wag's verifier object.
type verifierShape struct {
	Issuer        string   `json:"issuer"`
	Resources     []string `json:"resources"`
	AllowLoopback bool     `json:"allow_loopback"`
	// SingleUse is oauth-wag's single_use: absent (its default, true) or true only. false would let a captured
	// ID-JAG be replayed until it expires.
	SingleUse *bool `json:"single_use"`
}

// idjagSettings checks the file's parts in order and answers the settings, or the first problem.
func idjagSettings(file idjagFile, w *WAG) (*IDJAG, string) {
	var verifier verifierShape
	if json.Unmarshal(file.Verifier, &verifier) != nil {
		return nil, "has a verifier that is not an object"
	}
	if problem := verifierProblem(verifier, w); problem != "" {
		return nil, problem
	}
	if _, err := idjag.FromConfig(file.Verifier, file.Registrations, wagconfig.Options{Replay: replay.NewMemory(1)}); err != nil {
		return nil, fmt.Sprintf("is refused: %v", err)
	}
	clients, problem := idjagClients(file.Clients)
	if problem == "" {
		problem = cimdProblem(file.CIMD, w.Issuer, verifier.AllowLoopback)
	}
	var links []IDJAGLink
	if problem == "" {
		links, problem = idjagLinks(file.Links, registrationTrust(file.Registrations))
	}
	if problem != "" {
		return nil, problem
	}
	return &IDJAG{Verifier: file.Verifier, Registrations: file.Registrations, RegistrationNames: registrationNames(file.Registrations),
		Resources: verifier.Resources, Clients: clients, CIMD: file.CIMD, Links: links}, ""
}

// verifierProblem: the verifier's issuer is the relay's, its resources front the relay, and loopback identity
// providers are allowed only for a relay on loopback itself (development).
func verifierProblem(verifier verifierShape, w *WAG) string {
	switch {
	case verifier.Issuer != w.Issuer:
		return fmt.Sprintf("has a verifier whose issuer is not the relay's (%s)", w.Issuer)
	case len(verifier.Resources) == 0:
		return "has a verifier that lists no resources"
	case verifier.AllowLoopback && !loopbackIssuer(w.Issuer):
		return "allows loopback identity providers on a relay that is not itself on loopback: that is for development only"
	case verifier.SingleUse != nil && !*verifier.SingleUse:
		return "turns single_use off: each ID-JAG must be used once, or a captured one could be replayed until it expires"
	}
	for _, resource := range verifier.Resources {
		if !slices.Contains(w.RelayResources, resource) {
			return fmt.Sprintf("has resource %q, which WAG_RELAY_RESOURCES does not list: the relay's agent API would not take its tokens", resource)
		}
	}
	return ""
}

// loopbackIssuer: the relay's issuer is http on loopback (a development relay).
func loopbackIssuer(issuer string) bool {
	parsed, err := url.Parse(issuer)
	return err == nil && parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())
}

// isLoopbackHost: localhost or a loopback address.
func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// idjagClients reads the clients strictly: each id once, not a URL (those are CIMD's), with exactly the credential
// its method needs.
func idjagClients(raw []json.RawMessage) ([]IDJAGClient, string) {
	clients := make([]IDJAGClient, 0, len(raw))
	seen := map[string]bool{}
	for _, entry := range raw {
		var client IDJAGClient
		if !strictDecode(entry, idjagClientMembers, &client) {
			return nil, "has a client that is not an object of client_id, auth and its credential"
		}
		if problem := clientProblem(client); problem != "" {
			return nil, problem
		}
		if seen[client.ClientID] {
			return nil, fmt.Sprintf("has two clients %q", client.ClientID)
		}
		seen[client.ClientID] = true
		clients = append(clients, client)
	}
	return clients, ""
}

// clientProblem says why client cannot be used; empty when it can.
func clientProblem(client IDJAGClient) string {
	switch {
	case client.ClientID == "" || strings.Contains(client.ClientID, "://"):
		return fmt.Sprintf("has client %q: a client_id that is a URL is a CIMD client (the cimd member), and none is empty", client.ClientID)
	case client.Auth == ClientAuthSecretBasic:
		if _, err := secrethash.Parse(client.SecretHash); err != nil || len(client.JWKS) != 0 || client.JWKSURI != "" {
			return fmt.Sprintf("has client %q whose secret_hash is not an Argon2id PHC string (shellsetu hash-secret makes one), or that has keys too", client.ClientID)
		}
	case client.Auth == ClientAuthPrivateKeyJWT:
		if (len(client.JWKS) == 0) == (client.JWKSURI == "") || client.SecretHash != "" || (client.JWKSURI != "" && !canonicalHTTPS(client.JWKSURI)) {
			return fmt.Sprintf("has client %q whose keys are not exactly one of jwks and an https jwks_uri", client.ClientID)
		}
	default:
		return fmt.Sprintf("has client %q whose auth is not private_key_jwt or client_secret_basic", client.ClientID)
	}
	return ""
}

// strictDecode decodes entry into out with exactly allowed's members, each once, none unknown.
func strictDecode(entry json.RawMessage, allowed map[string]bool, out any) bool {
	decoder := json.NewDecoder(bytes.NewReader(entry))
	decoder.DisallowUnknownFields()
	return exactMembers(entry, allowed) && decoder.Decode(out) == nil
}

// cimdProblem: CIMD settings, when given, are oauth-wag's, for the relay as issuer, with private_key_jwt only (a
// "none" client is never authenticated), and loopback only on a development relay.
func cimdProblem(raw json.RawMessage, issuer string, allowLoopback bool) string {
	if len(raw) == 0 {
		return ""
	}
	settings, err := cimd.ParseSettings(raw)
	switch {
	case err != nil:
		return fmt.Sprintf("has cimd settings that are refused: %v", err)
	case settings.Issuer != issuer:
		return "has cimd settings whose issuer is not the relay's"
	case !slices.Equal(settings.AuthMethods, []string{cimd.AuthPrivateKeyJWT}):
		return `has cimd settings whose auth_methods are not ["private_key_jwt"]: a "none" client is never authenticated`
	case settings.AllowLoopback && !allowLoopback:
		return "has cimd settings that allow loopback without the verifier's allow_loopback (development only)"
	}
	return ""
}

// registrationTrust is each registration's id, with its tenant and whether it trusts email.
func registrationTrust(registrations []json.RawMessage) map[string]registrationFacts {
	trust := map[string]registrationFacts{}
	for _, raw := range registrations {
		var facts struct {
			ID          string `json:"id"`
			MultiTenant bool   `json:"multi_tenant"`
			Tenant      string `json:"tenant"`
			TrustEmail  bool   `json:"trust_email"`
		}
		_ = json.Unmarshal(raw, &facts)
		trust[facts.ID] = registrationFacts{tenant: facts.Tenant, multiTenant: facts.MultiTenant, trustEmail: facts.TrustEmail}
	}
	return trust
}

// registrationFacts are what a link is checked against.
type registrationFacts struct {
	tenant      string
	multiTenant bool
	trustEmail  bool
}

// idjagLinks reads the links strictly: each for a registration, by sub, or by a verified email only where the
// registration trusts email and the link says by_email; to a person who is no agent; none twice.
func idjagLinks(raw []json.RawMessage, registrations map[string]registrationFacts) ([]IDJAGLink, string) {
	links := make([]IDJAGLink, 0, len(raw))
	seen := map[IDJAGLink]bool{}
	for _, entry := range raw {
		var link IDJAGLink
		if !strictDecode(entry, idjagLinkMembers, &link) {
			return nil, "has a link that is not an object of registration, tenant, sub or by_email and email, and user"
		}
		if problem := linkProblem(link, registrations); problem != "" {
			return nil, problem
		}
		// An email is kept as its ASCII lowercase, the form it is compared in (EmailKey).
		link.Email, _ = EmailKey(link.Email)
		key := IDJAGLink{Registration: link.Registration, Tenant: link.Tenant, Subject: link.Subject, ByEmail: link.ByEmail, Email: link.Email}
		if seen[key] {
			return nil, fmt.Sprintf("links one user of registration %q twice", link.Registration)
		}
		seen[key] = true
		links = append(links, link)
	}
	return links, ""
}

// linkProblem says why link cannot be used; empty when it can.
func linkProblem(link IDJAGLink, registrations map[string]registrationFacts) string {
	facts, known := registrations[link.Registration]
	switch {
	case !known:
		return fmt.Sprintf("has a link for registration %q, which is not listed", link.Registration)
	case link.User == "" || agentLookalike(link.User):
		return fmt.Sprintf("has a link of registration %q to %q, which is no person's user name", link.Registration, link.User)
	case link.Tenant != "" && (!facts.multiTenant || link.Tenant != facts.tenant):
		return fmt.Sprintf("has a link of registration %q with a tenant that is not its registration's", link.Registration)
	case link.Tenant == "" && facts.multiTenant:
		return fmt.Sprintf("has a link of multi-tenant registration %q without a tenant, which would never match", link.Registration)
	case link.ByEmail && !asciiEmail(link.Email):
		return fmt.Sprintf("has a link of registration %q by an email that is not plain ASCII", link.Registration)
	case link.ByEmail && (link.Email == "" || link.Subject != "" || !facts.trustEmail):
		return fmt.Sprintf("has a link of registration %q by email that has no email, also a sub, or a registration without trust_email", link.Registration)
	case !link.ByEmail && (link.Subject == "" || link.Email != ""):
		return fmt.Sprintf("has a link of registration %q that names no sub, or an email without by_email", link.Registration)
	}
	return ""
}

// idjagCertificatesProblems: the person-via-client login audience is one of its own, never the agents' or any other
// token's, and Vault's mount and sign path are not the agents'.
func idjagCertificatesProblems(settings *IDJAG, cfg Config, problems *problemList) {
	certs, agents := settings.Certificates, cfg.WAG.Certificates
	if certs == nil {
		return
	}
	taken := append(append(ListedResources(cfg.WAG.Registrations), settings.Resources...), cfg.WAG.Issuer, cfg.WAG.TokenEndpoint,
		cfg.Access.SignIn.ClientID, cfg.Access.SignIn.Audience)
	if cli := cfg.Access.CLI; cli != nil {
		taken = append(taken, cli.ClientID, cli.Resource, cli.AgentClientID)
	}
	if agents != nil {
		taken = append(taken, agents.IssuerAudience)
	}
	if slices.Contains(taken, certs.IssuerAudience) {
		problems.add("%s=%q is an audience other tokens have (the agents' login tokens, a resource, the relay, or the sign-in's client or audience)",
			keyIDJAGIssuerAudience, certs.IssuerAudience)
	}
	if agents != nil && certs.VaultMount != "" && certs.VaultMount == agents.VaultMount {
		problems.add("%s is WAG_VAULT_JWT_MOUNT: people via a client log in on a JWT mount of their own", keyIDJAGVaultMount)
	}
	if agents != nil && certs.VaultSignPath != "" && certs.VaultSignPath == agents.VaultSignPath {
		problems.add("%s is WAG_VAULT_SSH_SIGN_PATH: people via a client have an SSH role of their own", keyIDJAGVaultSignPath)
	}
}

// EmailKey is email as links compare it: ASCII letters lowercased, and nothing else folded, so that no Unicode
// lookalike (the Kelvin sign for K, the long s for s) matches. ok is false for an email that is not plain ASCII,
// which matches no link.
func EmailKey(email string) (string, bool) {
	if !asciiEmail(email) {
		return "", false
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, email), true
}

// asciiEmail: email is printable ASCII, without spaces.
func asciiEmail(email string) bool {
	for i := 0; i < len(email); i++ {
		if email[i] <= ' ' || email[i] >= 0x7f {
			return false
		}
	}
	return true
}

// agentLookalike: name reads as one of the relay's agents' names ("wag:…"), as the relay folds names: a format
// character (zero-width, direction mark) passes for whatever it looks like, then NFKC, leading space dropped, case
// ignored.
func agentLookalike(name string) bool {
	if strings.IndexFunc(name, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) >= 0 {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(norm.NFKC.String(name))), "wag:")
}
