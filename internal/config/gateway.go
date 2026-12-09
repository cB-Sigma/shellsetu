package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// WAGGateway is WAG through an external wag-gateway (WAG_ACCESS=gateway; docs/GUIDE.md, "WAG through wag-gateway"):
// the relay mints no access token and has no token endpoint; it takes the gateway's access tokens, for its
// audiences, and maps each to one of its agents ("wag:<name>") or, for a person acting through a client, to a person
// of its own. Exclusive: never with WAG_CONFIG, IDJAG_CONFIG or RELAY_SIGNING_KEY.
type WAGGateway struct {
	// Issuer is the gateway's issuer identifier (WAG_GATEWAY_ISSUER), https.
	Issuer string
	// JWKSURL is where the gateway's keys are (WAG_GATEWAY_JWKS_URL), https.
	JWKSURL string
	// Audiences are the resources whose gateway tokens the relay's agent API takes (WAG_GATEWAY_AUDIENCE): those of
	// services that front the relay, such as the remote MCP service.
	Audiences []string
	// RelayIssuer is https://PUBLIC_HOST: the issuer of the relay's own login tokens for certificate issuers.
	RelayIssuer string
	// LoginKey signs only those login tokens (WAG_GATEWAY_LOGIN_KEY); Source is empty when unset.
	LoginKey RelaySigningKey
	// Agents map the gateway's agent tokens to the relay's agents; People its people to the relay's.
	Agents []WAGAgent
	People []GatewayPerson
	// AgentCertificates and PersonCertificates are the login paths at Vault, OpenBao or step-ca (WAG_ISSUER_AUDIENCE
	// and WAG_VAULT_*, IDJAG_ISSUER_AUDIENCE and IDJAG_VAULT_*); nil with the relay's own CA, with WAG_GATEWAY_SSH_SIGN
	// or without a login key.
	AgentCertificates  *WAGCertificates
	PersonCertificates *WAGCertificates
	// SSHSign has the gateway sign certificates (WAG_GATEWAY_SSH_SIGN=on): the relay forwards the access token to the
	// gateway's /ssh/sign and checks what comes back against the mapping.
	SSHSign bool
	// SSHExtensions are the only extensions a certificate from the gateway may carry (WAG_GATEWAY_SSH_EXTENSIONS,
	// default permit-pty, as the relay's own CA grants); SSHCAKey, when set, is the only CA it may be signed by
	// (WAG_GATEWAY_SSH_CA_KEY).
	SSHExtensions []string
	SSHCAKey      ssh.PublicKey
}

// GatewayPerson links a user of the gateway to a person of the relay's.
type GatewayPerson struct {
	// User is the gateway's user name: its person tokens' sub (and idjag.user).
	User string `json:"user"`
	// RelayUser is the person at the relay: their sign-in name, never one that reads as "wag:…".
	RelayUser string `json:"relay_user"`
	// IdentityProvider, when set, must be the token's idjag.identity_provider.
	IdentityProvider string `json:"identity_provider"`
	// Principals bound what the gateway may sign for this person (WAG_GATEWAY_SSH_SIGN); required with it.
	Principals []string `json:"principals"`
}

// The gateway mode's settings.
const (
	wagAccessGateway     = "gateway"
	keyGatewayIssuer     = "WAG_GATEWAY_ISSUER"
	keyGatewayJWKS       = "WAG_GATEWAY_JWKS_URL"
	keyGatewayAudience   = "WAG_GATEWAY_AUDIENCE"
	keyGatewayConfig     = "WAG_GATEWAY_CONFIG"
	keyGatewayLoginKey   = "WAG_GATEWAY_LOGIN_KEY"
	keyGatewaySSHSign    = "WAG_GATEWAY_SSH_SIGN"
	keyGatewaySSHExt     = "WAG_GATEWAY_SSH_EXTENSIONS"
	keyGatewaySSHCA      = "WAG_GATEWAY_SSH_CA_KEY"
	gatewayModeOff       = ": WAG through the gateway is off until it is fixed"
	gatewayPeopleMembers = "people"
)

// gatewayKeys mean nothing without WAG_ACCESS=gateway.
var gatewayKeys = []string{keyGatewayIssuer, keyGatewayJWKS, keyGatewayAudience, keyGatewayConfig, keyGatewayLoginKey, keyGatewaySSHSign,
	keyGatewaySSHExt, keyGatewaySSHCA}

// gatewayExclusive are the settings of the relay's own authorization server, which gateway mode never runs beside.
var gatewayExclusive = []string{keyWAGConfig, keyIDJAGConfig, keyRelaySigningKey}

// gatewayIgnored are settings of the relay's own token endpoint that do nothing in gateway mode.
var gatewayIgnored = []string{keyWAGReplayRedis, keyWAGTokenLifetime, keyWAGTokenRequests, keyWAGRelayResources}

// gatewayMembers are WAG_GATEWAY_CONFIG's members; a person entry's.
var (
	gatewayMembers      = map[string]bool{wagAgentsMember: true, gatewayPeopleMembers: true}
	gatewayPersonFields = map[string]bool{"user": true, "relay_user": true, "identity_provider": true, "principals": true}
)

// gatewayAsked: WAG_ACCESS=gateway.
func (l *loader) gatewayAsked() bool {
	return strings.ToLower(l.text(keyWAGAccess)) == wagAccessGateway
}

// gateway reads gateway mode's settings for cfg, whose sign-in, PUBLIC_HOST and agent policy are read already.
func (l *loader) gateway(cfg Config) *WAGGateway {
	if !l.gatewayAsked() {
		if l.anySet(gatewayKeys) {
			l.warn("WAG_GATEWAY_* settings are set but " + keyWAGAccess + " is not gateway: they do nothing")
		}
		return nil
	}
	problems := &problemList{}
	gatewayNeeds(cfg, problems)
	l.gatewayAlone(problems)
	g := &WAGGateway{Issuer: l.gatewayHTTPS(keyGatewayIssuer, problems), JWKSURL: l.gatewayHTTPS(keyGatewayJWKS, problems),
		RelayIssuer: "https://" + cfg.PublicHost, SSHSign: l.gatewaySSHSign(problems)}
	if g.Issuer != "" && (g.Issuer == g.RelayIssuer || g.Issuer == cfg.Access.SignIn.Issuer) {
		problems.add("%s is the relay's own issuer identifier or OIDC_ISSUER: the gateway is a server of its own, whose tokens are told apart by their issuer", keyGatewayIssuer)
	}
	g.Audiences = l.gatewayAudiences(g, problems)
	if cfg.Agents != nil {
		g.Agents, g.People = l.gatewayFile(cfg, g.SSHSign, problems)
	}
	l.gatewayCertificates(g, cfg, problems)
	l.gatewaySSH(g, problems)
	return l.gatewayOrOff(g, problems)
}

// gatewayAlone: none of the settings gateway mode is exclusive with is set; those of the relay's own token endpoint
// are warned about.
func (l *loader) gatewayAlone(problems *problemList) {
	for _, key := range gatewayExclusive {
		if l.text(key) != "" {
			problems.add("%s is set: gateway mode is exclusive, the relay runs no authorization server of its own beside it", key)
		}
	}
	for _, key := range gatewayIgnored {
		if l.text(key) != "" {
			l.warn(key + " does nothing in gateway mode: the gateway issues the tokens")
		}
	}
}

// gatewayOrOff is g, or nil with each problem warned about.
func (l *loader) gatewayOrOff(g *WAGGateway, problems *problemList) *WAGGateway {
	if len(problems.found) > 0 {
		for _, problem := range problems.found {
			l.warn(problem + gatewayModeOff)
		}
		return nil
	}
	return g
}

// gatewayNeeds: sign-in to tell agents from people, PUBLIC_HOST for the relay's login tokens' issuer, and the agent
// policy. No replay store: the gateway spends the grants.
func gatewayNeeds(cfg Config, problems *problemList) {
	const mode = keyWAGAccess + "=" + wagAccessGateway
	if cfg.Access.Mode != AccessOn {
		problems.add("%s needs sign-in (OIDC_*)", mode)
	}
	if cfg.PublicHost == "" {
		problems.add("%s needs PUBLIC_HOST", mode)
	}
	if cfg.Agents == nil {
		problems.add("%s needs %s=on: the gateway's agents and people via clients are held to the agent policy", mode, keyAgentAccess)
	}
}

// gatewayHTTPS reads a required https URL of the gateway's: absolute, no query or fragment.
func (l *loader) gatewayHTTPS(key string, problems *problemList) string {
	value := l.required(key, problems)
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		problems.add("%s=%q is not an https URL without query or fragment", key, value)
		return ""
	}
	return value
}

// gatewaySSHSign reads WAG_GATEWAY_SSH_SIGN: on or off (unset).
func (l *loader) gatewaySSHSign(problems *problemList) bool {
	switch value := l.text(keyGatewaySSHSign); value {
	case "on":
		return true
	case "", "off":
		return false
	default:
		problems.add("%s=%q is not on or off", keyGatewaySSHSign, value)
		return false
	}
}

// gatewayAudiences reads WAG_GATEWAY_AUDIENCE: canonical https URLs, comma-separated, none the relay or the gateway.
func (l *loader) gatewayAudiences(g *WAGGateway, problems *problemList) []string {
	value := l.required(keyGatewayAudience, problems)
	list := trimmedList(value)
	if value != "" && !slices.ContainsFunc(list, func(audience string) bool { return audience != "" }) {
		problems.add("%s names no audience, only commas or spaces", keyGatewayAudience)
		return nil
	}
	for _, audience := range list {
		if !canonicalHTTPS(audience) || audience == g.RelayIssuer || audience == g.Issuer {
			problems.add("%s has %q, which is not the canonical https URL of a service that fronts the relay", keyGatewayAudience, audience)
			return nil
		}
	}
	return list
}

// gatewayFile reads WAG_GATEWAY_CONFIG: {"agents": [...], "people": [...]}, at least one entry in all.
func (l *loader) gatewayFile(cfg Config, sshSign bool, problems *problemList) ([]WAGAgent, []GatewayPerson) {
	path := l.required(keyGatewayConfig, problems)
	if path == "" {
		return nil, nil
	}
	var file struct {
		Agents []json.RawMessage `json:"agents"`
		People []json.RawMessage `json:"people"`
	}
	contents, problem := readRegularFile(path, wagConfigLimit)
	if problem == "" && !strictObject(contents, gatewayMembers, &file) {
		problem = `is not one JSON object of "agents" and "people"`
	}
	var agents []WAGAgent
	var people []GatewayPerson
	if problem == "" {
		agents, problem = gatewayAgents(file.Agents, cfg)
	}
	if problem == "" {
		people, problem = gatewayPeople(file.People, sshSign)
	}
	if problem == "" && len(agents)+len(people) == 0 {
		problem = "maps no agent and no person"
	}
	if problem != "" {
		problems.add("%s=%s %s", keyGatewayConfig, path, problem)
		return nil, nil
	}
	return agents, people
}

// strictObject decodes contents into out: one object with allowed's members only, each once, nothing after it.
func strictObject(contents []byte, allowed map[string]bool, out any) bool {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if !exactMembers(contents, allowed) || decoder.Decode(out) != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

// gatewayAgents reads the agents as WAG_CONFIG's are read; their registrations are the gateway's, which the relay
// cannot list, so each agent's tenant stands for its registration's pin.
func gatewayAgents(raw []json.RawMessage, cfg Config) ([]WAGAgent, string) {
	agents := make([]WAGAgent, 0, len(raw))
	for _, entry := range raw {
		agent, problem := decodeAgent(entry)
		if problem == "" && agent.Registration == "" {
			problem = fmt.Sprintf("has agent %q without the gateway registration it belongs to", agent.Name)
		}
		if problem == "" {
			problem = agentProblem(agent, map[string]string{agent.Registration: agent.Tenant}, cfg)
		}
		if problem == "" {
			problem = clashProblem(agent, agents)
		}
		if problem != "" {
			return nil, problem
		}
		agents = append(agents, agent)
	}
	return agents, ""
}

// gatewayPeople reads the people: each gateway user once, to a person of the relay's who is no agent; with the
// gateway signing certificates, the principals it may sign for them.
func gatewayPeople(raw []json.RawMessage, sshSign bool) ([]GatewayPerson, string) {
	people := make([]GatewayPerson, 0, len(raw))
	for _, entry := range raw {
		var person GatewayPerson
		if !strictDecode(entry, gatewayPersonFields, &person) {
			return nil, "has a person that is not an object of user, relay_user, identity_provider and principals"
		}
		if problem := gatewayPersonProblem(person, people, sshSign); problem != "" {
			return nil, problem
		}
		people = append(people, person)
	}
	return people, ""
}

// gatewayPersonProblem says why person cannot be used beside earlier; empty when they can.
func gatewayPersonProblem(person GatewayPerson, earlier []GatewayPerson, sshSign bool) string {
	switch {
	case person.User == "" || agentLookalike(person.User):
		return fmt.Sprintf("has a person whose gateway user %q is empty or reads as an agent", person.User)
	case person.RelayUser == "" || agentLookalike(person.RelayUser):
		return fmt.Sprintf("links gateway user %q to %q, which is no person's user name", person.User, person.RelayUser)
	case slices.ContainsFunc(earlier, func(other GatewayPerson) bool { return other.User == person.User }):
		return fmt.Sprintf("links gateway user %q twice", person.User)
	case sshSign && len(person.Principals) == 0:
		return fmt.Sprintf("has gateway user %q without principals, which %s=on needs", person.User, keyGatewaySSHSign)
	}
	return ""
}

// gatewayCertificates reads how certificates are signed in gateway mode: by the gateway (WAG_GATEWAY_SSH_SIGN), by
// the relay's own CA, or with the relay's login tokens, which need WAG_GATEWAY_LOGIN_KEY (without it those paths are
// off, with a warning, and the rest of gateway mode works on).
func (l *loader) gatewayCertificates(g *WAGGateway, cfg Config, problems *problemList) {
	login := l.text(keyGatewayLoginKey) != ""
	switch {
	case g.SSHSign:
		if login {
			l.warn(keyGatewayLoginKey + " does nothing with " + keyGatewaySSHSign + "=on: the gateway signs the certificates")
		}
		return
	case cfg.Access.CertIssuer != IssuerVault && cfg.Access.CertIssuer != IssuerOpenBao && cfg.Access.CertIssuer != IssuerStepCA:
		if login {
			l.warn(keyGatewayLoginKey + " does nothing without CERT_ISSUER vault, openbao or step-ca")
		}
		return
	case !login:
		l.warn(keyGatewayLoginKey + " is not set: the relay signs no login token, so agents and people via clients get no certificate from " +
			cfg.Access.CertIssuer)
		return
	}
	g.LoginKey = l.signingKeyFrom(keyGatewayLoginKey, problems)
	// Each path's settings only for those it serves: an agents-only or people-only gateway needs only its own.
	if len(g.Agents) > 0 {
		g.AgentCertificates = l.wagCertificates(cfg.Access, problems)
	}
	if len(g.People) > 0 {
		g.PersonCertificates = l.issuerLogin(cfg.Access, loginKeys{keyIDJAGIssuerAudience, keyIDJAGVaultMount, keyIDJAGVaultRole, keyIDJAGVaultSignPath}, problems)
	}
	gatewayLoginsApart(g, cfg, problems)
}

// gatewayLoginsApart: each login token's audience is its own, and agents and people via clients have Vault paths of
// their own.
func gatewayLoginsApart(g *WAGGateway, cfg Config, problems *problemList) {
	audiences := append(slices.Clone(g.Audiences), g.Issuer, g.RelayIssuer, cfg.Access.SignIn.ClientID, cfg.Access.SignIn.Audience)
	if g.AgentCertificates != nil && g.PersonCertificates != nil && g.AgentCertificates.IssuerAudience == g.PersonCertificates.IssuerAudience {
		problems.add("%s and %s are one audience: give each login token one of its own", keyWAGIssuerAudience, keyIDJAGIssuerAudience)
	}
	for _, certs := range []*WAGCertificates{g.AgentCertificates, g.PersonCertificates} {
		if certs != nil && slices.Contains(audiences, certs.IssuerAudience) {
			problems.add("%q is an audience other tokens have (a gateway audience, the gateway, the relay or the sign-in)", certs.IssuerAudience)
		}
	}
	if agents, people := g.AgentCertificates, g.PersonCertificates; agents != nil && people != nil && agents.VaultMount != "" &&
		(agents.VaultMount == people.VaultMount || agents.VaultSignPath == people.VaultSignPath) {
		problems.add("%s and %s, or %s and %s, are one: agents and people via clients have paths of their own", keyWAGVaultMount,
			keyIDJAGVaultMount, keyWAGVaultSignPath, keyIDJAGVaultSignPath)
	}
}

// gatewaySSH reads what a certificate from the gateway may be (WAG_GATEWAY_SSH_SIGN): its extensions, and the CA that
// signs it when pinned. Warned about, and nothing, without the gateway signing.
func (l *loader) gatewaySSH(g *WAGGateway, problems *problemList) {
	if !g.SSHSign {
		if l.text(keyGatewaySSHExt) != "" || l.text(keyGatewaySSHCA) != "" {
			l.warn(keyGatewaySSHExt + " and " + keyGatewaySSHCA + " do nothing without " + keyGatewaySSHSign + "=on")
		}
		return
	}
	g.SSHExtensions = l.extensionsFrom(keyGatewaySSHExt, problems)
	value := l.text(keyGatewaySSHCA)
	if value == "" {
		return
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || len(options) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		problems.add("%s is not one public key in the authorized_keys form", keyGatewaySSHCA)
		return
	}
	g.SSHCAKey = key
}
