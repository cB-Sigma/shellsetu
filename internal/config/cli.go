package config

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// CLISignIn is the sign-in of the command-line client (cmd/shellsetu): a public client of its own, separate from the
// page's, whose tokens are bound to this relay. The relay takes such a token only when the issuer's rules say it is
// for this relay and was issued to the CLI client (oidc.CLIBinding); the client checks the same before it keeps one.
//
//   - Any standard issuer (Keycloak, Okta, RFC 8707 and RFC 9068 issuers): the client names the resource, this relay's
//     origin, and the token's "aud" must be exactly that origin; the authorized party is "azp", "client_id" or "cid".
//   - Entra ID (oidc.IsEntra): the client asks for the scope <origin>/Ssh.Session, the API's application ID URI being
//     the relay's origin; the token's "aud" is the API's application ID (OIDC_CLI_AUDIENCE, a GUID), "ver" is "2.0",
//     "scp" holds Ssh.Session and "azp" is the CLI client.
//
// Off (nil) unless OIDC_CLI_CLIENT_ID is set, sign-in is on and PUBLIC_HOST names the relay: the resource is the
// relay's origin, which only PUBLIC_HOST says. A setting that cannot be used leaves the command-line sign-in off with
// a warning; the page's sign-in is not affected.
type CLISignIn struct {
	// ClientID is the command-line client's own client ID, a public client with a loopback redirect
	// (OIDC_CLI_CLIENT_ID).
	ClientID string
	// Resource is the relay's origin, https://<PUBLIC_HOST> (http:// for localhost and 127.0.0.1): what the client
	// asks for a token for, and what it checks the relay it was given is.
	Resource string
	// Audience is the "aud" the relay takes in a command-line token: Resource, except at Entra ID, where it is the
	// API's application ID (OIDC_CLI_AUDIENCE, required there and ignored elsewhere).
	Audience string
	// Scopes are what the relay publishes for the client to ask for: OIDC_CLI_SCOPES (default "openid
	// offline_access"), bare scope names only; at Entra ID "openid offline_access <origin>/Ssh.Session". The client
	// builds the Entra scopes itself and refuses a scope with "/" or ":" elsewhere.
	Scopes string
	// AgentClientID is the agent app's client ID (OIDC_AGENT_CLIENT_ID): a public client of its own, whose tokens
	// are bound exactly as the command-line client's and get the agent policy whatever the client says (docs/GUIDE.md,
	// "Agents"). Empty: no agent app.
	AgentClientID string
	// AgentRole is a value an agent token's "roles" (or "groups") claim must hold (OIDC_AGENT_ROLE); empty: none.
	AgentRole string
	// Device allows the device authorization grant (OIDC_CLI_DEVICE=on; default off): a device code can be phished
	// for a token for this very relay, which binding the token to the relay does not prevent.
	Device bool
}

const (
	keyCLIClientID = "OIDC_CLI_CLIENT_ID"
	keyCLIAudience = "OIDC_CLI_AUDIENCE"
	keyCLIScopes   = "OIDC_CLI_SCOPES"
	keyCLIDevice   = "OIDC_CLI_DEVICE"
	keyAgentClient = "OIDC_AGENT_CLIENT_ID"
	keyAgentRole   = "OIDC_AGENT_ROLE"
	// cliOff ends the warnings that leave the command-line sign-in off.
	cliOff = ": the command-line sign-in is off"
)

// guid is an application ID as Entra writes it in "aud".
var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// cliSignIn reads the command-line client's settings for a relay whose sign-in is signIn (mode on) and whose host
// name is publicHost.
func (l *loader) cliSignIn(mode AccessMode, signIn SignIn, publicHost string) *CLISignIn {
	clientID := l.text(keyCLIClientID)
	if clientID == "" {
		if l.anySet([]string{keyCLIAudience, keyCLIScopes, keyCLIDevice}) {
			l.warn(keyCLIClientID + " is not set: the other OIDC_CLI_* settings do nothing, and the command-line sign-in is off")
		}
		return nil
	}
	switch {
	case mode != AccessOn:
		l.warn(keyCLIClientID + " is set but sign-in is not on" + cliOff)
		return nil
	case publicHost == "":
		l.warn(keyCLIClientID + " needs PUBLIC_HOST, which names the relay its tokens are for" + cliOff)
		return nil
	case strings.EqualFold(clientID, signIn.ClientID):
		l.warn(keyCLIClientID + " must be a client of its own, not the page's OIDC_CLIENT_ID" + cliOff)
		return nil
	}
	cli := &CLISignIn{ClientID: clientID, Resource: originOf(publicHost), AgentClientID: l.text(keyAgentClient), AgentRole: l.text(keyAgentRole)}
	l.cliDevice(cli)
	if oidc.IsEntra(signIn.Issuer) {
		cli = l.entraCLI(cli)
	} else {
		cli = l.standardCLI(cli)
	}
	return l.checkAgentClient(l.checkCLI(cli, signIn), signIn)
}

// checkAgentClient refuses an agent client that is the page's or the command-line client's: its tokens would then
// pass for a person's. Refused, with a warning whether or not agent access is asked for, only the agent app's
// sign-in is off (the command-line client's stays), and so is agent access (agents.go reads agentProblem).
func (l *loader) checkAgentClient(cli *CLISignIn, signIn SignIn) *CLISignIn {
	if cli == nil || cli.AgentClientID == "" {
		return cli
	}
	if strings.EqualFold(cli.AgentClientID, signIn.ClientID) || strings.EqualFold(cli.AgentClientID, cli.ClientID) {
		l.agentProblem = keyAgentClient + " must be a client of its own, not the page's or the command-line client's"
		l.warn(l.agentProblem + ": the agent app's sign-in is off")
		cli.AgentClientID, cli.AgentRole = "", ""
	}
	return cli
}

// standardCLI: the audience is the origin, and the scopes are bare names (the resource names the relay).
func (l *loader) standardCLI(cli *CLISignIn) *CLISignIn {
	cli.Audience = cli.Resource
	if audience := l.text(keyCLIAudience); audience != "" && audience != cli.Resource {
		l.warn(keyCLIAudience + " is ignored: at this issuer a command-line token's aud must be the relay's origin, " + cli.Resource)
	}
	cli.Scopes = l.text(keyCLIScopes)
	if cli.Scopes == "" {
		cli.Scopes = "openid offline_access"
	}
	if strings.ContainsAny(cli.Scopes, "/:") {
		l.warn(keyCLIScopes + " must name scopes, not an API (no / or :); the token is bound to the relay by its resource" + cliOff)
		return nil
	}
	return cli
}

// entraCLI: the audience is the API's application ID, and the scope is the relay's own. GUIDs are kept in lower case,
// as Entra writes them in "aud" and "azp" (and compares them exactly).
func (l *loader) entraCLI(cli *CLISignIn) *CLISignIn {
	cli.Audience = strings.ToLower(l.text(keyCLIAudience))
	if guid.MatchString(cli.ClientID) {
		cli.ClientID = strings.ToLower(cli.ClientID)
	}
	if guid.MatchString(cli.AgentClientID) {
		cli.AgentClientID = strings.ToLower(cli.AgentClientID)
	}
	if !guid.MatchString(cli.Audience) {
		l.warn(keyCLIAudience + " must be the relay API's application ID (a GUID) at Entra ID" + cliOff)
		return nil
	}
	if l.text(keyCLIScopes) != "" {
		l.warn(keyCLIScopes + " is ignored at Entra ID: the command-line client asks for " + oidc.CLIScope + " of the relay's origin")
	}
	cli.Scopes = oidc.EntraCLIScopes(cli.Resource)
	return cli
}

func (l *loader) cliDevice(cli *CLISignIn) {
	switch device := strings.ToLower(l.text(keyCLIDevice)); device {
	case "", "off":
	case "on":
		cli.Device = true
	default:
		l.warn(keyCLIDevice + "=" + device + " is not on or off: the device sign-in stays off")
	}
}

// checkCLI refuses settings that would undo the binding, or cannot be sent. IDs are compared letter case aside, so an
// ID spelled in upper case once is still the same ID.
func (l *loader) checkCLI(cli *CLISignIn, signIn SignIn) *CLISignIn {
	switch {
	case cli == nil:
		return nil
	case strings.EqualFold(cli.Audience, signIn.Audience) || strings.EqualFold(cli.Audience, signIn.ClientID):
		l.warn(keyCLIAudience + " must differ from the page's audience and client, or a token for the page would pass as one for the command line" + cliOff)
		return nil
	case strings.EqualFold(cli.Audience, cli.ClientID) || strings.EqualFold(cli.Audience, cli.AgentClientID):
		// An issuer that writes the client in "aud" (an ID token, Google) binds nothing to the relay.
		l.warn(keyCLIAudience + " must not be the command-line client's own ID, nor the agent client's: an ID token of that client would pass for any relay" + cliOff)
		return nil
	case !scopeList.MatchString(cli.Scopes) || !hasWord(cli.Scopes, "openid"):
		l.warn(keyCLIScopes + " must be scopes separated by single spaces and include openid" + cliOff)
		return nil
	}
	return cli
}

// originOf is the origin a public host name is reached at: https, or http for localhost, 127.0.0.1 and ::1 (as the
// relay's origin rule), with the host in lower case and without the scheme's default port.
func originOf(publicHost string) string {
	host := strings.ToLower(publicHost)
	scheme, port := "https", ":443"
	if parsed, err := url.Parse("//" + host); err == nil {
		switch parsed.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			scheme, port = "http", ":80"
		}
	}
	return scheme + "://" + strings.TrimSuffix(host, port)
}

func (l *loader) warn(text string) { l.warnings = append(l.warnings, text) }
