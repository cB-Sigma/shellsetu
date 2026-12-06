package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// clientKind is what kind of program said it asks for a ticket or a certificate: the page in a browser, the
// command-line client (cmd/shellsetu), or that client's MCP server acting for an AI agent. Like the certificate claim it
// is the client's word, checked for its shape only. The rule for it: the claim may narrow, never widen. A client that
// says agent always gets the agent policy (agents.go); one that says cli or browser gets it anyway when its credential
// is an agent's (the agent app's token, oidc.Claims.Agent), and an agent's credential that says browser is refused. No
// decision grants more because of the claim. Without an agent app the claim is all there is, so a person's script can
// say cli and escape the agent policy: the policy binds cooperative clients only (docs/GUIDE.md, "Agents"). It is passed on
// so that the access service's record and the relay's log can tell an agent's session from a person's.
type clientKind string

// The kinds a client may name. Absent is browser: the page sends nothing.
const (
	clientBrowser clientKind = "browser"
	clientCLI     clientKind = "cli"
	clientAgent   clientKind = "agent"
)

// keyClientKind is the log key under which the "relay opened" line names the kind.
const keyClientKind = "client_kind"

const (
	codeClientKindInvalid    = "client_kind_invalid"
	messageClientKindInvalid = `clientKind must be "browser", "cli" or "agent", or left out`
)

// clientKindFrom reads the optional "clientKind" field of a request: absent and null are browser. Any other value
// than the three kinds is refused with 400 and false is reported.
func clientKindFrom(w http.ResponseWriter, raw json.RawMessage) (clientKind, bool) {
	text, given, ok := optionalText(raw)
	if ok && !given {
		return clientBrowser, true
	}
	kind := clientKind(text)
	if ok && (kind == clientBrowser || kind == clientCLI || kind == clientAgent) {
		return kind, true
	}
	respond.Refusal(w, http.StatusBadRequest, codeClientKindInvalid, messageClientKindInvalid)
	return "", false
}

// reported is the kind as the access service is told it: empty (left out of the request) for a browser, so that a
// service written before the field existed is sent exactly what it always was.
func (k clientKind) reported() string {
	if k == clientBrowser || k == "" {
		return ""
	}
	return string(k)
}

// logged is the kind as the log names it; a ticket that predates the field is a browser's.
func (k clientKind) logged() string {
	if k == "" {
		return string(clientBrowser)
	}
	return string(k)
}
