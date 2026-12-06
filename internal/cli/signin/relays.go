package signin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Relay is what an organisation's relays file says about one relay: the sign-in it must publish. The person's
// confirmation at a first sign-in (trusted.json) is the fallback where there is no relays file.
type Relay struct {
	Issuer string `json:"issuer"`
	// CLIClientID is the command-line client's ID; AgentClientID the agent app's, empty where the relay has none
	// (then `shellsetu login --agent` is refused there).
	CLIClientID   string `json:"cliClientId"`
	AgentClientID string `json:"agentClientId"`
	Resource      string `json:"resource"`
	Scopes        string `json:"scopes"`
}

// RelaysFile is relays.json in the configuration directory: shipped by the organisation, read only.
func RelaysFile(dir string) string { return filepath.Join(dir, "relays.json") }

// ErrRelayNotListed means a relays file is in place and does not list the relay.
var ErrRelayNotListed = errors.New("this server is not in your organisation's list of ShellSetu servers")

// ListedRelay is what the relays file says about the relay named server (the agent app's key for it included), nil
// and no error when there is no relays file. With a file, a relay it does not list is an error (ErrRelayNotListed):
// nothing may be sent to it, with or without sign-in.
func ListedRelay(dir, server string) (*Relay, error) {
	text, err := os.ReadFile(RelaysFile(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[string]Relay{}
	if json.Unmarshal(text, &all) != nil {
		return nil, fmt.Errorf("%s cannot be read; ask whoever shipped it for a correct one", RelaysFile(dir))
	}
	listed, ok := all[strings.TrimSuffix(server, AgentKey(""))]
	if !ok {
		return nil, fmt.Errorf("%w (%s); nothing was sent to it", ErrRelayNotListed, RelaysFile(dir))
	}
	return &listed, nil
}

// CheckRelays checks settings against the relays file, where there is one. It reports whether the file lists the
// relay named server and the settings are what it says (the command-line client's ID, or for the agent app's key the
// agent app's); false and nil when there is no file. With a file, a relay not in it, or one that publishes anything
// else, is refused before anything is sent.
func CheckRelays(dir, server string, settings Settings) (bool, error) {
	listed, err := ListedRelay(dir, server)
	if listed == nil || err != nil {
		return false, err
	}
	client, which := listed.CLIClientID, "command-line client"
	if strings.HasSuffix(server, AgentKey("")) {
		client, which = listed.AgentClientID, "agent app"
	}
	want := Trust{Issuer: listed.Issuer, ClientID: client, Resource: listed.Resource, Scopes: listed.Scopes}
	if change := want.Change(TrustOf(settings)); change != "" {
		return false, fmt.Errorf("%w: against %s (its %s), %s. Nothing was sent to it", ErrTrustChanged, RelaysFile(dir), which, change)
	}
	return true, nil
}
