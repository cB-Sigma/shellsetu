package signin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Trust is what a person confirmed about a relay at their first sign-in there: the issuer it sends them to, the
// command-line client ID, the resource (the relay's origin) the tokens are for and the scopes asked for. Every later sign-in and every
// use of the stored sign-in checks the relay still says exactly this: a relay that changes it is refused.
type Trust struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"clientId"`
	Resource string `json:"resource"`
	Scopes   string `json:"scopes"`
}

// Change says what differs between what was trusted and what the relay says now; empty when nothing does.
func (t Trust) Change(now Trust) string {
	switch {
	case t.Issuer != now.Issuer:
		return fmt.Sprintf("its sign-in issuer was %s and is now %s", t.Issuer, now.Issuer)
	case t.ClientID != now.ClientID:
		return fmt.Sprintf("its command-line client ID was %s and is now %s", t.ClientID, now.ClientID)
	case t.Resource != now.Resource:
		return fmt.Sprintf("the resource its tokens are for was %s and is now %s", t.Resource, now.Resource)
	case t.Scopes != now.Scopes:
		return fmt.Sprintf("the scopes its sign-in asks for were %q and are now %q", t.Scopes, now.Scopes)
	}
	return ""
}

// trustFile is where the trusted relays are kept: not secret, but only the user's to change.
func trustFile(dir string) string { return filepath.Join(dir, "trusted.json") }

func readTrust(dir string) (map[string]Trust, error) {
	text, err := os.ReadFile(trustFile(dir))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Trust{}, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[string]Trust{}
	if json.Unmarshal(text, &all) != nil {
		return nil, fmt.Errorf("%s is damaged; remove it and sign in again", trustFile(dir))
	}
	return all, nil
}

// LoadTrust is what was trusted about the relay named server; nil when nothing was.
func LoadTrust(dir, server string) (*Trust, error) {
	all, err := readTrust(dir)
	if err != nil {
		return nil, err
	}
	if trust, ok := all[server]; ok {
		return &trust, nil
	}
	return nil, nil
}

// SaveTrust keeps trust for the relay named server.
func SaveTrust(dir, server string, trust Trust) error {
	all, err := readTrust(dir)
	if err != nil {
		return err
	}
	all[server] = trust
	text, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return WritePrivate(trustFile(dir), append(text, '\n'))
}

// ForgetTrust removes what was trusted about the relay named server; it reports whether there was anything.
func ForgetTrust(dir, server string) (bool, error) {
	all, err := readTrust(dir)
	if err != nil {
		return false, err
	}
	if _, ok := all[server]; !ok {
		return false, nil
	}
	delete(all, server)
	text, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return false, err
	}
	return true, WritePrivate(trustFile(dir), append(text, '\n'))
}

// PrivateDir makes dir (and its parents) and leaves it readable by the user only, also when it was there before.
// On Windows the folder's permissions come from the user's profile (ConfigDir refuses a folder elsewhere there).
func PrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Chmod(dir, 0o700)
}

// ErrTrustChanged means a relay no longer says what was trusted at the first sign-in there.
var ErrTrustChanged = errors.New("this server's sign-in settings changed since you first signed in to it")

// CheckTrust says whether settings are what was trusted for the relay named server: nil when they are,
// ErrSignedOut when nothing was trusted yet (nobody signed in here), ErrTrustChanged (with what changed) otherwise.
// Where there is a relays file, it is checked first (CheckRelays).
func CheckTrust(dir, server string, settings Settings) error {
	if _, err := CheckRelays(dir, server, settings); err != nil {
		return err
	}
	trusted, err := LoadTrust(dir, server)
	if err != nil {
		return err
	}
	if trusted == nil {
		return ErrSignedOut
	}
	if savedEarlier(*trusted, TrustOf(settings)) {
		return fmt.Errorf("%w: what you trusted about it was saved by an earlier version of shellsetu, which did not keep the scopes. Nothing was sent to it. Run `shellsetu logout --forget-server` and sign in again", ErrTrustChanged)
	}
	if change := trusted.Change(TrustOf(settings)); change != "" {
		return fmt.Errorf("%w: %s. Nothing was sent to it. If the change is expected, run `shellsetu logout --forget-server` and sign in again", ErrTrustChanged, change)
	}
	return nil
}

// savedEarlier: trusted was saved by a version that kept no scopes, and differs from now in nothing else.
func savedEarlier(trusted, now Trust) bool {
	if trusted.Scopes != "" {
		return false
	}
	trusted.Scopes = now.Scopes
	return trusted.Change(now) == ""
}

// AgentKey is what the agent app's sign-in at the relay named server is kept and trusted under, beside the person's
// own (server itself). A server's name never holds "#" (relayclient.ParseServer refuses a fragment).
func AgentKey(server string) string { return server + "#agent" }

// ErrAgentSignedOut means the relay has an agent app and nobody signed in with it here.
var ErrAgentSignedOut = errors.New("this server has an agent app, and agents sign in with it: run `shellsetu login --agent` first")

// TrustOf is what is trusted about a relay's command-line sign-in settings.
func TrustOf(settings Settings) Trust {
	return Trust{Issuer: settings.Issuer, ClientID: settings.ClientID, Resource: settings.Resource, Scopes: settings.Scopes}
}
