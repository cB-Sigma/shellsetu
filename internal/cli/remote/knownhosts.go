package remote

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/signin"
	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// KnownHost is a host key that was trusted, in the page's own form (web/src/ssh/knownHosts.ts): when the server
// presented a host certificate, the CA is what is trusted, so a re-issued host certificate still matches.
type KnownHost struct {
	Type          string `json:"type"`
	Fingerprint   string `json:"fingerprint"`
	PublicKey     string `json:"publicKey"`
	CAFingerprint string `json:"caFingerprint,omitempty"`
	// AddedAt is in epoch milliseconds, as the page keeps it.
	AddedAt int64 `json:"addedAt"`
}

// Verdict is what the known hosts say about a key a server presented.
type Verdict string

// The verdicts: the key is the one trusted, nothing is known of the server, or it presents another key.
const (
	VerdictTrusted Verdict = "trusted"
	VerdictNew     Verdict = "new"
	VerdictChanged Verdict = "changed"
)

// KnownHosts are the host keys trusted for the servers of one relay, by server name as the page keeps them, in a
// file of their own under the configuration directory (host keys are public; the file is not secret).
type KnownHosts struct {
	path string
	mu   sync.Mutex
	// memory holds them instead of a file (path empty): NewMemoryKnownHosts.
	memory map[string]KnownHost
}

// NewMemoryKnownHosts are known hosts kept in this process's memory only, starting from seed (nil: none): what the
// remote MCP service trusts, which writes nothing.
func NewMemoryKnownHosts(seed map[string]KnownHost) *KnownHosts {
	memory := map[string]KnownHost{}
	for name, known := range seed {
		memory[name] = known
	}
	return &KnownHosts{memory: memory}
}

// ReadKnownHostsFile reads a known hosts file in this client's own form (one relay's file under the configuration
// directory's known_hosts), for NewMemoryKnownHosts; it is never written.
func ReadKnownHostsFile(path string) (map[string]KnownHost, error) {
	return (&KnownHosts{path: path}).read()
}

// NewKnownHosts is the known hosts of the relay named server, kept under dir.
func NewKnownHosts(dir, server string) *KnownHosts {
	sum := sha256.Sum256([]byte(server))
	return &KnownHosts{path: filepath.Join(dir, "known_hosts", hex.EncodeToString(sum[:8])+".json")}
}

// Path is the file.
func (k *KnownHosts) Path() string { return k.path }

func (k *KnownHosts) read() (map[string]KnownHost, error) {
	if k.memory != nil {
		all := make(map[string]KnownHost, len(k.memory))
		for name, known := range k.memory {
			all[name] = known
		}
		return all, nil
	}
	text, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]KnownHost{}, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[string]KnownHost{}
	if json.Unmarshal(text, &all) != nil {
		return nil, errors.New("the known hosts file " + k.path + " is damaged; remove it to start again")
	}
	return all, nil
}

func (k *KnownHosts) write(all map[string]KnownHost) error {
	if k.memory != nil {
		k.memory = all
		return nil
	}
	text, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	// In one step (a new file renamed over the old): a shellsetu ssh and an MCP server writing at once leave one whole
	// file or the other, never a mix.
	return signin.WritePrivate(k.path, append(text, '\n'))
}

// Check compares what the server called name presented with what is trusted for it.
func (k *KnownHosts) Check(name string, key sshclient.HostKey) (Verdict, *KnownHost, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	all, err := k.read()
	if err != nil {
		return "", nil, err
	}
	known, ok := all[name]
	switch {
	case !ok:
		return VerdictNew, nil, nil
	case matches(known, key):
		return VerdictTrusted, &known, nil
	}
	return VerdictChanged, &known, nil
}

// matches is the page's rule: a host certificate matches by its CA, a plain key by its fingerprint, and a host that
// changed between the two has changed.
func matches(known KnownHost, key sshclient.HostKey) bool {
	if known.CAFingerprint != "" && key.IsCertificate && key.CAFingerprint != "" {
		return known.CAFingerprint == key.CAFingerprint
	}
	if (known.CAFingerprint != "") != key.IsCertificate {
		return false
	}
	return known.Fingerprint == key.Fingerprint
}

// Trust remembers key for the server called name, replacing what was there.
func (k *KnownHosts) Trust(name string, key sshclient.HostKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	all, err := k.read()
	if err != nil {
		return err
	}
	entry := KnownHost{Type: key.Type, Fingerprint: key.Fingerprint, PublicKey: key.PublicKey, AddedAt: time.Now().UnixMilli()}
	if key.IsCertificate {
		entry.CAFingerprint = key.CAFingerprint
	}
	all[name] = entry
	return k.write(all)
}

// Forget removes the server called name and reports whether it was there.
func (k *KnownHosts) Forget(name string) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	all, err := k.read()
	if err != nil {
		return false, err
	}
	if _, ok := all[name]; !ok {
		return false, nil
	}
	delete(all, name)
	return true, k.write(all)
}
