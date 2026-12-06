package signin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/zalando/go-keyring"
)

// Store keeps sessions, one per relay: in the OS keychain where there is one (macOS Keychain, Windows Credential
// Manager, the Secret Service on Linux), otherwise in a file under Dir that only the user may read (0600, in a 0700
// directory). The keychain's entries are bounded in size (about 2.5 KB on Windows, 3 KB on macOS) and tokens are
// larger, so a session is kept there in parts.
type Store struct {
	// Dir is the user's configuration directory for shellsetu (ConfigDir).
	Dir string
	// FileOnly keeps sessions in the file even where there is a keychain (SHELLSETU_TOKEN_STORE=file).
	FileOnly bool
}

// keyringService is the service name of the keychain entries.
const keyringService = "shellsetu"

// partSize is the most of a session kept in one keychain entry; maxParts bounds how many are read.
const (
	partSize = 1800
	maxParts = 64
)

// WhereKeychain and WhereFile are what Save reports.
const (
	WhereKeychain = "the system keychain"
	whereFilePre  = "the file "
)

// ConfigDir is where shellsetu keeps its settings and, without a keychain, its sign-ins: SHELLSETU_CONFIG_DIR, or the
// shellsetu folder in the user's configuration directory (~/.config, ~/Library/Application Support, %AppData%).
//
// The directory is made readable by the user only (0700), also when it was there already. On Windows a folder of one's
// own choosing is refused: there, only the profile's own folder is known to be the user's alone (it would need an
// access control list shellsetu does not set).
func ConfigDir() (string, error) {
	dir := os.Getenv("SHELLSETU_CONFIG_DIR")
	if dir != "" && runtime.GOOS == "windows" {
		return "", errors.New("SHELLSETU_CONFIG_DIR is not supported on Windows: shellsetu keeps its files in your profile's folder, which only you can read")
	}
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("no configuration directory for shellsetu: %w", err)
		}
		dir = filepath.Join(base, "shellsetu")
	}
	if err := PrivateDir(dir); err != nil {
		return "", fmt.Errorf("the configuration directory %s cannot be made private: %w", dir, err)
	}
	return dir, nil
}

// NewStore is the store in dir, honouring SHELLSETU_TOKEN_STORE=file.
func NewStore(dir string) Store {
	return Store{Dir: dir, FileOnly: os.Getenv("SHELLSETU_TOKEN_STORE") == "file"}
}

// file is where the session of server is kept when it is kept in a file.
func (s Store) file(server string) string {
	sum := sha256.Sum256([]byte(server))
	return filepath.Join(s.Dir, "sessions", hex.EncodeToString(sum[:8])+".json")
}

// Load returns the session kept for server; nil and no error when there is none.
func (s Store) Load(server string) (*Session, error) {
	if !s.FileOnly {
		if text, err := keyringGet(server); err == nil {
			return decodeSession(text, server)
		}
	}
	text, err := os.ReadFile(s.file(server))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the saved sign-in could not be read: %w", err)
	}
	return decodeSession(string(text), server)
}

func decodeSession(text, server string) (*Session, error) {
	var session Session
	if json.Unmarshal([]byte(text), &session) != nil || session.Server != server {
		return nil, errors.New("the saved sign-in is damaged; run `shellsetu logout` and `shellsetu login`")
	}
	return &session, nil
}

// Save keeps session, in the keychain when that works and in the file otherwise, and says where.
func (s Store) Save(session *Session) (string, error) {
	encoded, err := json.Marshal(session)
	if err != nil {
		return "", err
	}
	if !s.FileOnly {
		if keyringSet(session.Server, string(encoded)) == nil {
			// A copy from before a keychain was there is not left behind.
			_ = os.Remove(s.file(session.Server))
			return WhereKeychain, nil
		}
	}
	if err := WritePrivate(s.file(session.Server), encoded); err != nil {
		return "", fmt.Errorf("the sign-in could not be saved: %w", err)
	}
	return whereFilePre + s.file(session.Server), nil
}

// Delete forgets the session of server, wherever it is kept, the keychain included even with FileOnly (a session
// kept there before is not left behind). It reports whether there was one.
func (s Store) Delete(server string) (bool, error) {
	removed := keyringDelete(server)
	err := os.Remove(s.file(server))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return removed, nil
	}
	return removed, fmt.Errorf("the saved sign-in could not be removed: %w", err)
}

// WritePrivate writes data to name readable by the user only, replacing it in one step.
func WritePrivate(name string, data []byte) error {
	if err := PrivateDir(filepath.Dir(name)); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(name), ".session-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), name)
}

// The keychain keeps a session as entries "<server>" (the number of parts) and "<server>#<n>" (the parts).
func partName(server string, n int) string { return server + "#" + strconv.Itoa(n) }

func keyringSet(server, text string) error {
	keyringDelete(server)
	var parts []string
	for len(text) > 0 {
		n := min(len(text), partSize)
		parts = append(parts, text[:n])
		text = text[n:]
	}
	for i, part := range parts {
		if err := keyring.Set(keyringService, partName(server, i), part); err != nil {
			keyringDelete(server)
			return err
		}
	}
	return keyring.Set(keyringService, server, strconv.Itoa(len(parts)))
}

func keyringGet(server string) (string, error) {
	count, err := keyring.Get(keyringService, server)
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 1 || n > maxParts {
		return "", errors.New("the keychain entry is damaged")
	}
	var text strings.Builder
	for i := range n {
		part, err := keyring.Get(keyringService, partName(server, i))
		if err != nil {
			return "", err
		}
		text.WriteString(part)
	}
	return text.String(), nil
}

// keyringDelete removes every entry of server and reports whether there was one.
func keyringDelete(server string) bool {
	count, err := keyring.Get(keyringService, server)
	if err != nil {
		return false
	}
	n, _ := strconv.Atoi(count)
	for i := range min(max(n, 0), maxParts) {
		_ = keyring.Delete(keyringService, partName(server, i))
	}
	_ = keyring.Delete(keyringService, server)
	return true
}
