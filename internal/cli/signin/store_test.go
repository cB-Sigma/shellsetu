package signin

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

// testSession is a session with tokens of the sizes Entra issues (well beyond one keychain entry).
func testSession() *Session {
	return &Session{
		Server: testServer, Issuer: "https://issuer.example", ClientID: "client", TokenUse: UseIDToken, UserClaim: userClaim,
		User: "ada@example.test", IDToken: strings.Repeat("i", 2500), RefreshToken: strings.Repeat("r", 1800),
		Expiry: time.Now().Add(time.Hour).Round(time.Second),
	}
}

func TestTheKeychainKeepsASessionInParts(t *testing.T) {
	keyring.MockInit()
	store := Store{Dir: t.TempDir()}
	where, err := store.Save(testSession())
	if err != nil || where != WhereKeychain {
		t.Fatalf("saved in %q: %v", where, err)
	}
	if _, err := os.Stat(store.file(testServer)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file was written beside the keychain: %v", err)
	}
	if count, _ := keyring.Get(keyringService, testServer); count != "3" {
		t.Errorf("parts: %q", count)
	}
	loaded, err := store.Load(testServer)
	if err != nil || loaded.IDToken != testSession().IDToken || loaded.RefreshToken != testSession().RefreshToken || loaded.User != "ada@example.test" {
		t.Fatalf("loaded %v", err)
	}
	if removed, err := store.Delete(testServer); !removed || err != nil {
		t.Errorf("delete: %t %v", removed, err)
	}
	if _, err := keyring.Get(keyringService, partName(testServer, 0)); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("a part is left in the keychain: %v", err)
	}
	if loaded, err := store.Load(testServer); loaded != nil || err != nil {
		t.Errorf("after delete: %v %v", loaded, err)
	}
}

// Where there is no keychain (no Secret Service on a server, say), the session goes to a file only the user can read.
func TestWithoutAKeychainTheSessionGoesToAPrivateFile(t *testing.T) {
	keyring.MockInitWithError(errors.New("no keychain on this machine"))
	store := Store{Dir: t.TempDir()}
	where, err := store.Save(testSession())
	if err != nil || where != whereFilePre+store.file(testServer) {
		t.Fatalf("saved in %q: %v", where, err)
	}
	info, err := os.Stat(store.file(testServer))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	loaded, err := store.Load(testServer)
	if err != nil || loaded.IDToken != testSession().IDToken {
		t.Fatalf("loaded: %v", err)
	}
	if removed, err := store.Delete(testServer); !removed || err != nil {
		t.Errorf("delete: %t %v", removed, err)
	}
	if removed, _ := store.Delete(testServer); removed {
		t.Error("deleted twice")
	}
}

func TestFileOnlyNeverTouchesTheKeychain(t *testing.T) {
	keyring.MockInit()
	store := Store{Dir: t.TempDir(), FileOnly: true}
	if where, err := store.Save(testSession()); err != nil || !strings.HasPrefix(where, whereFilePre) {
		t.Fatalf("saved in %q: %v", where, err)
	}
	if _, err := keyring.Get(keyringService, testServer); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("the keychain was written: %v", err)
	}
}

func TestADamagedOrForeignSessionIsRefused(t *testing.T) {
	keyring.MockInitWithError(errors.New("none"))
	store := Store{Dir: t.TempDir()}
	session := testSession()
	if _, err := store.Save(session); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.file(testServer), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(testServer); err == nil {
		t.Error("a damaged file was read")
	}
	session.Server = "https://other.example"
	text := `{"server":"https://other.example"}`
	if err := os.WriteFile(store.file(testServer), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(testServer); err == nil {
		t.Error("another server's session was taken")
	}
}
