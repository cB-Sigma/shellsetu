package remote

import (
	"errors"
	"fmt"
	"os"

	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// LoadIdentity reads the person's own private key from path and, when there is one next to it, its certificate
// (<path>-cert.pub, where ssh-keygen writes it). An encrypted key asks passphrase for its passphrase. The key stays
// in this process's memory; nothing is written.
func LoadIdentity(path string, passphrase func() (string, error)) (*sshclient.Identity, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the key %s cannot be read: %w", path, err)
	}
	identity := &sshclient.Identity{PrivateKey: string(key)}
	certificate, err := os.ReadFile(path + "-cert.pub")
	switch {
	case err == nil:
		identity.Certificate = string(certificate)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("the certificate %s-cert.pub cannot be read: %w", path, err)
	}
	_, _, failure := sshclient.ParseIdentity(*identity)
	if failure != nil && failure.Code == sshclient.CodePassphraseRequired && passphrase != nil {
		if identity.Passphrase, err = passphrase(); err != nil {
			return nil, err
		}
		_, _, failure = sshclient.ParseIdentity(*identity)
	}
	if failure != nil {
		return nil, fmt.Errorf("the key %s cannot be used: %s", path, failure.Message)
	}
	return identity, nil
}
