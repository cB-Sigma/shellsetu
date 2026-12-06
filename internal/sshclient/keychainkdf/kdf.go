// Package keychainkdf derives the key that opens a browser keychain from its passphrase: Argon2id (RFC 9106) with
// one lane. The page calls it through the SSH client's WebAssembly (webssh.argon2id, cmd/sshwasm), so the browser
// needs no cryptography library of its own and the Content-Security-Policy stays as it is.
//
// The parameters come from what the browser stored, which anyone with access to the browser profile can change: they
// are bounded here (and again in the page) so a tampered header can neither freeze the page with an enormous memory
// or pass count nor weaken the derivation below what the page writes.
package keychainkdf

import (
	"errors"

	"golang.org/x/crypto/argon2"
)

// The bounds of the parameters, and the size of what is derived. 19 MiB and 2 passes is OWASP's lowest Argon2id
// setting; 128 MiB and 6 passes are twice what the page writes (64 MiB, 3 passes): a tampered header can make an
// unlock take about four times as long as usual, not minutes.
const (
	MinMemoryKiB = 19 * 1024
	MaxMemoryKiB = 128 * 1024
	MinPasses    = 2
	MaxPasses    = 6
	SaltLen      = 16
	KeyLen       = 32
	// MaxPassphrase bounds the passphrase in bytes; the page allows fewer characters.
	MaxPassphrase = 4096
)

// ErrParameters is returned for parameters, a salt or a passphrase outside the bounds; nothing is derived then.
var ErrParameters = errors.New("keychain key derivation parameters are out of bounds")

// Params are Argon2id's cost parameters; the lane count is always 1.
type Params struct {
	MemoryKiB uint32
	Passes    uint32
}

// Valid reports whether the parameters are within the bounds.
func (p Params) Valid() bool {
	return p.MemoryKiB >= MinMemoryKiB && p.MemoryKiB <= MaxMemoryKiB && p.Passes >= MinPasses && p.Passes <= MaxPasses
}

// Derive returns the 32-byte key for passphrase and salt, or ErrParameters.
func Derive(passphrase, salt []byte, params Params) ([]byte, error) {
	if !params.Valid() || len(salt) != SaltLen || len(passphrase) == 0 || len(passphrase) > MaxPassphrase {
		return nil, ErrParameters
	}
	return derive(passphrase, salt, params, KeyLen), nil
}

func derive(passphrase, salt []byte, params Params, length uint32) []byte {
	return argon2.IDKey(passphrase, salt, params.Passes, params.MemoryKiB, 1, length)
}
