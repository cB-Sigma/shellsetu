package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

// secretInput is where hash-secret reads the secret: standard input (tests replace it).
var secretInput io.Reader = os.Stdin

// secretReadLimit bounds what hash-secret reads: far more than any client secret.
const secretReadLimit = 4 << 10

// runHashSecret prints the Argon2id hash (PHC string) of the client secret read from standard input, for
// IDJAG_CONFIG's client_secret_basic clients: never from an argument, which the shell's history and the process list
// would keep. One trailing line break is not part of the secret. A secret shorter than 32 characters is refused.
func runHashSecret(_ context.Context, args []string, out, errOut io.Writer) error {
	flags := newFlags("hash-secret", "< secret", errOut)
	if err := parse(flags, args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(errOut, "shellsetu hash-secret: the secret is read from standard input, never from an argument")
		return errUsage
	}
	raw, err := io.ReadAll(io.LimitReader(secretInput, secretReadLimit+1))
	if err != nil {
		return fmt.Errorf("the secret cannot be read: %w", err)
	}
	if len(raw) > secretReadLimit {
		return errors.New("the secret is longer than any client secret should be")
	}
	secret := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	hashed, err := secrethash.Hash(secret)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, hashed)
	return err
}
