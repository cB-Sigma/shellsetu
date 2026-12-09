// Package secrethash keeps a client secret as an Argon2id hash in the PHC string format
// ($argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<hash>, unpadded standard base64), as `shellsetu hash-secret`
// writes it and IDJAG_CONFIG holds it, and checks a secret against one in constant time. The secret itself is never
// kept.
package secrethash

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// The parameters Hash uses (OWASP's minimum for Argon2id), and the bounds Parse accepts: below them a hash is too
// cheap to guess against, above them one check would cost the relay too much (at most 64 MiB, four passes and four
// lanes: a request names a client, and any client's check runs for anyone who asks).
const (
	DefaultMemory  = 19456
	DefaultTime    = 2
	DefaultThreads = 1
	minMemory      = 19456
	maxMemory      = 64 << 10
	minTime        = 2
	maxTime        = 4
	maxThreads     = 4
	saltBytes      = 16
	keyBytes       = 32
	// MinSecretLength is the shortest secret Hash takes.
	MinSecretLength = 32
)

// prefix starts every hash this package reads.
const prefix = "$argon2id$v=19$"

// ErrNotArgon2id: the text is not an Argon2id PHC string within the bounds.
var ErrNotArgon2id = errors.New("not an Argon2id hash in the PHC format ($argon2id$v=19$m=…,t=…,p=…$salt$hash) within the accepted parameters")

// Hash is the PHC string of secret, with a fresh salt; a secret shorter than MinSecretLength is refused.
func Hash(secret string) (string, error) {
	if len(secret) < MinSecretLength {
		return "", fmt.Errorf("the secret is %d characters: at least %d", len(secret), MinSecretLength)
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(secret), salt, DefaultTime, DefaultMemory, DefaultThreads, keyBytes)
	return fmt.Sprintf("%sm=%d,t=%d,p=%d$%s$%s", prefix, DefaultMemory, DefaultTime, DefaultThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(sum)), nil
}

// Hashed is a parsed PHC string.
type Hashed struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	sum     []byte
}

// Parse reads a PHC string, within the accepted parameters.
func Parse(phc string) (*Hashed, error) {
	rest, ok := strings.CutPrefix(phc, prefix)
	parts := strings.Split(rest, "$")
	if !ok || len(parts) != 3 {
		return nil, ErrNotArgon2id
	}
	var h Hashed
	var threads uint32
	if n, err := fmt.Sscanf(parts[0], "m=%d,t=%d,p=%d", &h.memory, &h.time, &threads); err != nil || n != 3 ||
		fmt.Sprintf("m=%d,t=%d,p=%d", h.memory, h.time, threads) != parts[0] {
		return nil, ErrNotArgon2id
	}
	salt, errSalt := base64.RawStdEncoding.DecodeString(parts[1])
	sum, errSum := base64.RawStdEncoding.DecodeString(parts[2])
	if errSalt != nil || errSum != nil || !h.within(threads, len(salt), len(sum)) {
		return nil, ErrNotArgon2id
	}
	h.threads, h.salt, h.sum = uint8(threads), salt, sum
	return &h, nil
}

// within: the parameters are in the accepted bounds.
func (h *Hashed) within(threads uint32, salt, sum int) bool {
	return h.memory >= minMemory && h.memory <= maxMemory && h.time >= minTime && h.time <= maxTime && threads >= 1 &&
		threads <= maxThreads && salt >= saltBytes && sum >= keyBytes && sum <= 64
}

// Matches reports, in constant time over the hash, whether secret is the one hashed.
func (h *Hashed) Matches(secret string) bool {
	sum := argon2.IDKey([]byte(secret), h.salt, h.time, h.memory, h.threads, uint32(len(h.sum)))
	return subtle.ConstantTimeCompare(sum, h.sum) == 1
}

// Placeholder is a hash that no secret matches, as costly to check as the costliest of hashes (Hash's parameters at
// least): what an unknown client's secret is checked against, so that the time taken does not tell which clients
// exist.
func Placeholder(hashes ...*Hashed) *Hashed {
	h := &Hashed{memory: DefaultMemory, time: DefaultTime, threads: DefaultThreads, salt: make([]byte, saltBytes), sum: make([]byte, keyBytes)}
	for _, other := range hashes {
		if other == nil {
			continue
		}
		h.memory, h.time, h.threads = max(h.memory, other.memory), max(h.time, other.time), max(h.threads, other.threads)
	}
	// A random sum: no secret's hash is it, short of breaking Argon2id.
	_, _ = rand.Read(h.salt)
	_, _ = rand.Read(h.sum)
	return h
}
