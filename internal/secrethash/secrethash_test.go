package secrethash

import (
	"strings"
	"testing"
)

func TestAHashMatchesOnlyItsSecret(t *testing.T) {
	secret := strings.Repeat("s", MinSecretLength)
	phc, err := Hash(secret)
	if err != nil {
		t.Fatal(err)
	}
	h, err := Parse(phc)
	if err != nil || !h.Matches(secret) || h.Matches(secret+"x") || h.Matches("") {
		t.Fatalf("%v", err)
	}
	if other, _ := Hash(secret); other == phc {
		t.Error("two hashes of one secret share a salt")
	}
	if _, err := Hash(strings.Repeat("s", MinSecretLength-1)); err == nil {
		t.Error("a short secret was hashed")
	}
}

func TestOnlyArgon2idWithinTheBoundsIsRead(t *testing.T) {
	good, _ := Hash(strings.Repeat("s", MinSecretLength))
	for name, phc := range map[string]string{
		"argon2i":         strings.Replace(good, "argon2id", "argon2i", 1),
		"bcrypt":          "$2y$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
		"cheap memory":    strings.Replace(good, "m=19456", "m=1024", 1),
		"one pass":        strings.Replace(good, "t=2", "t=1", 1),
		"padded":          strings.Replace(good, "m=19456", "m=019456", 1),
		"no hash":         good[:strings.LastIndex(good, "$")],
		"another version": strings.Replace(good, "v=19", "v=16", 1),
		"empty":           "",
		"over 64 MiB":     strings.Replace(good, "m=19456", "m=65537", 1),
		"five passes":     strings.Replace(good, "t=2", "t=5", 1),
		"five lanes":      strings.Replace(good, "p=1", "p=5", 1),
	} {
		if _, err := Parse(phc); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

func TestTheCostliestAcceptedHashIsRead(t *testing.T) {
	good, _ := Hash(strings.Repeat("s", MinSecretLength))
	costly := strings.Replace(strings.Replace(strings.Replace(good, "m=19456", "m=65536", 1), "t=2", "t=4", 1), "p=1", "p=4", 1)
	h, err := Parse(costly)
	if err != nil {
		t.Fatal(err)
	}
	placeholder := Placeholder(nil, h)
	if placeholder.memory != 65536 || placeholder.time != 4 || placeholder.threads != 4 || placeholder.Matches(strings.Repeat("s", MinSecretLength)) {
		t.Errorf("%+v", placeholder)
	}
	if plain := Placeholder(); plain.memory != DefaultMemory || plain.time != DefaultTime || plain.threads != DefaultThreads {
		t.Errorf("without hashes: %+v", plain)
	}
}
