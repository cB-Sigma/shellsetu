package keychainkdf

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

// TestArgon2idVectors: the derivation is Argon2id version 0x13 with one lane, checked against the reference
// implementation's vectors for password "password" and salt "somesalt" (the same ones golang.org/x/crypto checks).
// RFC 9106's own vector uses a secret and associated data, which this derivation does not take.
func TestArgon2idVectors(t *testing.T) {
	vectors := []struct {
		passes, memory uint32
		hash           string
	}{
		{1, 64, "655ad15eac652dc59f7170a7332bf49b8469be1fdb9c28bb"},
		{2, 64, "068d62b26455936aa6ebe60060b0a65870dbfa3ddf8d41f7"},
	}
	for _, v := range vectors {
		want, _ := hex.DecodeString(v.hash)
		got := derive([]byte("password"), []byte("somesalt"), Params{MemoryKiB: v.memory, Passes: v.passes}, uint32(len(want)))
		if !bytes.Equal(got, want) {
			t.Errorf("t=%d m=%d: %x, want %s", v.passes, v.memory, got, v.hash)
		}
	}
}

func TestDeriveBounds(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, SaltLen)
	good := Params{MemoryKiB: MinMemoryKiB, Passes: MinPasses}
	bad := []struct {
		name       string
		passphrase []byte
		salt       []byte
		params     Params
	}{
		{"memory too small", []byte("x"), salt, Params{MemoryKiB: MinMemoryKiB - 1, Passes: 3}},
		{"memory too large", []byte("x"), salt, Params{MemoryKiB: MaxMemoryKiB + 1, Passes: 3}},
		{"too few passes", []byte("x"), salt, Params{MemoryKiB: MinMemoryKiB, Passes: MinPasses - 1}},
		{"too many passes", []byte("x"), salt, Params{MemoryKiB: MinMemoryKiB, Passes: MaxPasses + 1}},
		{"short salt", []byte("x"), salt[:8], good},
		{"empty passphrase", nil, salt, good},
		{"enormous passphrase", bytes.Repeat([]byte("x"), MaxPassphrase+1), salt, good},
	}
	for _, tc := range bad {
		if key, err := Derive(tc.passphrase, tc.salt, tc.params); !errors.Is(err, ErrParameters) || key != nil {
			t.Errorf("%s: %x, %v; want ErrParameters", tc.name, key, err)
		}
	}
	first, err := Derive([]byte("correct horse"), salt, good)
	if err != nil || len(first) != KeyLen {
		t.Fatalf("%x, %v", first, err)
	}
	again, _ := Derive([]byte("correct horse"), salt, good)
	other, _ := Derive([]byte("correct horsf"), salt, good)
	if !bytes.Equal(first, again) || bytes.Equal(first, other) {
		t.Error("the derivation is not a function of the passphrase")
	}
}

// TestPageParametersTime: what the page writes (64 MiB, 3 passes) natively; the browser's WebAssembly is slower.
func TestPageParametersTime(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	started := time.Now()
	if _, err := Derive([]byte("correct horse battery"), bytes.Repeat([]byte{1}, SaltLen), Params{MemoryKiB: 64 * 1024, Passes: 3}); err != nil {
		t.Fatal(err)
	}
	t.Logf("64 MiB, 3 passes: %s", time.Since(started))
}
