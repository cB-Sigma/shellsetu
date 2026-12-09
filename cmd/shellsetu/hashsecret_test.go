package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/secrethash"
)

func hashSecretOf(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	before := secretInput
	t.Cleanup(func() { secretInput = before })
	secretInput = strings.NewReader(input)
	var out, errOut bytes.Buffer
	err := run(context.Background(), append([]string{"hash-secret"}, args...), &out, &errOut)
	return out.String(), err
}

func TestHashSecretHashesWhatStandardInputSays(t *testing.T) {
	const secret = "a-client-secret-that-is-long-enough-1"
	out, err := hashSecretOf(t, secret+"\n")
	if err != nil {
		t.Fatal(err)
	}
	hashed, err := secrethash.Parse(strings.TrimSpace(out))
	if err != nil || !hashed.Matches(secret) || hashed.Matches(secret+"\n") || strings.Contains(out, secret) {
		t.Errorf("%q: %v", out, err)
	}
}

func TestHashSecretRefusesShortSecretsAndArguments(t *testing.T) {
	if out, err := hashSecretOf(t, "too-short\n"); err == nil || out != "" {
		t.Errorf("a short secret: %q %v", out, err)
	}
	if out, err := hashSecretOf(t, "", "a-client-secret-that-is-long-enough-1"); err == nil || out != "" {
		t.Errorf("a secret as an argument: %q %v", out, err)
	}
}
