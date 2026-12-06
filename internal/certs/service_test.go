package certs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	newline         = "\n"
	reachableLine   = `level=INFO msg="certificate issuer reachable"`
	unreachableLine = `level=WARN msg="certificate issuer unreachable"`
)

// lockedBuffer collects log lines written from several goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newLogs() (*slog.Logger, *lockedBuffer) {
	logs := &lockedBuffer{}
	return slog.New(slog.NewTextHandler(logs, nil)), logs
}

func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// fakeVault starts the Vault stand-in and returns it with its address.
func fakeVault(t *testing.T) (*devauth.Vault, string) {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	vault := &devauth.Vault{Issuer: issuer, Audience: issuer.ClientID, Mount: "jwt", Role: "ssh-administrator", SignPath: "ssh/sign/user", CA: testSigner(t), Principal: "root"}
	server := httptest.NewServer(vault.Handler())
	t.Cleanup(server.Close)
	return vault, server.URL
}

// vaultAt is the Vault issuer at addr. Its requests go straight to the address, whatever proxy the environment
// names, so that a test sees what a relay without a proxy would.
func vaultAt(addr string, logger *slog.Logger) *Vault {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return NewVault(VaultOptions{Addr: addr, JWTMount: "jwt", JWTRole: "ssh-administrator", SignPath: "ssh/sign/user", Logger: logger, Transport: transport})
}

// checkLogs checks the service once and returns what it logged.
func checkLogs(t *testing.T, issuer Issuer) (string, *Service) {
	t.Helper()
	logger, logs := newLogs()
	service := NewService(issuer, logger)
	service.CheckNow(context.Background())
	return logs.String(), service
}

func TestTheStartupCheckSaysWhetherVaultCanBeReached(t *testing.T) {
	vault, addr := fakeVault(t)
	untrusted := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(untrusted.Close)
	cases := []struct {
		name, addr, want, signing string
	}{
		{name: "reachable", addr: addr, want: reachableLine + " issuer=vault addr=" + addr + newline, signing: SigningRelay},
		{name: "connection refused", addr: "http://127.0.0.1:1", want: unreachableLine + ` issuer=vault addr=http://127.0.0.1:1 cause="connection refused: nothing listens at the issuer's address" pages_sign=browser`, signing: SigningBrowser},
		{name: "TLS not trusted", addr: untrusted.URL, want: `cause="` + MessageUntrusted + `"`, signing: SigningBrowser},
		{name: "DNS", addr: "https://vault.invalid", want: `cause="the issuer's host name does not resolve (DNS): vault.invalid"`, signing: SigningBrowser},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logged, service := checkLogs(t, vaultAt(c.addr, nil))
			if !strings.Contains(logged, c.want) || strings.Count(logged, newline) != 1 {
				t.Errorf("logged %q, want one line with %q", logged, c.want)
			}
			if service.Signing() != c.signing {
				t.Errorf("signing = %s, want %s", service.Signing(), c.signing)
			}
		})
	}
	// A sealed Vault answers, with a status that says it cannot sign.
	vault.SetDown(true)
	if logged, _ := checkLogs(t, vaultAt(addr, nil)); !strings.Contains(logged, `cause="the issuer answered HTTP status 503"`) {
		t.Errorf("sealed: %s", logged)
	}
}

func TestTheCheckLogsOnlyAChange(t *testing.T) {
	vault, addr := fakeVault(t)
	logger, logs := newLogs()
	service := NewService(vaultAt(addr, nil), logger)
	if service.Signing() != SigningBrowser {
		t.Errorf("before any check the page signs by itself; signing = %s", service.Signing())
	}
	ctx := context.Background()
	service.CheckNow(ctx)
	service.CheckNow(ctx)
	vault.SetDown(true)
	service.CheckNow(ctx)
	service.CheckNow(ctx)
	vault.SetDown(false)
	service.CheckNow(ctx)
	lines := strings.Split(strings.TrimSpace(logs.String()), newline)
	if len(lines) != 3 || !strings.Contains(lines[0], reachableLine) || !strings.Contains(lines[1], unreachableLine) || !strings.Contains(lines[2], reachableLine) {
		t.Errorf("logged:\n%s", logs)
	}
}

// stepAt starts the step-ca stand-in and returns an issuer for it, pinned to fingerprint.
func stepAt(t *testing.T, fingerprint func(*devauth.StepCA) string) *StepCA {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	fake, err := devauth.NewStepCA(issuer, issuer.ClientID, testSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	server := fake.Start()
	t.Cleanup(server.Close)
	return NewStepCA(StepCAOptions{URL: server.URL, Provisioner: "test", RootFingerprint: fingerprint(fake)})
}

func TestTheStartupCheckPinsStepCAsRoot(t *testing.T) {
	pinned := stepAt(t, (*devauth.StepCA).RootFingerprint)
	logged, service := checkLogs(t, pinned)
	if !strings.Contains(logged, reachableLine+" issuer=step-ca addr=https://127.0.0.1:") || service.Signing() != SigningRelay {
		t.Errorf("logged %q, signing %s", logged, service.Signing())
	}

	wrong := stepAt(t, func(*devauth.StepCA) string { return strings.Repeat("0", 64) })
	logged, service = checkLogs(t, wrong)
	if !strings.Contains(logged, unreachableLine) || !strings.Contains(logged, "STEP_CA_ROOT_FINGERPRINT") || strings.Contains(logged, "pages_sign") {
		t.Errorf("logged %q", logged)
	}
	// step-ca has no browser path: the page still asks the relay, and is told why it gets nothing.
	if service.Signing() != SigningRelay {
		t.Errorf("signing = %s", service.Signing())
	}
}

func TestDescribeNamesTimeoutsAndStatuses(t *testing.T) {
	if text := Describe(context.DeadlineExceeded); !strings.HasPrefix(text, "timeout") {
		t.Errorf("deadline: %s", text)
	}
	if text := Describe(unavailable(&StatusError{Status: 502})); text != "the issuer answered HTTP status 502" {
		t.Errorf("status: %s", text)
	}
}
