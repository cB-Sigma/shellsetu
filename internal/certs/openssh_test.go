package certs_test

// TestRealOpenSSH checks certificates from the local CA against OpenSSH itself, not x/crypto's CertChecker: ssh-keygen
// must read them, and an unprivileged sshd that trusts the CAs must let the person in with each one for their
// principal and refuse a certificate for another. It needs sshd and ssh-keygen, and is skipped where they are not
// installed; `make test-openssh` runs it in a container that has them.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/certs/kms"
)

// opensshCA is one CA under test: its name, and the local CA that signs with it.
type opensshCA struct {
	name   string
	public ssh.PublicKey
	local  *certs.Local
}

// memoryKMS is a key service that holds its key in memory, so that the cloud-key path (kms.CryptoSigner, with its
// verification) is what signs.
type memoryKMS struct {
	private crypto.Signer
	scheme  kms.Scheme
}

func (m memoryKMS) Name() string      { return "memory" }
func (m memoryKMS) Reference() string { return "openssh-test" }
func (m memoryKMS) PublicKey(context.Context) (kms.Key, error) {
	return kms.Key{Public: m.private.Public(), Scheme: m.scheme}, nil
}
func (m memoryKMS) Sign(_ context.Context, scheme kms.Scheme, input []byte) ([]byte, error) {
	return m.private.Sign(rand.Reader, input, scheme.Hash())
}

func TestRealOpenSSH(t *testing.T) {
	sshd, keygen := opensshTools(t)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cas := opensshCAs(t, me.Username)

	addr, hostKey := startSSHD(t, sshd, keygen, dir, cas)
	for _, ca := range cas {
		t.Run(ca.name, func(t *testing.T) { checkCAWithOpenSSH(t, ca, keygen, dir, addr, hostKey, me.Username) })
	}
}

// opensshTools finds sshd and ssh-keygen, or skips the test where they are not installed.
func opensshTools(t *testing.T) (sshd, keygen string) {
	t.Helper()
	sshd, errSSHD := exec.LookPath("sshd")
	if errSSHD != nil {
		sshd, errSSHD = exec.LookPath("/usr/sbin/sshd")
	}
	keygen, errKeygen := exec.LookPath("ssh-keygen")
	if errSSHD != nil || errKeygen != nil {
		t.Skip("sshd or ssh-keygen is not installed (make test-openssh runs this test in a container that has them)")
	}
	return sshd, keygen
}

// checkCAWithOpenSSH has ssh-keygen read a certificate from ca and sshd accept it for username, and refuse one made
// for someone else.
func checkCAWithOpenSSH(t *testing.T, ca opensshCA, keygen, dir, addr string, hostKey ssh.PublicKey, username string) {
	userKey := newCryptoKey(t, "ed25519")
	userSigner, err := ssh.NewSignerFromSigner(userKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := signFor(t, ca.local, userSigner.PublicKey(), []string{username})
	listed := keygenList(t, keygen, dir, certificate)
	if !strings.Contains(listed, "user certificate") || !strings.Contains(listed, username) || !strings.Contains(listed, ssh.FingerprintSHA256(ca.public)) {
		t.Errorf("ssh-keygen -L:\n%s", listed)
	}
	if err := login(addr, hostKey, username, certificate, userSigner); err != nil {
		t.Errorf("login as %s: %v", username, err)
	}
	other := signFor(t, ca.local, userSigner.PublicKey(), []string{"someone-else"})
	if err := login(addr, hostKey, username, other, userSigner); err == nil {
		t.Errorf("a certificate for someone-else logged in as %s", username)
	}
}

// opensshCAs are the CAs under test: Ed25519, ECDSA P-256 and RSA-3072 keys held in memory (as from a key file), and
// an ECDSA P-256 key behind the cloud-key path. Each grants the principal and someone-else.
func opensshCAs(t *testing.T, principal string) []opensshCA {
	t.Helper()
	principals := []string{principal, "someone-else"}
	var cas []opensshCA
	for _, kind := range []string{"ed25519", "p256", "rsa3072"} {
		signer, err := ssh.NewSignerFromSigner(newCryptoKey(t, kind))
		if err != nil {
			t.Fatal(err)
		}
		cas = append(cas, opensshCA{name: "file " + kind, public: signer.PublicKey(),
			local: certs.NewLocal(certs.LocalOptions{Signer: signer, TTL: time.Hour, Principals: principals})})
	}
	private := newCryptoKey(t, "p256")
	source := kms.NewSource(memoryKMS{private: private, scheme: kms.SchemeECDSAP256}, nil)
	public, err := source.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return append(cas, opensshCA{name: "kms p256", public: public,
		local: certs.NewLocal(certs.LocalOptions{Source: source, TTL: time.Hour, Principals: principals})})
}

func newCryptoKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "p256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signFor has the local CA sign key for the principals asked.
func signFor(t *testing.T, local *certs.Local, key ssh.PublicKey, asked []string) *ssh.Certificate {
	t.Helper()
	request := certs.Request{PublicKey: key, User: "ada@example.test", TokenExpires: time.Now().Add(time.Hour), Principals: asked}
	certificate, err := local.Sign(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// keygenList is what ssh-keygen -L says of certificate.
func keygenList(t *testing.T, keygen, dir string, certificate *ssh.Certificate) string {
	t.Helper()
	path := filepath.Join(dir, "user-cert.pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(certificate), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(keygen, "-L", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -L: %v\n%s", err, output)
	}
	return string(output)
}

// startSSHD starts sshd in the foreground on a free local port, trusting the CAs, and returns its address and host key.
func startSSHD(t *testing.T, sshd, keygen, dir string, cas []opensshCA) (string, ssh.PublicKey) {
	t.Helper()
	hostKeyFile := filepath.Join(dir, "host_key")
	if output, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKeyFile).CombinedOutput(); err != nil {
		t.Fatalf("host key: %v\n%s", err, output)
	}
	var trusted strings.Builder
	for _, ca := range cas {
		trusted.Write(ssh.MarshalAuthorizedKey(ca.public))
	}
	caFile := filepath.Join(dir, "trusted_cas")
	if err := os.WriteFile(caFile, []byte(trusted.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	config := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nTrustedUserCAKeys %s\nAuthorizedKeysFile none\n"+
		"StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin prohibit-password\n",
		port, hostKeyFile, filepath.Join(dir, "sshd.pid"), caFile)
	configFile := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(configFile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	withoutPenalties(t, sshd, configFile)
	ctx, cancel := context.WithCancel(context.Background())
	var logs strings.Builder
	command := exec.CommandContext(ctx, sshd, "-D", "-e", "-f", configFile)
	command.Stdout, command.Stderr = &logs, &logs
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = command.Wait()
		if t.Failed() {
			t.Logf("sshd:\n%s", logs.String())
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitForPort(t, addr)
	hostPublic, err := os.ReadFile(hostKeyFile + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey(hostPublic)
	if err != nil {
		t.Fatal(err)
	}
	return addr, hostKey
}

// withoutPenalties turns off OpenSSH 9.8's per-source penalties where this sshd has them: the subtests' deliberate
// refusals all come from 127.0.0.1, and after a few of them sshd would drop the next subtest's connections. Older
// sshd refuses the unknown setting, so it is added only when `sshd -t` accepts it.
func withoutPenalties(t *testing.T, sshd, configFile string) {
	t.Helper()
	if exec.Command(sshd, "-t", "-f", configFile, "-o", "PerSourcePenalties=no").Run() != nil {
		return
	}
	file, err := os.OpenFile(configFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString("PerSourcePenalties no\n"); err != nil {
		t.Fatal(err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitForPort(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("sshd does not listen on %s", addr)
}

// login authenticates to sshd with the certificate and runs a command.
func login(addr string, hostKey ssh.PublicKey, name string, certificate *ssh.Certificate, key ssh.Signer) error {
	identity, err := ssh.NewCertSigner(certificate, key)
	if err != nil {
		return err
	}
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(identity)}, HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 10 * time.Second,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	output, err := session.Output("echo signed-by-the-relay")
	if err != nil || strings.TrimSpace(string(output)) != "signed-by-the-relay" {
		return fmt.Errorf("command: %q %w", output, err)
	}
	return nil
}
