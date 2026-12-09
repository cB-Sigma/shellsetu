package devsshd

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// TestTheSFTPHoldPausesTransfersUntilItIsRemoved: while the hold file exists no SFTP request is answered; once it is
// removed the transfer goes on and completes.
func TestTheSFTPHoldPausesTransfersUntilItIsRemoved(t *testing.T) {
	hold := filepath.Join(t.TempDir(), "hold")
	server, err := Start(Options{SFTPHold: hold})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	client := sftpClient(t, server)
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		file, err := client.Create("held.bin")
		if err == nil {
			_, err = file.Write(make([]byte, 1<<20))
			_ = file.Close()
		}
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("a transfer went through the hold: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-written:
		if info, statErr := os.Stat(filepath.Join(server.Root, "held.bin")); err != nil || statErr != nil || info.Size() != 1<<20 {
			t.Errorf("after the hold: %v %v %v", err, statErr, info)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the transfer did not go on once the hold was removed")
	}
}

// sftpClient is an SFTP client of server's, logged in with its user certificate.
func sftpClient(t *testing.T, server *Server) *sftp.Client {
	t.Helper()
	key, err := ssh.ParsePrivateKey([]byte(server.UserKey))
	if err != nil {
		t.Fatal(err)
	}
	cert, _, _, _, err := ssh.ParseAuthorizedKey([]byte(server.UserCert))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(cert.(*ssh.Certificate), key)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(server.HostPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ssh.Dial("tcp", server.Addr.String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(hostKey)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestAHeldReadEndsWithItsChannel: a read held by the hold file returns once the channel has ended (its client
// closed it or went away, or the server closed), instead of waiting for the hold forever.
func TestAHeldReadEndsWithItsChannel(t *testing.T) {
	hold := filepath.Join(t.TempDir(), "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	read := make(chan error, 1)
	go func() {
		_, err := heldChannel{hold: hold, ended: ended}.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("a held read returned while the channel lived: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(ended)
	select {
	case err := <-read:
		if !errors.Is(err, io.EOF) {
			t.Errorf("%v, want EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a held read outlived its channel")
	}
}
