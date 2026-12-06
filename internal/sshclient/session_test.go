package sshclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

// recorder collects what a connection reports.
type recorder struct {
	mu         sync.Mutex
	steps      []Step
	output     bytes.Buffer
	banner     string
	hostKey    HostKey
	pings      int
	closed     chan *Error
	afterClose int
}

func (r *recorder) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.output.String()
}

func (r *recorder) stepList() []Step {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.steps)
}

// note counts callbacks that arrive after Close, which must never happen.
func (r *recorder) note() {
	select {
	case <-r.closed:
		r.afterClose++
	default:
	}
}

// connect starts a connection to server over TCP; adjust may change the options first.
func connect(t *testing.T, server *devsshd.Server, adjust func(*Options)) (*Conn, *recorder) {
	t.Helper()
	rec := &recorder{closed: make(chan *Error, 1)}
	closedOnce := make(chan struct{})
	opts := Options{
		Dial: func(ctx context.Context) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", server.Addr.String())
		},
		Host:     "devsshd",
		User:     "root",
		Identity: Identity{PrivateKey: server.UserKey, Certificate: server.UserCert},
		Cols:     80,
		Rows:     24,
		Timeout:  10 * time.Second,
		Step: func(step Step) {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.note()
			rec.steps = append(rec.steps, step)
		},
		HostKey: func(key HostKey) bool {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.hostKey = key
			return true
		},
		Banner: func(text string) {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.note()
			rec.banner += text
		},
		Data: func(chunk []byte) {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.note()
			rec.output.Write(chunk)
		},
		Latency: func(time.Duration) {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.note()
			rec.pings++
		},
		Close: func(reason *Error) {
			select {
			case <-closedOnce:
				t.Error("Close called twice")
			default:
				close(closedOnce)
				rec.closed <- reason
			}
		},
	}
	if adjust != nil {
		adjust(&opts)
	}
	conn := Connect(opts)
	t.Cleanup(conn.Close)
	return conn, rec
}

func startServer(t *testing.T, opts devsshd.Options) *devsshd.Server {
	t.Helper()
	server, err := devsshd.Start(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitReady(t *testing.T, rec *recorder) {
	t.Helper()
	waitFor(t, "ready", func() bool {
		select {
		case reason := <-rec.closed:
			t.Fatalf("closed before ready: %v", reason)
		default:
		}
		return slices.Contains(rec.stepList(), StepReady)
	})
}

func waitClosed(t *testing.T, rec *recorder) *Error {
	t.Helper()
	select {
	case reason := <-rec.closed:
		return reason
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Close")
		return nil
	}
}

func TestShellSession(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	// A resize before the shell exists must be the size the shell starts with.
	conn.Resize(132, 43)
	waitReady(t, rec)

	want := []Step{StepRelay, StepHandshake, StepHostKey, StepAuth, StepShell, StepReady}
	if got := rec.stepList(); !slices.Equal(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
	if rec.banner != devsshd.Banner {
		t.Errorf("banner = %q", rec.banner)
	}
	if rec.hostKey.PublicKey != strings.TrimSpace(server.HostPublicKey) || rec.hostKey.IsCertificate {
		t.Errorf("host key = %+v", rec.hostKey)
	}

	conn.Write([]byte("echo hello-$((6*7)); stty size\n"))
	waitFor(t, "command output", func() bool {
		return strings.Contains(rec.text(), "hello-42") && strings.Contains(rec.text(), "43 132")
	})
	conn.Resize(100, 30)
	conn.Write([]byte("stty size\n"))
	waitFor(t, "the new size", func() bool { return strings.Contains(rec.text(), "30 100") })

	waitFor(t, "a latency report", func() bool {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.pings > 0
	})
	if latency, failure := conn.Ping(); failure != nil || latency <= 0 {
		t.Errorf("Ping = %v, %v", latency, failure)
	}

	conn.Write([]byte("exit 3\n"))
	reason := waitClosed(t, rec)
	if reason.Code != CodeExited || reason.ExitStatus == nil || *reason.ExitStatus != 3 {
		t.Errorf("close reason = %+v, want exited with status 3", reason)
	}
	if rec.afterClose != 0 {
		t.Errorf("%d callbacks after Close", rec.afterClose)
	}
}

// A connection keeps the signer it parsed, not the key text or the passphrase it was given.
func TestConnectionDropsTheKeyTextOnceParsed(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	defer conn.Close()
	waitReady(t, rec)
	if conn.opts.Identity != (Identity{}) {
		t.Error("a connected session still holds the private key text it was given")
	}

	// The same when the identity is refused before anything is dialled.
	bad, badRec := connect(t, server, func(opts *Options) {
		opts.Identity = Identity{PrivateKey: "not a key", Passphrase: "secret", Certificate: server.UserCert}
	})
	if reason := waitClosed(t, badRec); reason == nil || reason.Code != CodeBadIdentity {
		t.Fatalf("closed with %v, want %s", reason, CodeBadIdentity)
	}
	if bad.opts.Identity != (Identity{}) {
		t.Error("a refused identity is still held by the connection")
	}
}

func TestPauseHoldsOutput(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)
	conn.Write([]byte("echo first\n"))
	waitFor(t, "first", func() bool { return strings.Contains(rec.text(), "first\r\n") })

	conn.SetPaused(true)
	// Far more than SSH's 2 MiB window: the server must be held back, not buffered here.
	conn.Write([]byte("head -c 8000000 /dev/zero | tr '\\0' x; echo; echo done-$((1+1))\n"))
	time.Sleep(300 * time.Millisecond)
	held := len(rec.text())
	time.Sleep(300 * time.Millisecond)
	if grown := len(rec.text()) - held; grown != 0 {
		t.Errorf("%d bytes were delivered while paused", grown)
	}

	conn.SetPaused(false)
	waitFor(t, "the rest", func() bool { return strings.Contains(rec.text(), "done-2\r\n") })
	if got := strings.Count(rec.text(), "x"); got < 8000000 {
		t.Errorf("%d bytes of output arrived, want 8000000", got)
	}
}

func TestCloseReasons(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	otherKey, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		// Accepts and says nothing: a server that never completes the handshake.
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	cases := map[string]struct {
		adjust func(*Options)
		want   Code
	}{
		"key without a certificate": {func(o *Options) { o.Identity.Certificate = "" }, CodeAuthFailed},
		"unknown key":               {func(o *Options) { o.Identity = Identity{PrivateKey: otherKey} }, CodeAuthFailed},
		"wrong user":                {func(o *Options) { o.User = "nobody" }, CodeAuthFailed},
		"host key refused":          {func(o *Options) { o.HostKey = func(HostKey) bool { return false } }, CodeHostKeyRejected},
		"unreadable key":            {func(o *Options) { o.Identity.PrivateKey = "nonsense" }, CodeBadIdentity},
		"dial fails": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return nil, errors.New("no route") }
		}, CodeRelayUnreachable},
		"dial reports its own code": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return nil, newError(CodeTargetUnreachable, "port closed") }
		}, CodeTargetUnreachable},
		"silent server": {func(o *Options) {
			o.Timeout = 300 * time.Millisecond
			o.Dial = func(ctx context.Context) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "tcp", listener.Addr().String())
			}
		}, CodeHandshakeFailed},
		"relay says the target is unreachable": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: RelayTargetUnreachable}, nil }
		}, CodeTargetUnreachable},
		"relay says the port is not an SSH server": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: RelayNotSSHServer}, nil }
		}, CodeNotSSHServer},
		"relay says the client is not SSH": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: RelayNotSSHClient}, nil }
		}, CodeHandshakeFailed},
		"relay says the handshake did not start in time": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: RelaySSHTimeout}, nil }
		}, CodeHandshakeFailed},
		"relay drops during the handshake": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: 1006}, nil }
		}, CodeRelayUnreachable},
		"the access service ends the session before it starts": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: RelayAccessEnded}, nil }
		}, CodeAccessEnded},
		"the access service cannot be asked": {func(o *Options) {
			o.Dial = func(context.Context) (net.Conn, error) { return closedTransport{code: RelayAccessUnknown}, nil }
		}, CodeAccessUnknown},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, rec := connect(t, server, tc.adjust)
			if reason := waitClosed(t, rec); reason.Code != tc.want {
				t.Errorf("close reason = %+v, want %s", reason, tc.want)
			}
			if slices.Contains(rec.stepList(), StepReady) {
				t.Error("reported ready")
			}
		})
	}
}

// closedTransport is a relay WebSocket that closed with code before carrying anything.
type closedTransport struct {
	net.Conn
	code int
}

func (closedTransport) Read([]byte) (int, error)    { return 0, io.EOF }
func (closedTransport) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }
func (closedTransport) Close() error                { return nil }
func (closedTransport) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (closedTransport) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (c closedTransport) CloseCode() int            { return c.code }

func TestCloseByCaller(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)
	conn.Close()
	conn.Close()
	if reason := waitClosed(t, rec); reason.Code != CodeClosed {
		t.Errorf("close reason = %+v, want closed", reason)
	}
	if _, failure := conn.SFTP(); failure == nil {
		t.Error("SFTP opened on a closed connection")
	}
}

func TestCloseWhileAskingAboutTheHostKey(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	asked := make(chan struct{})
	answer := make(chan bool)
	conn, rec := connect(t, server, func(o *Options) {
		// Shorter than the time the "person" takes: the prompt must not count against the timeout.
		o.Timeout = 500 * time.Millisecond
		o.HostKey = func(HostKey) bool {
			close(asked)
			return <-answer
		}
	})
	<-asked
	time.Sleep(700 * time.Millisecond)
	select {
	case reason := <-rec.closed:
		t.Fatalf("closed while the host key was being read: %+v", reason)
	default:
	}
	conn.Close()
	if reason := waitClosed(t, rec); reason.Code != CodeClosed {
		t.Errorf("close reason = %+v, want closed", reason)
	}
	answer <- true
}

func TestServerGoneIsConnectionLost(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	_, rec := connect(t, server, nil)
	waitReady(t, rec)
	server.Close()
	if reason := waitClosed(t, rec); reason.Code != CodeConnectionLost || reason.ExitStatus != nil {
		t.Errorf("close reason = %+v, want connection_lost", reason)
	}
}

// A connection for files only signs in the same way, opens SFTP as its last step and starts no shell.
func TestFilesOnlyConnection(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, func(o *Options) { o.NoShell = true })
	waitReady(t, rec)

	want := []Step{StepRelay, StepHandshake, StepHostKey, StepAuth, StepSFTP, StepReady}
	if got := rec.stepList(); !slices.Equal(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
	if rec.banner != devsshd.Banner {
		t.Errorf("banner = %q", rec.banner)
	}
	files, failure := conn.SFTP()
	must(t, failure)
	if again, _ := conn.SFTP(); again != files {
		t.Error("SFTP() did not return the client opened while connecting")
	}
	home, failure := files.Home()
	must(t, failure)
	if home != server.Root {
		t.Errorf("home = %q, want %q", home, server.Root)
	}
	if latency, failure := conn.Ping(); failure != nil || latency <= 0 {
		t.Errorf("Ping = %v, %v", latency, failure)
	}
	waitFor(t, "a latency report", func() bool {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.pings > 0
	})

	// Keystrokes and sizes have nowhere to go, and nothing is kept of them.
	conn.Write([]byte("touch typed-into-nothing\n"))
	conn.Resize(100, 30)
	conn.SetPaused(true)
	conn.SetPaused(false)
	conn.mu.Lock()
	queued := len(conn.input)
	conn.mu.Unlock()
	if queued != 0 {
		t.Errorf("%d bytes of input are queued on a connection without a shell", queued)
	}
	// SFTP closed by the caller is opened again on the same connection.
	files.Close()
	reopened, failure := conn.SFTP()
	must(t, failure)
	if _, failure := reopened.List(home); failure != nil {
		t.Errorf("List after reopening SFTP: %v", failure)
	}

	if started := server.Shells(); started != 0 {
		t.Errorf("the server started %d shells for a files-only connection", started)
	}
	if output := rec.text(); output != "" {
		t.Errorf("shell output on a files-only connection: %q", output)
	}
	conn.Close()
	if reason := waitClosed(t, rec); reason.Code != CodeClosed {
		t.Errorf("close reason = %+v, want closed", reason)
	}
	if rec.afterClose != 0 {
		t.Errorf("%d callbacks after Close", rec.afterClose)
	}
}

func TestFilesOnlyConnectionLost(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	_, rec := connect(t, server, func(o *Options) { o.NoShell = true })
	waitReady(t, rec)
	server.Close()
	if reason := waitClosed(t, rec); reason.Code != CodeConnectionLost || reason.ExitStatus != nil {
		t.Errorf("close reason = %+v, want connection_lost", reason)
	}
}

func TestFilesOnlyKeepaliveTimeout(t *testing.T) {
	server := startServer(t, devsshd.Options{StallKeepalives: true})
	_, rec := connect(t, server, func(o *Options) {
		o.NoShell = true
		o.KeepaliveInterval = 50 * time.Millisecond
		o.KeepaliveTimeout = 200 * time.Millisecond
	})
	waitReady(t, rec)
	if reason := waitClosed(t, rec); reason.Code != CodeKeepaliveTimeout {
		t.Errorf("close reason = %+v, want keepalive_timeout", reason)
	}
}

func TestKeepaliveTimeout(t *testing.T) {
	server := startServer(t, devsshd.Options{StallKeepalives: true})
	_, rec := connect(t, server, func(o *Options) {
		o.KeepaliveInterval = 50 * time.Millisecond
		o.KeepaliveTimeout = 200 * time.Millisecond
	})
	waitReady(t, rec)
	if reason := waitClosed(t, rec); reason.Code != CodeKeepaliveTimeout {
		t.Errorf("close reason = %+v, want keepalive_timeout", reason)
	}
}

func TestSFTP(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	if _, failure := conn.SFTP(); failure == nil {
		t.Error("SFTP opened before ready")
	}
	waitReady(t, rec)
	files, failure := conn.SFTP()
	if failure != nil {
		t.Fatal(failure)
	}
	if again, _ := conn.SFTP(); again != files {
		t.Error("a second SFTP() returned another client")
	}
	home, failure := files.Home()
	must(t, failure)
	// (OpenSSH also resolves symlinks here; the test server's SFTP library only cleans the path.)
	if home != server.Root {
		t.Errorf("home = %q, want %q", home, server.Root)
	}
	if resolved, failure := files.RealPath("~/notes/../hello.txt"); failure != nil || resolved != filepath.Join(home, "hello.txt") {
		t.Errorf("RealPath = %q, %v", resolved, failure)
	}

	checkListing(t, files, home)
	checkFileOperations(t, files, home)
	checkRecursiveRemove(t, files, home)

	files.Close()
	reopened, failure := conn.SFTP()
	must(t, failure)
	if reopened == files {
		t.Error("SFTP() returned the closed client")
	}
	if _, failure := reopened.Home(); failure != nil {
		t.Errorf("the reopened client doesn't work: %v", failure)
	}
}

func must(t *testing.T, failure *Error) {
	t.Helper()
	if failure != nil {
		t.Fatal(failure)
	}
}

// checkListing lists the sample directory: every kind of entry, described in full, and the sizes it leaves behind.
func checkListing(t *testing.T, files *SFTP, home string) {
	t.Helper()
	entries, failure := files.List(".")
	must(t, failure)
	byName := map[string]FileEntry{}
	for _, entry := range entries {
		byName[entry.Name] = entry
	}
	if len(byName) != 7 {
		t.Errorf("entries = %v", byName)
	}
	if e := byName["hello.txt"]; e.Kind != "file" || e.Size != 20 || e.ModeText != "-rw-r--r--" || e.Mode != 0o644 ||
		e.Path != filepath.Join(home, "hello.txt") || e.Modified == 0 || int(e.UID) != os.Getuid() {
		t.Errorf("hello.txt = %+v", e)
	}
	if e := byName["notes"]; e.Kind != "directory" || e.ModeText != "drwxr-xr-x" {
		t.Errorf("notes = %+v", e)
	}
	if e := byName["hello-link"]; e.Kind != "symlink" || e.LinkTarget != "hello.txt" || e.LinkIsDirectory {
		t.Errorf("hello-link = %+v", e)
	}
	if e := byName["notes-link"]; e.Kind != "symlink" || e.LinkTarget != "notes" || !e.LinkIsDirectory {
		t.Errorf("notes-link = %+v", e)
	}

	if size, known := files.KnownSize(filepath.Join(home, "hello.txt")); !known || size != 20 {
		t.Errorf("KnownSize after a listing = %d, %v", size, known)
	}
	if _, known := files.KnownSize(filepath.Join(home, "notes")); known {
		t.Error("a directory has a known size")
	}
}

// checkFileOperations makes, writes, renames, chmods, stats and reads a file.
func checkFileOperations(t *testing.T, files *SFTP, home string) {
	t.Helper()
	must(t, files.Mkdir("work"))
	must(t, files.Write("work/a.txt", []byte("0123456789")))
	if failure := files.Mkdir("work"); failure == nil || failure.Code != CodeSFTPFailed {
		t.Errorf("mkdir of an existing directory: %v", failure)
	}
	must(t, files.Rename("work/a.txt", "work/b.txt"))
	must(t, files.Chmod("work/b.txt", 0o600))
	stat, failure := files.Stat("work/b.txt")
	must(t, failure)
	if stat.Mode != 0o600 || stat.Size != 10 || stat.Kind != "file" || stat.Path != filepath.Join(home, "work/b.txt") {
		t.Errorf("stat = %+v", stat)
	}
	if _, failure := files.Stat("work/a.txt"); failure == nil || failure.Code != CodeSFTPFailed || failure.Message != "no such file or directory" {
		t.Errorf("stat of a missing file: %+v", failure)
	}

	data, truncated, size, failure := files.Read("work/b.txt", 4)
	must(t, failure)
	if string(data) != "0123" || !truncated || size != 10 {
		t.Errorf("Read(4) = %q, %v, %d", data, truncated, size)
	}
	data, truncated, size, failure = files.Read("work/b.txt", 10)
	must(t, failure)
	if string(data) != "0123456789" || truncated || size != 10 {
		t.Errorf("Read(10) = %q, %v, %d", data, truncated, size)
	}
}

// checkRecursiveRemove removes the directory checkFileOperations left, and nothing outside it.
func checkRecursiveRemove(t *testing.T, files *SFTP, home string) {
	t.Helper()
	if failure := files.Remove("work", false); failure == nil {
		t.Error("removed a directory that isn't empty without recursive")
	}
	// A link inside a removed tree must go, not what it points at.
	if err := os.Symlink(filepath.Join(home, "notes"), filepath.Join(home, "work", "link")); err != nil {
		t.Fatal(err)
	}
	must(t, files.Remove("work", true))
	if _, err := os.Stat(filepath.Join(home, "work")); !os.IsNotExist(err) {
		t.Errorf("work still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "notes", "todo.md")); err != nil {
		t.Errorf("recursive remove followed a symlink: %v", err)
	}
}

func TestTransfers(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	conn, rec := connect(t, server, nil)
	waitReady(t, rec)
	files, failure := conn.SFTP()
	if failure != nil {
		t.Fatal(failure)
	}

	// Not a multiple of the chunk size, so the last chunk is short.
	content := make([]byte, 5<<20+12345)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	if failure := files.Upload(context.Background(), "big.bin", bytes.NewReader(content), int64(len(content))); failure != nil {
		t.Fatal(failure)
	}
	stored, err := os.ReadFile(filepath.Join(server.Root, "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(stored) != sha256.Sum256(content) {
		t.Fatal("the uploaded file differs")
	}

	checkDownload(t, files, content)
	checkCancelledDownload(t, files)

	ctx, cancel := context.WithCancel(context.Background())
	source := &cancellingReader{after: 1 << 20, cancel: cancel}
	if failure := files.Upload(ctx, "partial.bin", source, 64<<20); failure == nil || failure.Code != CodeCancelled {
		t.Errorf("cancelled upload: %v, want cancelled", failure)
	}

	if _, failure := files.Download("missing.bin"); failure == nil || failure.Code != CodeSFTPFailed {
		t.Errorf("download of a missing file: %v", failure)
	}
	if _, failure := files.Download("notes"); failure == nil || failure.Code != CodeSFTPFailed {
		t.Errorf("download of a directory: %v", failure)
	}
	if failure := files.Upload(context.Background(), "no-such-dir/x", strings.NewReader("x"), 1); failure == nil || failure.Code != CodeSFTPFailed {
		t.Errorf("upload into a missing directory: %v", failure)
	}
}

// checkDownload reads big.bin back in chunks and compares it with what was uploaded.
func checkDownload(t *testing.T, files *SFTP, content []byte) {
	t.Helper()
	download, failure := files.Download("big.bin")
	if failure != nil {
		t.Fatal(failure)
	}
	if download.Size != int64(len(content)) {
		t.Errorf("size = %d", download.Size)
	}
	var received bytes.Buffer
	for {
		chunk, err := download.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(chunk) > DownloadChunk {
			t.Fatalf("a chunk of %d bytes", len(chunk))
		}
		received.Write(chunk)
	}
	if !bytes.Equal(received.Bytes(), content) {
		t.Error("the downloaded file differs")
	}
}

// checkCancelledDownload cancels a download after its first chunk: it ends with code "cancelled".
func checkCancelledDownload(t *testing.T, files *SFTP) {
	t.Helper()
	cancelled, failure := files.Download("big.bin")
	if failure != nil {
		t.Fatal(failure)
	}
	if _, err := cancelled.Next(); err != nil {
		t.Fatal(err)
	}
	cancelled.Cancel()
	for {
		_, err := cancelled.Next()
		if err == nil {
			// Chunks read ahead before the cancel may still come out.
			continue
		}
		if AsError(err).Code != CodeCancelled {
			t.Errorf("after Cancel: %v, want cancelled", err)
		}
		break
	}
}

// cancellingReader yields zeros and cancels after `after` bytes, like a person pressing cancel mid-upload.
type cancellingReader struct {
	after  int
	read   int
	cancel context.CancelFunc
}

func (r *cancellingReader) Read(p []byte) (int, error) {
	if r.read >= r.after {
		r.cancel()
	}
	clear(p)
	r.read += len(p)
	return len(p), nil
}

func TestTheRelaysReasonForEndingARunningSession(t *testing.T) {
	for code, want := range map[int]Code{
		RelayAccessEnded: CodeAccessEnded, RelayAccessUnknown: CodeAccessUnknown,
		RelayTargetClosed: CodeConnectionLost, RelayBrowserSilent: CodeConnectionLost, 0: CodeConnectionLost, 1006: CodeConnectionLost,
	} {
		if got := lostError(code); got.Code != want || got.Message == "" {
			t.Errorf("close code %d: %+v, want %s", code, got, want)
		}
	}
}

func TestMergeWaitsOnlyWhileStreaming(t *testing.T) {
	cases := []struct {
		name  string
		last  int
		since time.Duration
		want  bool
	}{
		{"an echo just delivered", 1, time.Millisecond, false},
		{"a prompt just delivered", streamingChunk - 1, 0, false},
		{"a large delivery just now: streaming", streamingChunk, time.Millisecond, true},
		{"a large delivery a while ago", maxDataChunk, mergeWindow, false},
		{"nothing delivered yet", 0, 0, false},
	}
	for _, tc := range cases {
		if got := mergeWaits(tc.last, tc.since); got != tc.want {
			t.Errorf("%s: mergeWaits(%d, %v) = %v, want %v", tc.name, tc.last, tc.since, got, tc.want)
		}
	}
}
