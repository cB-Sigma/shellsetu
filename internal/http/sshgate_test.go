package httpapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/coder/websocket"
)

// chunks is a reader that returns its parts one per Read, as a socket may.
type chunks struct{ parts []string }

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.parts[0])
	if n < len(c.parts[0]) {
		c.parts[0] = c.parts[0][n:]
	} else {
		c.parts = c.parts[1:]
	}
	return n, nil
}

// blockingReader never returns.
type blockingReader struct{}

func (blockingReader) Read([]byte) (int, error) { select {} }

// decidedAtOnce reads with read from parts followed by a reader that never ends, and returns its error: the decision
// must come from the bytes, not from running out of them.
func decidedAtOnce(t *testing.T, parts []string, read func(io.Reader) error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- read(io.MultiReader(&chunks{parts: parts}, blockingReader{})) }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		return errors.New("still reading")
	}
}

func TestValidBanner(t *testing.T) {
	good := []string{
		"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13\r\n", "SSH-2.0-Go\n", "SSH-1.99-Cisco-1.25\r\n",
		"SSH-2.0-x comment\twith a tab\r\n", "SSH-2.0-x café\r\n", "SSH-2.0-" + strings.Repeat("a", 245) + "\r\n",
	}
	for _, line := range good {
		if !validBanner([]byte(line)) {
			t.Errorf("%q is an identification line", line)
		}
	}
	bad := []string{
		"SSH-2.0-\r\n", "SSH-2.0-x", "SSH-1.5-old\r\n", "SSH-3.0-x\r\n", "ssh-2.0-x\r\n", "SSH-2.0- x\r\n",
		"SSH-2.0-x\r\r\n", "SSH-2.0-x\ry\r\n", "SSH-2.0-x\x00\r\n", "SSH-2.0-x\x1b[2J\r\n", "SSH-2.0-x\x7f\r\n",
		"SSH-2.0-" + strings.Repeat("a", 246) + "\r\n", "HTTP/1.1 200 OK\r\n", "\r\n",
	}
	for _, line := range bad {
		if validBanner([]byte(line)) {
			t.Errorf("%q is not an identification line", line)
		}
	}
}

func TestReadClientBanner(t *testing.T) {
	cases := []struct {
		name  string
		parts []string
		line  string
		rest  string
	}{
		{"whole", []string{"SSH-2.0-Go\r\n"}, "SSH-2.0-Go\r\n", ""},
		{"with the key exchange behind it", []string{"SSH-2.0-Go\r\n\x00\x00\x01\x0c"}, "SSH-2.0-Go\r\n", "\x00\x00\x01\x0c"},
		{"split across messages", []string{"SS", "H-2.0", "-Go\r", "\nKEX"}, "SSH-2.0-Go\r\n", "KEX"},
		{"SSH 1.99", []string{"SSH-1.99-x\n"}, "SSH-1.99-x\n", ""},
		{"a comment in UTF-8", []string{"SSH-2.0-x é\r\n"}, "SSH-2.0-x é\r\n", ""},
	}
	for _, c := range cases {
		line, rest, err := readClientBanner(&chunks{parts: c.parts})
		if err != nil || string(line) != c.line || string(rest) != c.rest {
			t.Errorf("%s: %q %q %v", c.name, line, rest, err)
		}
	}
	line, _, err := readClientBanner(iotest.OneByteReader(strings.NewReader("SSH-2.0-OpenSSH_9.6\r\n")))
	if err != nil || string(line) != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Errorf("one byte at a time: %q %v", line, err)
	}
}

func TestReadClientBannerRefusesAnythingElseAtOnce(t *testing.T) {
	cases := map[string][]string{
		"an HTTP request":           {"GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
		"a Redis command":           {"*1\r\n$4\r\nPING\r\n"},
		"a byte before the banner":  {"\x00SSH-2.0-Go\r\n"},
		"a blank line first":        {"\r\nSSH-2.0-Go\r\n"},
		"SSH 1":                     {"SSH-1.5-old\r\n"},
		"an oversized banner":       {"SSH-2.0-" + strings.Repeat("a", 300)},
		"an oversized banner ended": {"SSH-2.0-" + strings.Repeat("a", 250) + "\r\n"},
		"a control byte":            {"SSH-2.0-a\x01"},
		"a wrong first byte, split": {"S", "X"},
	}
	for name, parts := range cases {
		err := decidedAtOnce(t, parts, func(r io.Reader) error { _, _, err := readClientBanner(r); return err })
		if !errors.Is(err, errNotSSH) {
			t.Errorf("%s: %v, want errNotSSH as soon as the bytes cannot be a banner", name, err)
		}
	}
	if _, _, err := readClientBanner(strings.NewReader("SSH-2.0")); !errors.Is(err, io.EOF) {
		t.Errorf("a client that leaves mid-banner: %v", err)
	}
}

func TestReadServerHello(t *testing.T) {
	cases := []struct {
		name  string
		parts []string
		want  string
	}{
		{"OpenSSH", []string{"SSH-2.0-OpenSSH_9.6\r\n" + testKexInit}, "SSH-2.0-OpenSSH_9.6\r\n" + testKexInit},
		{"text before it, dropped", []string{"Welcome to the box\r\nAuthorised use only\r\nSSH-2.0-x\r\n" + testKexInit}, "SSH-2.0-x\r\n" + testKexInit},
		{"split across reads", []string{"SSH-2", ".0-Open", "SSH\r", "\n", testKexInit[:3], testKexInit[3:]}, "SSH-2.0-OpenSSH\r\n" + testKexInit},
		{"ANSI colours and other control bytes before it", []string{"\x1b[1;31mWelcome\x1b[0m\x07\r\nSSH-2.0-x\r\n" + testKexInit}, "SSH-2.0-x\r\n" + testKexInit},
		{"a comment in UTF-8 and a tab", []string{"SSH-2.0-x é\tz\r\n" + testKexInit}, "SSH-2.0-x é\tz\r\n" + testKexInit},
		{"the most text before it", []string{strings.Repeat(strings.Repeat("a", 253)+"\r\n", maxPreBannerLines), "SSH-1.99-x\n" + testKexInit}, "SSH-1.99-x\n" + testKexInit},
	}
	for _, c := range cases {
		got, err := readServerHello(&chunks{parts: c.parts})
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
	if got, err := readServerHello(iotest.OneByteReader(strings.NewReader("motd\r\nSSH-2.0-x\r\n" + testKexInit))); err != nil || string(got) != "SSH-2.0-x\r\n"+testKexInit[:packetHeader] {
		t.Errorf("one byte at a time: %q %v", got, err)
	}
}

func TestReadServerHelloRefusesWhatIsNotSSH(t *testing.T) {
	kexWith := func(length, padding, code byte) string { return string([]byte{0, 0, 0, length, padding, code}) }
	cases := map[string][]string{
		"an HTTP answer":                     {"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"},
		"SSH 1":                              {"SSH-1.5-old\r\n"},
		"an oversized banner":                {"SSH-2.0-" + strings.Repeat("a", 300)},
		"a banner with a control byte":       {"SSH-2.0-a\x01b\r\n"},
		"a line too long before it":          {strings.Repeat("a", 300)},
		"too many lines before it":           {strings.Repeat("hi\r\n", maxPreBannerLines+1) + "SSH-2.0-x\r\n" + testKexInit},
		"binary":                             {"\x15\x03\x03\x00\x02\x02\x46"},
		"a console that repeats the line":    {"SSH-2.0-x: unknown command\r\n", "CONSOLE-EXECUTED x\r\n"},
		"a banner and then text":             {"SSH-2.0-x\r\n+OK ready\r\n"},
		"a first packet too short":           {"SSH-2.0-x\r\n" + kexWith(8, 4, 20)},
		"a first packet too long":            {"SSH-2.0-x\r\n" + string([]byte{0, 1, 0, 0, 4, 20})},
		"too little padding":                 {"SSH-2.0-x\r\n" + kexWith(12, 3, 20)},
		"padding that does not fit":          {"SSH-2.0-x\r\n" + kexWith(12, 11, 20)},
		"a first message that is no KEXINIT": {"SSH-2.0-x\r\n" + kexWith(12, 4, 21)},
	}
	for name, parts := range cases {
		err := decidedAtOnce(t, parts, func(r io.Reader) error { _, err := readServerHello(r); return err })
		if !errors.Is(err, errNotSSH) {
			t.Errorf("%s: %v, want errNotSSH as soon as the bytes show it", name, err)
		}
	}
	for name, sent := range map[string]string{"nothing": "", "MaxStartups": "Exceeded MaxStartups\r\n", "a line cut short": "SSH-2.0"} {
		if _, err := readServerHello(strings.NewReader(sent)); !errors.Is(err, errServerClosed) {
			t.Errorf("a server that closes after %s: %v, want errServerClosed", name, err)
		}
	}
	if _, err := readServerHello(strings.NewReader("SSH-2.0-x\r\n\x00\x00")); !errors.Is(err, errServerEnded) {
		t.Errorf("a server that closes after its identification line: %v, want errServerEnded", err)
	}
	if err := decidedAtOnce(t, []string{"motd \x00 binary\r\n"}, func(r io.Reader) error { _, err := readServerHello(r); return err }); !errors.Is(err, errNotSSH) {
		t.Errorf("a NUL before the identification line: %v", err)
	}
}

// fakeServer listens on loopback and runs serve for each connection, after noting everything the connection sent.
type fakeServer struct {
	listener net.Listener
	mu       sync.Mutex
	received []byte
}

func newFakeServer(t *testing.T, serve func(conn net.Conn, reader *bufio.Reader)) *fakeServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
			go serve(conn, bufio.NewReader(io.TeeReader(conn, f)))
		}
	}()
	return f
}

func (f *fakeServer) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.received = append(f.received, p...)
	return len(p), nil
}

func (f *fakeServer) got() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.received)
}

// drain reads whatever comes until the connection ends.
func drain(_ net.Conn, reader *bufio.Reader) { _, _ = io.Copy(io.Discard, reader) }

// greeter is a server that sends hello and then reads whatever comes.
func greeter(hello string) func(net.Conn, *bufio.Reader) {
	return func(conn net.Conn, reader *bufio.Reader) {
		_, _ = conn.Write([]byte(hello))
		drain(conn, reader)
	}
}

// gateRelay is a relay without sign-in whose one target, "box", is dialled at server, with the gate's wait short.
func gateRelay(t *testing.T, server *fakeServer) (*Relay, string, *lockedBuffer) {
	t.Helper()
	logs := &lockedBuffer{}
	relay := NewRelay(newLogger(logs), []Target{{Name: "box", Host: "100.64.0.10", Port: 6379}}, 4, func(ctx context.Context, _ Target) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", server.listener.Addr().String())
	})
	relay.bannerWait = 300 * time.Millisecond
	httpServer := newRelayHTTPServer(t, relay)
	return relay, relayURL(httpServer, "box"), logs
}

// newRelayHTTPServer serves the router with relay, without sign-in.
func newRelayHTTPServer(t *testing.T, relay *Relay) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(newTestRouter(Deps{Relay: relay}))
	t.Cleanup(server.Close)
	return server
}

// openGate opens a session and sends first.
func openGate(t *testing.T, ctx context.Context, url string, first ...string) *websocket.Conn {
	t.Helper()
	socket, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.CloseNow() })
	for _, message := range first {
		if err := socket.Write(ctx, websocket.MessageBinary, []byte(message)); err != nil {
			t.Fatal(err)
		}
	}
	return socket
}

// closedWithoutData reads the session to its end and fails if any byte of the server reached the browser.
func closedWithoutData(t *testing.T, ctx context.Context, socket *websocket.Conn, want websocket.StatusCode, name string) {
	t.Helper()
	_, data, err := socket.Read(ctx)
	if err == nil {
		t.Fatalf("%s: the browser was given %q", name, data)
	}
	if code := websocket.CloseStatus(err); code != want {
		t.Errorf("%s: close %v, want %d", name, err, want)
	}
}

// TestTheRelayCarriesOnlySSH: a port whose answer is positively not SSH is closed with closeNotSSHServer, having been
// sent nothing but the client's identification line, and nothing it sent reaches the browser.
func TestTheRelayCarriesOnlySSH(t *testing.T) {
	servers := map[string]func(net.Conn, *bufio.Reader){
		"an HTTP server": func(conn net.Conn, reader *bufio.Reader) {
			_, _ = reader.ReadString('\n')
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
			drain(conn, reader)
		},
		"an SSH 1 server":                              greeter("SSH-1.5-old\r\n"),
		"a binary protocol":                            greeter("\x16\x03\x01\x00\x05hello"),
		"a server that sends text after its banner":    greeter("SSH-2.0-x\r\n+OK ready\r\n"),
		"a server whose first packet is not a KEXINIT": greeter("SSH-2.0-x\r\n\x00\x00\x00\x0c\x04\x05abcdefghij"),
	}
	for name, serve := range servers {
		t.Run(name, func(t *testing.T) {
			server := newFakeServer(t, serve)
			relay, url, logs := gateRelay(t, server)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			// What a client would send next is held back: only the identification line reaches the server.
			socket := openGate(t, ctx, url, testClientBanner+"GET / HTTP/1.1\r\n", "FLUSHALL\r\n")
			closedWithoutData(t, ctx, socket, closeNotSSHServer, name)
			waitForSessions(t, relay, 0)
			if got := server.got(); got != testClientBanner && got != "" {
				t.Errorf("the server was sent %q, want the client's identification line at most", got)
			}
			lines := logs.String()
			if !strings.Contains(lines, "reason=not_ssh_server") || !strings.Contains(lines, "port=6379") || strings.Contains(lines, "relay opened") {
				t.Errorf("log:\n%s", lines)
			}
		})
	}
}

// TestAReflectingServiceDoesNotPassTheGate (review PoC): a line-oriented service whose error starts with the input
// line it was sent ("SSH-2.0-x: unknown command") sends what looks like an identification line, chosen by the
// client. The gate then waits for a KEXINIT that never comes (the client's second line is held back, so the console
// has nothing more to answer) and gives up: the service never sees the client's second line, and the browser sees
// nothing. (A console that does say more is refused at once: "a server that sends text after its banner".)
func TestAReflectingServiceDoesNotPassTheGate(t *testing.T) {
	server := newFakeServer(t, func(conn net.Conn, reader *bufio.Reader) {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			command := strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(command, "SSH-") {
				_, _ = conn.Write([]byte(command + ": unknown command\r\n"))
				continue
			}
			_, _ = conn.Write([]byte("CONSOLE-EXECUTED " + command + "\r\n"))
		}
	})
	relay, url, logs := gateRelay(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket := openGate(t, ctx, url, "SSH-2.0-x\r\n", "not-ssh arbitrary command\r\n")
	closedWithoutData(t, ctx, socket, closeSSHTimeout, "a reflecting console")
	waitForSessions(t, relay, 0)
	if got := server.got(); got != "SSH-2.0-x\r\n" {
		t.Errorf("the service was sent %q; want the identification line only", got)
	}
	if !strings.Contains(logs.String(), "client_line_bytes=11") {
		t.Errorf("log:\n%s", logs)
	}
}

// TestASilentServerTimesOut: nothing decisive within the wait is its own close code and reason, not "not SSH"; so is
// a client that sends nothing.
func TestASilentServerTimesOut(t *testing.T) {
	for name, serve := range map[string]func(net.Conn, *bufio.Reader){
		"a server that says nothing":            drain,
		"a server that sends text and waits":    greeter("-ERR unknown command\r\n"),
		"a server whose banner is not followed": greeter("SSH-2.0-x\r\n"),
		"a client that says nothing":            greeter(serverHello("real")),
	} {
		t.Run(name, func(t *testing.T) {
			server := newFakeServer(t, serve)
			relay, url, logs := gateRelay(t, server)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			first := []string{testClientBanner}
			if name == "a client that says nothing" {
				first = nil
			}
			socket := openGate(t, ctx, url, first...)
			closedWithoutData(t, ctx, socket, closeSSHTimeout, name)
			waitForSessions(t, relay, 0)
			if !strings.Contains(logs.String(), "reason=ssh_timeout") {
				t.Errorf("log:\n%s", logs)
			}
		})
	}
}

// TestAServerThatClosesFirst: an sshd that refuses at MaxStartups (closing, with or without a line of text) is told to
// the page as a close always was (4002), and logged as a refusal (reason server_closed): it never showed it speaks
// SSH. One that closes after a valid identification line is a session the server ended (opened and closed in the
// log, the client's line counted). Either way none of its bytes are passed on.
func TestAServerThatClosesFirst(t *testing.T) {
	for name, said := range map[string]string{"nothing": "", "MaxStartups": "Exceeded MaxStartups\r\n", "a banner alone": "SSH-2.0-x\r\n"} {
		t.Run(name, func(t *testing.T) {
			server := newFakeServer(t, func(conn net.Conn, reader *bufio.Reader) {
				if name == "a banner alone" {
					// It closes after the client's line has reached it, so that the line is counted whatever the
					// timing: a server that closed before would make the client's line unsent (bytes_to_server=0).
					_, _ = reader.ReadString('\n')
				}
				_, _ = conn.Write([]byte(said))
				_ = conn.Close()
			})
			relay, url, logs := gateRelay(t, server)
			relay.bannerWait = 5 * time.Second
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			socket := openGate(t, ctx, url, testClientBanner)
			closedWithoutData(t, ctx, socket, closeTargetClosed, name)
			waitForSessions(t, relay, 0)
			lines := logs.String()
			opened := strings.Contains(lines, `msg="relay opened"`) && strings.Contains(lines, "bytes_to_server="+strconv.Itoa(len(testClientBanner)))
			refused := strings.Contains(lines, "reason=server_closed")
			if want := name == "a banner alone"; opened != want || refused == want {
				t.Errorf("log:\n%s", lines)
			}
		})
	}
}

// TestAClientThatIsNotSSHIsRefused: the browser's first bytes must be an identification line; the server is sent none
// of anything else. A browser that leaves before its line is not called "not SSH".
func TestAClientThatIsNotSSHIsRefused(t *testing.T) {
	for name, first := range map[string][]string{
		"an HTTP request":         {"GET / HTTP/1.1\r\nHost: redis\r\n\r\n"},
		"a Redis command":         {"*1\r\n$8\r\nFLUSHALL\r\n"},
		"bytes before the banner": {"x", testClientBanner},
		"an oversized banner":     {"SSH-2.0-" + strings.Repeat("a", 260) + "\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			server := newFakeServer(t, greeter(serverHello("real")))
			relay, url, logs := gateRelay(t, server)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			socket := openGate(t, ctx, url, first...)
			closedWithoutData(t, ctx, socket, closeNotSSHClient, name)
			waitForSessions(t, relay, 0)
			if got := server.got(); got != "" {
				t.Errorf("the server was sent %q", got)
			}
			if !strings.Contains(logs.String(), "reason=not_ssh_client") || !strings.Contains(logs.String(), "client_line_bytes=0") {
				t.Errorf("log:\n%s", logs)
			}
		})
	}
	t.Run("a browser that leaves", func(t *testing.T) {
		server := newFakeServer(t, greeter(serverHello("real")))
		relay, url, logs := gateRelay(t, server)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		socket := openGate(t, ctx, url, "SSH-2.0")
		_ = socket.Close(websocket.StatusNormalClosure, "")
		waitForSessions(t, relay, 0)
		if lines := logs.String(); !strings.Contains(lines, "reason=ended") || strings.Contains(lines, "not_ssh") {
			t.Errorf("log:\n%s", lines)
		}
	})
}

// TestTheGateLetsSSHThrough: text before the server's identification line is dropped, both lines and the first
// packet may come in pieces, and what each side sent behind them is passed on once the session opens.
func TestTheGateLetsSSHThrough(t *testing.T) {
	server := newFakeServer(t, func(conn net.Conn, reader *bufio.Reader) {
		_, _ = conn.Write([]byte("Authorised use only\r\n"))
		_, _ = conn.Write([]byte("SSH-2.0-re"))
		line, err := reader.ReadString('\n')
		if err != nil || line != "SSH-2.0-split-client\r\n" {
			return
		}
		_, _ = conn.Write([]byte("al é\r\n" + testKexInit[:2]))
		_, _ = conn.Write([]byte(testKexInit[2:] + "KEX-SERVER"))
		next, _ := reader.ReadString('\n')
		_, _ = conn.Write([]byte("echo:" + next))
	})
	relay, url, logs := gateRelay(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket := openGate(t, ctx, url, "SSH-2.0-spl", "it-client\r", "\nKEX-CLIENT\n")
	var browser strings.Builder
	for !strings.Contains(browser.String(), "echo:") {
		_, data, err := socket.Read(ctx)
		if err != nil {
			t.Fatalf("after %q: %v", browser.String(), err)
		}
		browser.WriteString(string(data))
	}
	if got := browser.String(); got != "SSH-2.0-real é\r\n"+testKexInit+"KEX-SERVERecho:KEX-CLIENT\n" {
		t.Errorf("the browser was given %q; want no text from before the identification line", got)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitForSessions(t, relay, 0)
	if lines := logs.String(); !strings.Contains(lines, `msg="relay opened" target=box port=6379`) || !strings.Contains(lines, `msg="relay closed" target=box port=6379`) {
		t.Errorf("log:\n%s", lines)
	}
}

// TestTheWaitDoesNotCloseAnOpenSession: once the gate has opened, its timer can no longer close the session.
func TestTheWaitDoesNotCloseAnOpenSession(t *testing.T) {
	relay, url, _ := gateRelay(t, &fakeServer{listener: echoServer(t)})
	relay.bannerWait = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket := openGate(t, ctx, url, testClientBanner)
	if greeting, err := readGreeting(ctx, socket); err != nil || greeting != testServerHello {
		t.Fatalf("greeting %q %v", greeting, err)
	}
	time.Sleep(300 * time.Millisecond)
	if err := socket.Write(ctx, websocket.MessageBinary, []byte("still\n")); err != nil {
		t.Fatal(err)
	}
	if _, echoed, err := socket.Read(ctx); err != nil || string(echoed) != "echo:still\n" {
		t.Errorf("after the wait: %q %v", echoed, err)
	}
}
