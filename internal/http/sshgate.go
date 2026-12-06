package httpapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// The SSH gate: the relay carries SSH and nothing else, whatever port it dialled, so that no port it may reach (an
// address a person typed, on any port) becomes a raw TCP tunnel to a database, a web server or anything else.
//
// After dialling, nothing is copied either way until both sides have shown that they speak SSH (RFC 4253):
//
//   - from the browser, first, one identification line (4.2): "SSH-2.0-" (or "SSH-1.99-") and a software version, at
//     most 255 bytes with its CR LF, ending in LF, with no control character but a tab (UTF-8 is let through, as
//     x/crypto lets it through). It is passed to the server as soon as it is whole: it is the only thing that ever
//     reaches a server that turns out not to speak SSH, whatever port that is. Bytes that cannot become such a line
//     close the session (closeNotSSHClient). What the browser sends after it (its KEXINIT) is held back;
//   - from the server, its identification line, after at most maxPreBannerLines other lines of at most 255 bytes
//     each (RFC 4253 lets a server send text first; x/crypto takes as much), which are dropped as they come, never
//     shown to the browser and never kept;
//   - then the start of the server's first binary packet (6): a packet_length of 12 to 35000, a padding_length of at
//     least 4 that fits in it, and message code 20, SSH_MSG_KEXINIT, which an SSH server sends without waiting for
//     the client's (7.1). This is what a service that only repeats the client's line back cannot fake.
//
// Then the session is logged as opened, the server's line and what followed it go to the browser, the browser's held
// bytes go to the server (pass), and the relay copies both ways as it always did, with no further look at the bytes:
// the gate costs a running session nothing. It runs after the session is recorded with the access service.
//
// How it ends otherwise:
//   - bytes that are positively not SSH (an identification line of another version or shape, a line too long, too
//     many lines, control characters in the text before it, an HTTP status line, a first packet that is not a
//     KEXINIT): closeNotSSHServer, "relay refused" reason not_ssh_server, reported as ERROR;
//   - nothing decisive within bannerWait: closeSSHTimeout, reason ssh_timeout, reported as TIMEOUT;
//   - the server closes before a valid identification line (an sshd refusing at MaxStartups, tcp_wrappers): 4002 as
//     before the gate, "relay refused" reason server_closed with no events, SERVER_CLOSED; after its line, an
//     ordinary session that the server closed ("relay opened" and "relay closed"); none of its bytes passed on;
//   - the browser sends what is not an identification line: closeNotSSHClient, reason not_ssh_client; the browser
//     leaves, or the session is cut, first: reason ended.

// Close codes of the gate.
const (
	// closeNotSSHServer: what the server's port sent is positively not SSH.
	closeNotSSHServer websocket.StatusCode = 4007
	// closeNotSSHClient: what the browser sent first is not an SSH client's identification line.
	closeNotSSHClient websocket.StatusCode = 4008
	// closeSSHTimeout: the server did not show within bannerWait that it speaks SSH.
	closeSSHTimeout websocket.StatusCode = 4009
)

const (
	messageNotSSHServer = "that port does not answer as an SSH server"
	messageNotSSHClient = "the client did not start with an SSH identification line"
	messageSSHTimeout   = "the SSH handshake did not start in time"
	messageServerClosed = "the server closed the connection during the SSH handshake"
)

const (
	// bannerWait is how long the gate waits for both sides, from the dial: as long as the SSH client gives its whole
	// handshake (internal/sshclient, defaultTimeout), so a slow server is the client's to report.
	bannerWait = 20 * time.Second
	// maxBannerLine is RFC 4253's bound on an identification line, its CR LF included; the gate holds every line
	// before it to the same bound, as x/crypto does.
	maxBannerLine = 255
	// maxPreBannerLines is how many lines a server may send before its identification line (x/crypto's
	// maxPreVersionLines).
	maxPreBannerLines = 1024
	// packetHeader is how much of the server's first packet the gate reads: packet_length, padding_length and the
	// message code.
	packetHeader = 6
	// msgKexInit is SSH_MSG_KEXINIT.
	msgKexInit = 20
	// minPacketLength and maxPacketLength bound a first packet's packet_length: 16 bytes at least with its length
	// field, and the 35000 bytes every implementation must take (RFC 4253, 6.1).
	minPacketLength = 12
	maxPacketLength = 35000
	// minPadding is RFC 4253's least padding.
	minPadding = 4
)

// The versions an identification line may name: SSH 2, and "1.99", a server that also speaks SSH 1.
var bannerPrefixes = [][]byte{[]byte("SSH-2.0-"), []byte("SSH-1.99-")}

var (
	// errNotSSH: the bytes are positively not SSH's.
	errNotSSH = errors.New("not SSH")
	// errServerClosed: the server closed the connection before it sent an identification line.
	errServerClosed = errors.New("the server closed the connection")
	// errServerEnded: the server closed the connection after its identification line, before its first packet.
	errServerEnded = errors.New("the server closed the connection after its identification line")
)

// textByte reports whether char may stand in an identification line or the text before it: anything but a control
// character, a tab aside (bytes from 0x80 up, UTF-8, are let through as x/crypto lets them through).
func textByte(char byte) bool {
	return char == '\t' || (char >= ' ' && char != 0x7f)
}

// lineText is line without its LF and one CR before it; ok is false when a control character is left in it.
func lineText(line []byte) (text []byte, ok bool) {
	text = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
	for _, char := range text {
		if !textByte(char) {
			return nil, false
		}
	}
	return text, true
}

// validBanner reports whether line (with its LF) is an identification line: one of bannerPrefixes and a software
// version, text bytes only (textByte), an optional CR, and LF, at most maxBannerLine bytes in all.
func validBanner(line []byte) bool {
	if len(line) > maxBannerLine || !bytes.HasSuffix(line, []byte("\n")) {
		return false
	}
	text, ok := lineText(line)
	if !ok {
		return false
	}
	for _, prefix := range bannerPrefixes {
		if bytes.HasPrefix(text, prefix) && len(text) > len(prefix) && text[len(prefix)] != ' ' {
			return true
		}
	}
	return false
}

// mayBecomeBanner reports whether partial, a line without its LF yet, can still become an identification line: it
// agrees with one of bannerPrefixes as far as either goes, has text bytes only but for a last CR, and is not too long.
func mayBecomeBanner(partial []byte) bool {
	if len(partial) >= maxBannerLine {
		return false
	}
	for _, char := range bytes.TrimSuffix(partial, []byte("\r")) {
		if !textByte(char) {
			return false
		}
	}
	for _, prefix := range bannerPrefixes {
		n := min(len(partial), len(prefix))
		if bytes.Equal(partial[:n], prefix[:n]) {
			return true
		}
	}
	return false
}

// readClientBanner reads the browser's identification line from client. It returns the line and whatever came after
// it in the same reads; errNotSSH as soon as the bytes cannot become one, and the read's error when the browser
// leaves first.
func readClientBanner(client io.Reader) (line, rest []byte, err error) {
	buffer := make([]byte, 0, maxBannerLine)
	chunk := make([]byte, maxBannerLine)
	for {
		n, readErr := client.Read(chunk)
		buffer = append(buffer, chunk[:n]...)
		if end := bytes.IndexByte(buffer, '\n'); end >= 0 {
			if !validBanner(buffer[:end+1]) {
				return nil, nil, errNotSSH
			}
			return buffer[:end+1], buffer[end+1:], nil
		}
		if !mayBecomeBanner(buffer) {
			return nil, nil, errNotSSH
		}
		if readErr != nil {
			return nil, nil, readErr
		}
	}
}

// serverReader follows what a server sends until it has shown that it speaks SSH: lines before its identification
// line (counted and dropped as they come), the line, and the start of its first packet.
type serverReader struct {
	// line is the line being read, without its LF; lines counts those dropped before it.
	line  []byte
	lines int
	// banner is the identification line with its line end, once it has come; after is what followed it.
	banner, after []byte
}

// readServerHello reads from server until it has shown that it speaks SSH, and returns its identification line
// followed by what came after it (the start of its first packet). errNotSSH: what it sent is positively not SSH;
// errServerClosed: it closed the connection (or broke it, a reset) before its identification line, errServerEnded
// after it; otherwise the read's error, wrapped with one of those two by whether the line had come.
func readServerHello(server io.Reader) ([]byte, error) {
	var reader serverReader
	chunk := make([]byte, 4096)
	for {
		n, readErr := server.Read(chunk)
		done, err := reader.feed(chunk[:n])
		switch {
		case err != nil:
			return nil, err
		case done:
			return append(reader.banner, reader.after...), nil
		case readErr != nil:
			return nil, reader.closed(readErr)
		}
	}
}

// closed is the error for a connection that ended with err: errServerClosed or errServerEnded, by whether the
// identification line had come.
func (s *serverReader) closed(err error) error {
	if s.banner != nil {
		return fmt.Errorf("%w: %w", errServerEnded, err)
	}
	return fmt.Errorf("%w: %w", errServerClosed, err)
}

// feed takes the next bytes the server sent; done once the first packet's start has been checked.
func (s *serverReader) feed(data []byte) (done bool, err error) {
	for i, char := range data {
		if s.banner != nil {
			s.after = append(s.after, data[i:]...)
			break
		}
		if err := s.take(char); err != nil {
			return false, err
		}
	}
	if s.banner == nil || len(s.after) < packetHeader {
		return false, nil
	}
	return true, firstPacket(s.after[:packetHeader])
}

// take is one byte before the identification line has come. Text before the line may hold any byte but NUL, as
// x/crypto takes it (ANSI colours in a banner file); the line itself is held to validBanner.
func (s *serverReader) take(char byte) error {
	if char == '\n' {
		return s.endLine()
	}
	if len(s.line) >= maxBannerLine-1 || char == 0 {
		return errNotSSH
	}
	s.line = append(s.line, char)
	return nil
}

// endLine judges a whole line: the identification line, a line of text before it, or what is not SSH.
func (s *serverReader) endLine() error {
	line := append(s.line, '\n')
	s.line = s.line[:0]
	if bytes.HasPrefix(line, []byte("SSH-")) {
		if !validBanner(line) {
			return errNotSSH
		}
		s.banner = bytes.Clone(line)
		return nil
	}
	s.lines++
	// An HTTP status line is an HTTP server's answer to the client's line, never an SSH server's text.
	if s.lines > maxPreBannerLines || bytes.HasPrefix(line, []byte("HTTP/")) {
		return errNotSSH
	}
	return nil
}

// firstPacket checks the start of the server's first binary packet: a sane packet_length, a padding_length that RFC
// 4253 allows and that fits, and SSH_MSG_KEXINIT.
func firstPacket(header []byte) error {
	length := binary.BigEndian.Uint32(header)
	padding := uint32(header[4])
	if length < minPacketLength || length > maxPacketLength || padding < minPadding || padding > length-2 || header[5] != msgKexInit {
		return errNotSSH
	}
	return nil
}

// The ways the gate can end.
const (
	gateOpen         = "open"
	gateNotServer    = "not_ssh_server"
	gateNotClient    = "not_ssh_client"
	gateTimeout      = "ssh_timeout"
	gateServerClosed = "server_closed"
	gateServerEnded  = "server_ended"
	gateEnded        = "ended"
)

// gate is one session's way through: whichever of its sides settles it first decides, once.
type gate struct {
	live *liveSession
	mu   sync.Mutex
	// outcome is how it ended: empty until it is settled.
	outcome string
}

// settle decides the gate's outcome, and closes the session with code unless it is open (code 0 closes nothing);
// false when it was already settled.
func (g *gate) settle(outcome string, code websocket.StatusCode, text string, end accessapi.EndReason) bool {
	g.mu.Lock()
	if g.outcome != "" {
		g.mu.Unlock()
		return false
	}
	g.outcome = outcome
	g.mu.Unlock()
	if code != 0 {
		g.live.close(code, text, end)
	}
	return true
}

// settled is the gate's outcome; a gate that nothing settled was ended from outside (the session was cut).
func (g *gate) settled() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.outcome == "" {
		g.outcome = gateEnded
	}
	return g.outcome
}

// serverFailed settles the gate for an error of the server's side.
func (g *gate) serverFailed(err error) {
	switch {
	case errors.Is(err, errNotSSH):
		g.settle(gateNotServer, closeNotSSHServer, messageNotSSHServer, accessapi.EndError)
	case g.live.ended.Load():
		// The session was cut, or the other side settled the gate: the read ended because of it.
		g.settle(gateEnded, 0, "", "")
	case errors.Is(err, errServerEnded):
		g.settle(gateServerEnded, closeTargetClosed, messageServerClosed, accessapi.EndServerClosed)
	default:
		// A close, or a reset: the server's doing.
		g.settle(gateServerClosed, closeTargetClosed, messageServerClosed, accessapi.EndServerClosed)
	}
}

// gated is what the gate held back, to be passed on once the session is opened: the server's identification line
// and the start of its first packet (to the browser), and what the browser sent after its own line (to the server).
type gated struct {
	toBrowser, toServer []byte
	// clientLine is the length of the browser's identification line, which the gate passed to the server itself.
	clientLine int
	// outcome is how the gate ended (gateOpen when it let the session through).
	outcome string
}

// clientGate is the outcome of the browser's side of the gate.
type clientGate struct {
	line, rest []byte
	err        error
}

// gateSSH waits until both sides have shown that they speak SSH (see the top of this file), and returns what it held
// back meanwhile, for pass, with outcome gateOpen. A server that closed after a valid identification line is
// gateServerEnded, an ordinary session the server ended; any other outcome is a refusal, logged here, and the session
// is closed (one that closed before its line, gateServerClosed, with 4002 as a close always was).
func (r *Relay) gateSSH(granted grant, live *liveSession, browser net.Conn) gated {
	g := &gate{live: live}
	wait := r.bannerWait
	if wait <= 0 {
		wait = bannerWait
	}
	timer := time.AfterFunc(wait, func() {
		g.settle(gateTimeout, closeSSHTimeout, messageSSHTimeout, accessapi.EndTimeout)
	})
	defer timer.Stop()
	client := make(chan clientGate, 1)
	go func() { client <- gateClient(g, browser) }()

	hello, err := readServerHello(live.upstream)
	if err != nil {
		g.serverFailed(err)
	}
	clientDone := <-client
	if err == nil && clientDone.err == nil && g.settle(gateOpen, 0, "", "") {
		return gated{toBrowser: hello, toServer: clientDone.rest, clientLine: len(clientDone.line), outcome: gateOpen}
	}
	outcome := g.settled()
	if outcome != gateServerEnded {
		r.refusedByGate(granted, live, outcome, len(clientDone.line))
	}
	return gated{outcome: outcome, clientLine: len(clientDone.line)}
}

// gateClient waits for the browser's identification line and passes it to the server at once: a server may wait for
// it before it sends its own. What the browser sent after it is held back.
func gateClient(g *gate, browser net.Conn) clientGate {
	line, rest, err := readClientBanner(browser)
	switch {
	case errors.Is(err, errNotSSH):
		// At once: the server is not kept waiting for a client that is not one.
		g.settle(gateNotClient, closeNotSSHClient, messageNotSSHClient, accessapi.EndError)
		return clientGate{err: err}
	case err != nil:
		g.settle(gateEnded, closeTargetClosed, "the SSH connection ended", accessapi.EndClientClosed)
		return clientGate{err: err}
	}
	if _, err := (deadlineWriter{g.live.upstream}).Write(line); err != nil {
		g.settle(gateServerClosed, closeTargetClosed, messageServerClosed, accessapi.EndServerClosed)
		return clientGate{line: line, err: err}
	}
	return clientGate{line: line, rest: rest}
}

// pass hands on what the gate held back, now that the session is open, and returns how many bytes went each way:
// the browser's identification line, which the gate passed to the server itself, counted.
func (r *Relay) pass(live *liveSession, browser net.Conn, held gated) (toServer, toBrowser int64) {
	written, err := browser.Write(held.toBrowser)
	toBrowser = int64(written)
	if err != nil || len(held.toServer) == 0 {
		return int64(held.clientLine), toBrowser
	}
	sent, _ := deadlineWriter{live.upstream}.Write(held.toServer)
	return int64(held.clientLine + sent), toBrowser
}

// refusedByGate logs a session the gate closed: why, to which server on which port, and how long the client's
// identification line was that reached it (0: none did).
func (r *Relay) refusedByGate(granted grant, live *liveSession, outcome string, clientLine int) {
	fields := append([]any{"reason", outcome, keyTarget, live.target.Name}, live.target.portFields()...)
	fields = append(fields, "client_line_bytes", clientLine)
	if granted.person.Email != "" {
		fields = append(fields, r.personFields(granted.person)...)
	}
	r.logger.Info(logRefused, fields...)
}
