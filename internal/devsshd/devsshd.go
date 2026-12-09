// Package devsshd is a small SSH server for development and tests: the local stand-in for a real server's sshd.
//
// It accepts only user certificates signed by a CA it generates when it starts, runs an interactive shell in a pty,
// serves SFTP from a temporary directory holding a few sample files, and answers keepalives. For tests of the client's
// other ways to log in it can also take a password (Options.Password) and ask questions of its own
// (Options.Questions); neither is on unless asked for. It is never part of the production image (the Dockerfile
// builds only cmd/server and the WebAssembly client).
//
// It runs commands as the user who started it, for anyone holding the generated key: keep it on 127.0.0.1.
package devsshd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creack/pty"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Banner is sent before authentication, as a real server's Banner file would be.
const Banner = "devsshd: a development SSH server\n"

// Options configures Start.
type Options struct {
	// Addr is the TCP address to listen on; empty means 127.0.0.1 on a free port.
	Addr string
	// Principal is the user name the generated certificate is valid for; empty means "root".
	Principal string
	// StallKeepalives leaves keepalive requests unanswered, to test the client's keepalive timeout.
	StallKeepalives bool
	// StateDir, when set, keeps the CA, host and user keys in that directory (ca_key, host_key, id_ed25519) and uses
	// the ones already there, so a restarted server is the same server to its clients. Empty: new keys every start.
	StateDir string
	// NewHostKey replaces the host key kept in StateDir: the server a client remembers now presents another key.
	NewHostKey bool
	// Root, when set, is the directory shells start in and SFTP serves, and it is left in place on Close. Empty: a
	// temporary directory with sample files, removed on Close.
	Root string
	// Password, when set, also lets Principal log in with it (SSH's "password" method).
	Password string
	// Questions, when set, also lets Principal log in by answering all of them (SSH's "keyboard-interactive"
	// method). They are asked one per round, the way PAM asks for a password and then for a one-time code.
	Questions []Question

	// MaxSessions, when set, refuses a session channel while that many are open on the same connection, the way
	// sshd's MaxSessions does (the shell's channel counts).
	MaxSessions int
	// ExecPath, when set, is the PATH that commands of "exec" requests run with (shells keep the server's own). A
	// directory with nothing in it makes any command that starts a program fail, which shows that a command uses only
	// the shell's builtins.
	ExecPath string
	// OnExec, when set, is told the command line of every "exec" request, before it starts, and which connection made
	// it (its index in Server.ExecRequests).
	OnExec func(connection int, line string)
	// History, when set, is written to .bash_history in Root: what a shell history on a real server would hold.
	History string
	// SudoPassword, when set, installs bin/fakesudo in Root: it asks "[sudo] password for <Principal>: " without echo,
	// the way sudo does, and says whether the answer was this password. Nothing is run with any privilege. It also
	// installs bin/fakeagain, which asks for the same password as "Password (again): ".
	SudoPassword string
	// SFTPHold, when set, is a file whose existence pauses SFTP: while it exists, no SFTP request is read (a transfer
	// under way stays under way, its client waiting); once it is removed, SFTP goes on where it was. Shells and other
	// channels are not affected. It lets a test act on a transfer in progress however fast transfers are.
	SFTPHold string
	// Algorithms replaces those of x/crypto's default lists it sets (key exchanges, ciphers, MACs and the signatures
	// accepted from users; not HostKeys, which follow the host key), to stand in for an old or unusual server. Unset:
	// the library's defaults, which put the post-quantum mlkem768x25519-sha256 first.
	Algorithms ssh.Algorithms
}

// Question is something the server asks during a keyboard-interactive login, and the answer it accepts.
type Question struct {
	Prompt string
	// Echo says the answer may be shown while it is typed (a user name, not a password).
	Echo   bool
	Answer string
}

// Server is a running development server and the credentials to reach it.
type Server struct {
	// Addr is where it listens.
	Addr *net.TCPAddr
	// Root is the temporary directory shells start in and SFTP paths are relative to.
	Root string
	// UserKey is the OpenSSH private key of the generated user; UserCert is its certificate (valid for one hour).
	UserKey  string
	UserCert string
	// ExpiredCert is a certificate for the same key whose validity ended an hour ago.
	ExpiredCert string
	// CAPublicKey signed UserCert; HostPublicKey is what the server presents. Both are authorized_keys lines.
	CAPublicKey   string
	HostPublicKey string

	// keepRoot says Root was given by the caller and must survive Close.
	keepRoot bool

	opts     Options
	listener net.Listener
	config   *ssh.ServerConfig

	// shells counts the shells and commands started, for tests of connections that must start none.
	shells atomic.Int64
	// passwords counts the passwords the "password" method was sent, right or wrong.
	passwords atomic.Int64

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	commands []string
	// execs counts the "exec" requests of each connection, in the order the connections were made.
	execs []int
}

// Start generates the keys, creates the sample directory and starts accepting connections.
func Start(opts Options) (*Server, error) {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:0"
	}
	if opts.Principal == "" {
		opts.Principal = "root"
	}
	s := &Server{opts: opts, conns: make(map[net.Conn]struct{})}

	ca, _, err := keptKey(opts.StateDir, "ca_key", false)
	if err != nil {
		return nil, err
	}
	host, _, err := keptKey(opts.StateDir, "host_key", opts.NewHostKey)
	if err != nil {
		return nil, err
	}
	user, userPEM, err := keptKey(opts.StateDir, "id_ed25519", false)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	// Backdated a minute so a slightly slow clock on the other side doesn't refuse it.
	cert, err := signUserCert(ca, user.PublicKey(), opts.Principal, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		return nil, err
	}
	expired, err := signUserCert(ca, user.PublicKey(), opts.Principal, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err != nil {
		return nil, err
	}
	s.UserKey = userPEM
	s.UserCert = cert
	s.ExpiredCert = expired
	s.CAPublicKey = string(ssh.MarshalAuthorizedKey(ca.PublicKey()))
	s.HostPublicKey = string(ssh.MarshalAuthorizedKey(host.PublicKey()))

	checker := &ssh.CertChecker{
		IsUserAuthority: func(authority ssh.PublicKey) bool {
			return bytes.Equal(authority.Marshal(), ca.PublicKey().Marshal())
		},
		// A plain key, however valid, is refused: only the CA's certificates sign in.
		UserKeyFallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New("only certificates signed by this server's CA are accepted")
		},
	}
	s.config = &ssh.ServerConfig{
		PublicKeyCallback: checker.Authenticate,
		BannerCallback:    func(ssh.ConnMetadata) string { return Banner },
	}
	s.config.KeyExchanges = opts.Algorithms.KeyExchanges
	s.config.Ciphers = opts.Algorithms.Ciphers
	s.config.MACs = opts.Algorithms.MACs
	s.config.PublicKeyAuthAlgorithms = opts.Algorithms.PublicKeyAuths
	if opts.Password != "" {
		s.config.PasswordCallback = s.checkPassword
	}
	if len(opts.Questions) > 0 {
		s.config.KeyboardInteractiveCallback = s.askQuestions
	}
	s.config.AddHostKey(host)

	if opts.Root != "" {
		s.keepRoot = true
		if s.Root, err = filepath.EvalSymlinks(opts.Root); err != nil {
			return nil, err
		}
	} else if s.Root, err = sampleDirectory(); err != nil {
		return nil, err
	}
	if err := s.installExtras(); err != nil {
		s.removeRoot()
		return nil, err
	}
	if s.listener, err = net.Listen("tcp", opts.Addr); err != nil {
		s.removeRoot()
		return nil, err
	}
	s.Addr = s.listener.Addr().(*net.TCPAddr)
	go s.accept()
	return s, nil
}

// Close stops the server, drops every connection and removes the sample directory.
func (s *Server) Close() {
	_ = s.listener.Close()
	s.mu.Lock()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.removeRoot()
}

func (s *Server) removeRoot() {
	if !s.keepRoot {
		_ = os.RemoveAll(s.Root)
	}
}

// same compares two secrets without telling, by the time it takes, where they differ.
func same(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// checkPassword is the "password" method: Options.Password for the principal, nothing else.
func (s *Server) checkPassword(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	s.passwords.Add(1)
	if conn.User() != s.opts.Principal || !same(string(password), s.opts.Password) {
		return nil, errors.New("wrong user or password")
	}
	return &ssh.Permissions{}, nil
}

// askQuestions is the "keyboard-interactive" method: every question in its own round, all of them asked before the
// answer is judged, so a wrong first answer is not told apart from a wrong second one.
func (s *Server) askQuestions(conn ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	right := conn.User() == s.opts.Principal
	for _, question := range s.opts.Questions {
		answers, err := challenge("", "", []string{question.Prompt}, []bool{question.Echo})
		if err != nil {
			return nil, err
		}
		if len(answers) != 1 || !same(answers[0], question.Answer) {
			right = false
		}
	}
	if !right {
		return nil, errors.New("wrong user or answers")
	}
	return &ssh.Permissions{}, nil
}

// PasswordAttempts is how many passwords the "password" method has been sent so far, right or wrong.
func (s *Server) PasswordAttempts() int { return int(s.passwords.Load()) }

// signUserCert issues a user certificate for key, valid for principal between the two times.
func signUserCert(ca ssh.Signer, key ssh.PublicKey, principal string, from, until time.Time) (string, error) {
	cert := &ssh.Certificate{
		Key:             key,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           "devsshd-user",
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(from.Unix()),
		ValidBefore:     uint64(until.Unix()),
		Permissions:     ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(cert)), nil
}

// keptKey returns the key stored as name in dir, generating and storing it when there is none or replace is set. With
// an empty dir it always generates and stores nothing.
func keptKey(dir, name string, replace bool) (ssh.Signer, string, error) {
	if dir == "" {
		return newKey()
	}
	file := filepath.Join(dir, name)
	if !replace {
		if stored, err := os.ReadFile(file); err == nil {
			signer, err := ssh.ParsePrivateKey(stored)
			if err != nil {
				return nil, "", fmt.Errorf("read %s: %w", file, err)
			}
			return signer, string(stored), nil
		}
	}
	signer, text, err := newKey()
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		return nil, "", err
	}
	return signer, text, nil
}

func newKey() (ssh.Signer, string, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, "", err
	}
	block, err := ssh.MarshalPrivateKey(private, "devsshd")
	if err != nil {
		return nil, "", err
	}
	return signer, string(pem.EncodeToMemory(block)), nil
}

// sampleDirectory creates the temporary directory with something to look at in a file browser.
func sampleDirectory() (string, error) {
	root, err := os.MkdirTemp("", "devsshd-")
	if err != nil {
		return "", err
	}
	// MkdirTemp may sit behind a symlink (/tmp on macOS); SFTP reports resolved paths.
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	files := []struct {
		name    string
		mode    os.FileMode
		content string
	}{
		{"hello.txt", 0o644, "Hello from devsshd.\n"},
		{"notes/todo.md", 0o644, "# To do\n\n- try the terminal\n- try the file browser\n"},
		{"logs/app.log", 0o640, "2026-01-01T00:00:00Z started\n2026-01-01T00:00:01Z ready\n"},
		{"bin/greet.sh", 0o755, "#!/bin/sh\necho \"hello, ${1:-world}\"\n"},
	}
	for _, file := range files {
		full := filepath.Join(root, file.name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(full, []byte(file.content), file.mode); err != nil {
			return "", err
		}
	}
	if err := os.Mkdir(filepath.Join(root, "empty"), 0o755); err != nil {
		return "", err
	}
	if err := os.Symlink("hello.txt", filepath.Join(root, "hello-link")); err != nil {
		return "", err
	}
	if err := os.Symlink("notes", filepath.Join(root, "notes-link")); err != nil {
		return "", err
	}
	return root, nil
}

func (s *Server) accept() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go func() {
			s.serve(conn)
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		}()
	}
}

func (s *Server) serve(conn net.Conn) {
	sshConn, channels, requests, err := ssh.NewServerConn(conn, s.config)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go s.globalRequests(requests)
	var open atomic.Int64
	s.mu.Lock()
	connection := len(s.execs)
	s.execs = append(s.execs, 0)
	s.mu.Unlock()
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		if s.opts.MaxSessions > 0 && open.Load() >= int64(s.opts.MaxSessions) {
			_ = newChannel.Reject(ssh.ResourceShortage, "no more sessions")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		open.Add(1)
		go func() {
			defer open.Add(-1)
			s.session(channel, channelRequests, connection)
		}()
	}
}

// globalRequests answers keepalives the way OpenSSH does: with a failure, which is still an answer.
func (s *Server) globalRequests(requests <-chan *ssh.Request) {
	for request := range requests {
		if s.opts.StallKeepalives && request.Type == "keepalive@openssh.com" {
			continue
		}
		if request.WantReply {
			_ = request.Reply(false, nil)
		}
	}
}

// execRequest is the channel request that runs a command (RFC 4254 section 6.5).
const execRequest = "exec"

// ptyRequest and windowChange are the payloads of the "pty-req" and "window-change" requests (RFC 4254 section 6).
type ptyRequest struct {
	Term                        string
	Cols, Rows, WidthPx, HighPx uint32
	Modes                       string
}

type windowChange struct {
	Cols, Rows, WidthPx, HighPx uint32
}

// Shells is how many shells and commands the server has started so far.
func (s *Server) Shells() int { return int(s.shells.Load()) }

// session serves one session channel: an optional pty, then a shell, a command or the sftp subsystem.
func (s *Server) session(channel ssh.Channel, requests <-chan *ssh.Request, connection int) {
	defer channel.Close()
	state := &sessionState{
		server:     s,
		connection: connection,
		channel:    channel,
		term:       "xterm",
		size:       &pty.Winsize{Cols: 80, Rows: 24},
		done:       make(chan struct{}),
		ended:      make(chan struct{}),
	}
	defer close(state.ended)
	defer state.closeTerminal()
	for {
		select {
		case <-state.done:
			return
		case request, open := <-requests:
			if !open {
				return
			}
			state.handle(request)
		}
	}
}

// sessionState is what one session channel has been asked for so far.
type sessionState struct {
	server *Server
	// connection is the index of the connection the channel belongs to (Server.ExecRequests).
	connection int
	channel    ssh.Channel
	wantPty    bool
	term       string
	size       *pty.Winsize
	// terminal is the pty's controlling side once a shell runs in one.
	terminal *os.File
	started  bool
	// done is closed when what was started has ended; ended when the channel has (its client closed it or went
	// away, or the server closed).
	done  chan struct{}
	ended chan struct{}
}

func (st *sessionState) closeTerminal() {
	if st.terminal != nil {
		_ = st.terminal.Close()
	}
}

func reply(request *ssh.Request, ok bool) {
	if request.WantReply {
		_ = request.Reply(ok, nil)
	}
}

// handle answers one request on the channel.
func (st *sessionState) handle(request *ssh.Request) {
	switch request.Type {
	case "pty-req":
		reply(request, st.ptyRequested(request.Payload))
	case "window-change":
		reply(request, st.windowChanged(request.Payload))
	case "shell", execRequest:
		reply(request, st.run(request))
	case "subsystem":
		st.subsystem(request)
	default:
		// env, agent forwarding and the rest: refused, which clients accept.
		reply(request, false)
	}
}

func (st *sessionState) ptyRequested(data []byte) bool {
	var payload ptyRequest
	if err := ssh.Unmarshal(data, &payload); err != nil {
		return false
	}
	st.wantPty, st.term = true, payload.Term
	st.size = &pty.Winsize{Cols: uint16(payload.Cols), Rows: uint16(payload.Rows)}
	return true
}

func (st *sessionState) windowChanged(data []byte) bool {
	var payload windowChange
	if err := ssh.Unmarshal(data, &payload); err != nil {
		return false
	}
	st.size = &pty.Winsize{Cols: uint16(payload.Cols), Rows: uint16(payload.Rows)}
	if st.terminal != nil {
		_ = pty.Setsize(st.terminal, st.size)
	}
	return true
}

// run starts the shell, or the command of an "exec" request, once per channel. It reports whether it started.
func (st *sessionState) run(request *ssh.Request) bool {
	if st.started {
		return false
	}
	var command struct{ Line string }
	if request.Type == execRequest {
		if err := ssh.Unmarshal(request.Payload, &command); err != nil {
			return false
		}
		st.server.recordExec(st.connection, command.Line)
	}
	cmd := st.server.command(command.Line, st.term)
	var err error
	if st.wantPty {
		st.terminal, err = runInPty(cmd, st.channel, st.size, st.done)
	}
	if !st.wantPty || errors.Is(err, pty.ErrUnsupported) {
		err = runWithPipes(cmd, st.channel, st.done)
	}
	st.started = err == nil
	if st.started {
		st.server.shells.Add(1)
	}
	return st.started
}

// subsystem serves sftp on the channel; it is the only subsystem there is.
func (st *sessionState) subsystem(request *ssh.Request) {
	var payload struct{ Name string }
	if err := ssh.Unmarshal(request.Payload, &payload); err != nil || payload.Name != "sftp" || st.started {
		reply(request, false)
		return
	}
	var channel io.ReadWriteCloser = st.channel
	if hold := st.server.opts.SFTPHold; hold != "" {
		channel = heldChannel{Channel: st.channel, hold: hold, ended: st.ended}
	}
	server, err := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(st.server.Root))
	if err != nil {
		reply(request, false)
		return
	}
	st.started = true
	reply(request, true)
	go func() {
		_ = server.Serve()
		_ = server.Close()
		close(st.done)
	}()
}

// heldChannel is an SFTP channel that is not read while the hold file exists (Options.SFTPHold), until the channel
// ends.
type heldChannel struct {
	ssh.Channel
	hold  string
	ended <-chan struct{}
}

// holdPoll is how often a held channel looks whether its hold file is gone.
const holdPoll = 5 * time.Millisecond

func (h heldChannel) Read(data []byte) (int, error) {
	for {
		if _, err := os.Stat(h.hold); err != nil {
			return h.Channel.Read(data)
		}
		select {
		case <-h.ended:
			// The client closed the channel or went away, or the server closed: no more to read, held or not.
			return 0, io.EOF
		case <-time.After(holdPoll):
		}
	}
}

// The shells a session runs: bash where there is one, sh otherwise and for commands.
const (
	plainShell = "/bin/sh"
	bash       = "/bin/bash"
)

// command is the shell (or `sh -c line` for exec), started in the sample directory.
func (s *Server) command(line, term string) *exec.Cmd {
	shell := plainShell
	if _, err := os.Stat(bash); err == nil {
		shell = bash
	}
	var cmd *exec.Cmd
	switch {
	case line != "":
		cmd = exec.Command(plainShell, "-c", line)
	case shell == bash:
		// No startup files: the prompt and behaviour are the same on every machine.
		cmd = exec.Command(shell, "--noprofile", "--norc")
	default:
		cmd = exec.Command(shell)
	}
	path := os.Getenv("PATH")
	if line != "" && s.opts.ExecPath != "" {
		path = s.opts.ExecPath
	}
	cmd.Dir = s.Root
	cmd.Env = []string{
		"HOME=" + s.Root,
		"PATH=" + path,
		"TERM=" + term,
		"LANG=C.UTF-8",
		"PS1=devsshd$ ",
		"SHELL=" + shell,
	}
	return cmd
}

// recordExec keeps the command line of an "exec" request and tells OnExec.
func (s *Server) recordExec(connection int, line string) {
	s.mu.Lock()
	s.commands = append(s.commands, line)
	s.execs[connection]++
	s.mu.Unlock()
	if s.opts.OnExec != nil {
		s.opts.OnExec(connection, line)
	}
}

// ExecRequests is how many "exec" requests each connection has made, one number per connection in the order they
// were made (connections that made none included).
func (s *Server) ExecRequests() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.execs...)
}

// Commands are the command lines of the "exec" requests so far, in order.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// fakeSudo is bin/fakesudo (Options.SudoPassword); %s is the principal. The right answer is in $HOME/.fakesudo.
const fakeSudo = `#!/bin/sh
# devsshd: asks for a password the way sudo does, and says whether it was the right one. It runs nothing.
# Echo goes off before the prompt, as with sudo, so an answer typed as soon as the prompt shows is never echoed.
stty -echo 2>/dev/null
printf '[sudo] password for %s: '
IFS= read -r answer
stty echo 2>/dev/null
printf '\n'
IFS= read -r expected < "$HOME/.fakesudo"
if [ "$answer" = "$expected" ]; then
	echo "fakesudo: accepted"
else
	echo "Sorry, try again."
	exit 1
fi
`

// fakeAgain is bin/fakeagain (Options.SudoPassword): it asks for the same password with a prompt that the page's
// detection does not know ("Password (again): "), so the page asks the person to confirm before it types there.
const fakeAgain = `#!/bin/sh
# devsshd: asks for a password with a prompt that is not detected, and says whether it was the right one. It runs nothing.
stty -echo 2>/dev/null
printf 'Password (again): '
IFS= read -r answer
stty echo 2>/dev/null
printf '\n'
IFS= read -r expected < "$HOME/.fakesudo"
if [ "$answer" = "$expected" ]; then
	echo "fakeagain: accepted"
else
	echo "fakeagain: wrong"
	exit 1
fi
`

// installExtras writes the history file, fakesudo and fakeagain into Root when the options ask for them.
func (s *Server) installExtras() error {
	if s.opts.History != "" {
		if err := os.WriteFile(filepath.Join(s.Root, ".bash_history"), []byte(s.opts.History), 0o600); err != nil {
			return err
		}
	}
	if s.opts.SudoPassword == "" {
		return nil
	}
	if err := os.WriteFile(filepath.Join(s.Root, ".fakesudo"), []byte(s.opts.SudoPassword+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(s.Root, "bin"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.Root, "bin", "fakesudo"), []byte(fmt.Sprintf(fakeSudo, s.opts.Principal)), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Root, "bin", "fakeagain"), []byte(fakeAgain), 0o755)
}

// runInPty starts cmd on a new pty and copies between it and the channel. done is closed after the exit status has
// been sent.
func runInPty(cmd *exec.Cmd, channel ssh.Channel, size *pty.Winsize, done chan<- struct{}) (*os.File, error) {
	terminal, err := pty.StartWithSize(cmd, size)
	if err != nil {
		return nil, err
	}
	go func() { _, _ = io.Copy(terminal, channel) }()
	go func() {
		// Ends with an error (EIO on linux) when the shell and its children have closed the pty.
		_, _ = io.Copy(channel, terminal)
		sendExitStatus(channel, cmd.Wait())
		close(done)
	}()
	return terminal, nil
}

// runWithPipes starts cmd without a terminal, for clients that asked for none.
func runWithPipes(cmd *exec.Cmd, channel ssh.Channel, done chan<- struct{}) error {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = channel
	cmd.Stderr = channel.Stderr()
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(stdin, channel)
		_ = stdin.Close()
	}()
	go func() {
		sendExitStatus(channel, cmd.Wait())
		close(done)
	}()
	return nil
}

func sendExitStatus(channel ssh.Channel, waitErr error) {
	status := 0
	var exit *exec.ExitError
	if errors.As(waitErr, &exit) {
		status = exit.ExitCode()
		if status < 0 {
			// Killed by a signal: report it the way a shell would.
			status = 255
		}
	} else if waitErr != nil {
		status = 255
	}
	_, _ = channel.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(status)))
}

// WriteCredentials writes what a client needs into dir: id_ed25519 (the user's private key), id_ed25519-cert.pub (its
// certificate), expired-cert.pub (one that has run out, to see how a client says so), ca.pub and host.pub.
func (s *Server) WriteCredentials(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name    string
		mode    os.FileMode
		content string
	}{
		{"id_ed25519", 0o600, s.UserKey},
		{"id_ed25519-cert.pub", 0o644, s.UserCert},
		{"expired-cert.pub", 0o644, s.ExpiredCert},
		{"ca.pub", 0o644, s.CAPublicKey},
		{"host.pub", 0o644, s.HostPublicKey},
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(dir, file.name), []byte(file.content), file.mode); err != nil {
			return fmt.Errorf("write %s: %w", file.name, err)
		}
	}
	return nil
}
