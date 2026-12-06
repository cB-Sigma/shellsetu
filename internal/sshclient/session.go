package sshclient

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Step is a connection step, reported in this order.
type Step string

// The SSHStep values of the contract.
const (
	StepRelay     Step = "relay"
	StepHandshake Step = "handshake"
	StepHostKey   Step = "hostkey"
	StepAuth      Step = "auth"
	StepShell     Step = "shell"
	StepSFTP      Step = "sftp"
	StepReady     Step = "ready"
)

const (
	defaultTerm    = "xterm-256color"
	defaultTimeout = 20 * time.Second
	// OpenSSH's ServerAliveInterval idea: ask every 30 s, give up when an answer takes 30 s.
	defaultKeepaliveInterval = 30 * time.Second
	defaultKeepaliveTimeout  = 30 * time.Second
	keepaliveRequest         = "keepalive@openssh.com"

	// readSize is one read of shell output; maxDataChunk is the most handed to Data at once.
	readSize     = 32 << 10
	maxDataChunk = 64 << 10
	// mergeWindow is how long streaming output is collected before it is handed over (see pumpOutput).
	mergeWindow = 4 * time.Millisecond
	// streamingChunk is the size from which a delivery counts as streaming output: smaller ones (an echo, a prompt)
	// never make the next one wait for mergeWindow.
	streamingChunk = 4 << 10
	// exitGrace is how long after the shell's channel closed without an exit status the transport gets to show that
	// it died too, which makes it a lost connection rather than an exit.
	exitGrace = 300 * time.Millisecond
)

// Options is ConnectOptions of the contract, with the transport abstracted: Dial opens the byte stream to the server's
// SSH port (the relay's WebSocket in the browser, TCP in tests).
type Options struct {
	Dial func(ctx context.Context) (net.Conn, error)
	Host string
	User string
	// Identity is the key (and certificate) to log in with. It may be left empty when Password or Prompt is set:
	// the connection then logs in without a key.
	Identity Identity
	// Password, when set, is sent to a server that takes passwords, and answers a server whose own questions are a
	// single hidden one (see serverAnswers). It is used once and not kept after the handshake.
	Password string
	Term     string
	Cols     int
	Rows     int
	// Command, when set, is run in place of a login shell (SSH's "exec" request): the connection ends when it
	// exits, with its exit status, as a shell's does. Used by the command-line client (cmd/shellsetu); the page never
	// sets it.
	Command string
	// Pty asks for a terminal for Command, as `ssh -t` does. A shell always gets one; a command gets none unless
	// this is set, so its output is the program's bytes as they are.
	Pty bool
	// NoShell makes this a connection for files only: no session channel, pty or shell is opened. SFTP is opened
	// while connecting instead (StepSFTP takes the place of StepShell), Data is never called, and the connection
	// lives until it is closed or the transport ends.
	NoShell bool
	// Timeout covers Dial, the handshake, authentication and starting the shell, except the time HostKey takes
	// (a person may be reading a fingerprint). Zero means 20 s.
	Timeout time.Duration
	// KeepaliveInterval and KeepaliveTimeout default to 30 s each.
	KeepaliveInterval time.Duration
	KeepaliveTimeout  time.Duration

	// Callbacks are called one at a time, never after Close. HostKey and Prompt may block; the others must return
	// quickly. Step, HostKey, Data and Close are required.
	Step    func(Step)
	HostKey func(HostKey) bool
	// Prompt, when set, lets the connection log in by asking: for a password the server takes and none was given,
	// and for whatever the server itself asks (keyboard-interactive). It returns one answer per question and true,
	// or false when the person gave none, which stops the connection with auth_cancelled.
	Prompt func(Challenge) ([]string, bool)
	Banner func(string)
	// Algorithms, when set, is told what the handshake agreed on (key exchange, host key, ciphers), once the login
	// has succeeded and before the shell or SFTP starts, and again whenever a re-key agreed on something else (it is
	// looked at with every keepalive).
	Algorithms func(Algorithms)
	Data       func([]byte)
	// Stderr, when set, receives the server's standard error, which Data then does not: for a caller that keeps
	// the two apart (a command whose output is read by a program). Unset, both go to Data in arrival order, as a
	// terminal shows them.
	Stderr  func([]byte)
	Latency func(time.Duration)
	Close   func(*Error)

	// clock is the time keepalives are judged by: the real one unless a test sets it.
	clock clock
}

// Conn is one SSH connection with its shell (or, with NoShell, with SFTP only): SSHConnection of the contract.
//
// Its methods never block on the network and never wait for a callback to return, so a callback may call them (in the
// browser a callback and a method run on the same thread).
type Conn struct {
	opts   Options
	ctx    context.Context
	cancel context.CancelFunc

	// callbacks serialises the callbacks and guards finished, so nothing is called after Close.
	callbacks sync.Mutex
	finished  bool
	finishing sync.Once

	mu        sync.Mutex
	transport net.Conn
	client    *ssh.Client
	cols      int
	rows      int
	input     []byte
	// inputClosed: CloseInput was called; once input is sent, the server is told there is no more (EOF).
	inputClosed bool
	// resumed is non-nil while output is paused, and closed on resume.
	resumed chan struct{}
	// algorithms is what Algorithms was told last.
	algorithms Algorithms

	ready    atomic.Bool
	timedOut atomic.Bool
	rejected atomic.Bool

	// How this connection logs in (auth.go). password is the one from Options until it has been sent (guarded by
	// mu); answered says a password or an answer went to the server.
	keyLogin     bool
	hasPassword  bool
	password     string
	answered     atomic.Bool
	cancelled    atomic.Bool
	unanswerable atomic.Bool
	// work wakes the shell's control loop: input to send or a new size.
	work chan struct{}

	sftpMu sync.Mutex
	sftp   *SFTP

	// live is what keepalives judge the connection by (liveness.go).
	live *liveness
}

// Connect starts connecting and returns at once; progress and the result arrive through the callbacks.
func Connect(opts Options) *Conn {
	if opts.Term == "" {
		opts.Term = defaultTerm
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = defaultKeepaliveInterval
	}
	if opts.KeepaliveTimeout <= 0 {
		opts.KeepaliveTimeout = defaultKeepaliveTimeout
	}
	if opts.clock == nil {
		opts.clock = realClock{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Conn{opts: opts, ctx: ctx, cancel: cancel, cols: opts.Cols, rows: opts.Rows, work: make(chan struct{}, 1), live: newLiveness(opts.clock)}
	go c.run()
	return c
}

// run takes the connection from nothing to a finished session. Every way out goes through finish.
func (c *Conn) run() {
	// Without a key the connection logs in with a password or the server's questions, when it was given either.
	c.hasPassword = c.opts.Password != ""
	c.keyLogin = strings.TrimSpace(c.opts.Identity.PrivateKey) != "" || !c.promptLogin()
	var signer ssh.Signer
	var identityErr *Error
	if c.keyLogin {
		signer, identityErr = loginSigner(c.opts.Identity)
	}
	// Only the parsed signer is used from here on. The key text and its passphrase are let go, so a connection (and
	// each reconnect attempt is one) does not hold them for as long as it lives, after the page forgot the identity.
	// The password moves to where it is taken from once, and is dropped when the handshake is over.
	c.opts.Identity = Identity{}
	c.mu.Lock()
	c.password = c.opts.Password
	c.mu.Unlock()
	c.opts.Password = ""
	defer c.takePassword()
	if identityErr != nil {
		c.finish(identityErr)
		return
	}

	// The timer cuts a stuck step short by closing the transport under it.
	started := time.Now()
	dialCtx, cancelDial := context.WithCancel(c.ctx)
	defer cancelDial()
	timer := time.AfterFunc(c.opts.Timeout, func() {
		c.timedOut.Store(true)
		cancelDial()
		c.abort()
	})
	defer timer.Stop()

	c.step(StepRelay)
	transport, failure := c.dial(dialCtx)
	if failure != nil {
		c.finish(failure)
		return
	}

	c.step(StepHandshake)
	config := c.clientConfig(signer, &connectClock{timer: timer, left: c.opts.Timeout, since: started})
	sshConn, channels, requests, err := ssh.NewClientConn(heardConn{Conn: transport, live: c.live}, c.opts.Host, config)
	c.takePassword()
	if err != nil {
		c.finish(c.handshakeError(err))
		return
	}
	c.reportAlgorithms(sshConn)
	client := ssh.NewClient(sshConn, channels, requests)
	c.mu.Lock()
	c.client = client
	c.mu.Unlock()

	if c.opts.NoShell {
		c.runFiles(client, timer)
		return
	}
	c.step(StepShell)
	shell, err := c.startShell(client)
	if err != nil {
		c.finish(c.startError(err, "start a shell"))
		return
	}
	timer.Stop()
	c.ready.Store(true)
	c.step(StepReady)
	c.serve(client, shell)
}

// loginSigner is the signer a key login signs with: the identity's, never signing with SHA-1.
func loginSigner(identity Identity) (ssh.Signer, *Error) {
	signer, _, failure := ParseIdentity(identity)
	if failure != nil {
		return nil, failure
	}
	restricted, err := withoutSHA1Signatures(signer)
	if err != nil {
		return nil, newError(CodeBadIdentity, "the key can't be used: %v", err)
	}
	return restricted, nil
}

// runFiles is the rest of run for a connection without a shell: SFTP is opened as the last connection step, so a
// server that offers none says so while connecting, and the connection then lives until the transport ends.
func (c *Conn) runFiles(client *ssh.Client, timer *time.Timer) {
	c.step(StepSFTP)
	if err := c.startSFTP(client); err != nil {
		c.finish(c.startError(err, "start SFTP"))
		return
	}
	timer.Stop()
	c.ready.Store(true)
	c.step(StepReady)
	go c.keepalive()
	_ = client.Wait()
	c.finish(lostError(c.closeCode()))
}

// dial opens the transport through the relay and keeps it where abort finds it.
func (c *Conn) dial(ctx context.Context) (net.Conn, *Error) {
	transport, err := c.opts.Dial(ctx)
	if err != nil {
		if c.timedOut.Load() {
			return nil, newError(CodeRelayUnreachable, "the relay did not answer in time")
		}
		return nil, withCode(err, CodeRelayUnreachable)
	}
	c.mu.Lock()
	c.transport = transport
	c.mu.Unlock()
	if c.ctx.Err() != nil || c.timedOut.Load() {
		// close() or the timer fired while Dial was returning and found no transport to close.
		_ = transport.Close()
		return nil, newError(CodeRelayUnreachable, "the relay did not answer in time")
	}
	return transport, nil
}

// clientConfig is the handshake's configuration. The clock that bounds connecting stands still while the host key
// question, or a question of the login, is open.
func (c *Conn) clientConfig(signer ssh.Signer, clock *connectClock) *ssh.ClientConfig {
	return withAlgorithms(&ssh.ClientConfig{
		User: c.opts.User,
		Auth: c.authMethods(signer, clock),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			c.step(StepHostKey)
			if c.isFinished() {
				return errors.New("closed")
			}
			clock.pause()
			accepted := c.opts.HostKey(describeHostKey(c.opts.Host, key))
			if !accepted {
				c.rejected.Store(true)
				return errors.New("host key rejected")
			}
			clock.resume()
			c.step(StepAuth)
			return nil
		},
		BannerCallback: func(message string) error {
			if c.opts.Banner != nil && message != "" {
				c.callback(func() { c.opts.Banner(message) })
			}
			return nil
		},
	})
}

// reportAlgorithms tells Algorithms what the last key exchange of sshConn agreed on, when that is not what it was
// told last: after the handshake, and again when a re-key agreed on something else (checked with every keepalive).
func (c *Conn) reportAlgorithms(sshConn ssh.Conn) {
	if c.opts.Algorithms == nil {
		return
	}
	agreed, ok := negotiated(sshConn)
	if !ok {
		return
	}
	c.mu.Lock()
	changed := c.algorithms != agreed
	c.algorithms = agreed
	c.mu.Unlock()
	if changed {
		c.callback(func() { c.opts.Algorithms(agreed) })
	}
}

// serve runs the started shell until it ends, and reports how it ended.
func (c *Conn) serve(client *ssh.Client, shell *shell) {
	transportDead := make(chan struct{})
	go func() {
		_ = client.Wait()
		close(transportDead)
	}()
	outputDone := make(chan struct{})
	go func() {
		c.pumpStreams(shell.stdout, shell.stderr)
		close(outputDone)
	}()
	go c.control(shell)
	go c.keepalive()

	exit := shell.session.Wait()
	var exitErr *ssh.ExitError
	switch {
	case exit == nil:
		c.finishExited(outputDone, 0, true)
	case errors.As(exit, &exitErr):
		c.finishExited(outputDone, exitErr.ExitStatus(), true)
	default:
		// The channel closed without an exit status: the transport died (the usual case), or the server ended the
		// shell without reporting one.
		select {
		case <-transportDead:
			c.finish(lostError(c.closeCode()))
		case <-time.After(exitGrace):
			c.finishExited(outputDone, 0, false)
		}
	}
}

// finishExited reports the shell's exit once the output it wrote has been delivered (or close() was called).
func (c *Conn) finishExited(outputDone <-chan struct{}, status int, reported bool) {
	select {
	case <-outputDone:
	case <-c.ctx.Done():
	}
	exited := newError(CodeExited, "the remote shell exited")
	if reported {
		exited.ExitStatus = &status
	}
	c.finish(exited)
}

type shell struct {
	session *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  io.Reader
	// cols and rows are the size the server was last told.
	cols, rows int
}

func (c *Conn) startShell(client *ssh.Client) (*shell, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	sh := &shell{session: session}
	if sh.stdin, err = session.StdinPipe(); err != nil {
		return nil, err
	}
	if sh.stdout, err = session.StdoutPipe(); err != nil {
		return nil, err
	}
	if sh.stderr, err = session.StderrPipe(); err != nil {
		return nil, err
	}
	// The latest size, including a resize that arrived while connecting.
	c.mu.Lock()
	sh.cols, sh.rows = c.cols, c.rows
	c.mu.Unlock()
	// The server's defaults are right for nearly everything; these only make sure of echo, UTF-8 aware line editing
	// (backspace over a multi-byte character) and a speed programs don't treat as a slow line.
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.IUTF8:         1,
		ssh.TTY_OP_ISPEED: 38400,
		ssh.TTY_OP_OSPEED: 38400,
	}
	if c.opts.Command == "" || c.opts.Pty {
		if err := session.RequestPty(c.opts.Term, sh.rows, sh.cols, modes); err != nil {
			return nil, err
		}
	}
	if c.opts.Command != "" {
		return sh, session.Start(c.opts.Command)
	}
	return sh, session.Shell()
}

// resize tells the server the terminal's size when it is not the one it was last told.
func (sh *shell) resize(cols, rows int) error {
	if cols == sh.cols && rows == sh.rows {
		return nil
	}
	if err := sh.session.WindowChange(rows, cols); err != nil {
		return err
	}
	sh.cols, sh.rows = cols, rows
	return nil
}

// endInput tells the server there is no more input, once: everything written before CloseInput has been sent.
func (sh *shell) endInput() {
	if sh.stdin != nil {
		_ = sh.stdin.Close()
		sh.stdin = nil
	}
}

// control sends keystrokes and size changes to the shell, in order, off the caller's thread.
func (c *Conn) control(sh *shell) {
	for {
		c.mu.Lock()
		input := c.input
		c.input = nil
		cols, rows := c.cols, c.rows
		closing := c.inputClosed
		c.mu.Unlock()

		if err := sh.resize(cols, rows); err != nil {
			return
		}
		if len(input) > 0 {
			if _, err := sh.stdin.Write(input); err != nil {
				return
			}
			continue
		}
		if closing {
			sh.endInput()
		}
		select {
		case <-c.work:
		case <-c.ctx.Done():
			return
		}
	}
}

// pumpStreams delivers the shell's output until it ends: both streams to Data in arrival order, or, when Stderr is
// set, standard error there and standard output to Data.
func (c *Conn) pumpStreams(stdout, stderr io.Reader) {
	if c.opts.Stderr == nil {
		c.pumpOutput(c.opts.Data, stdout, stderr)
		return
	}
	var pumps sync.WaitGroup
	pumps.Go(func() { c.pumpOutput(c.opts.Data, stdout) })
	pumps.Go(func() { c.pumpOutput(c.opts.Stderr, stderr) })
	pumps.Wait()
}

// pumpOutput delivers what the sources give to sink in arrival order until all of them end. While paused nothing is
// read, so SSH's channel window (2 MiB) fills and the server stops sending.
//
// Output is merged into chunks of at most maxDataChunk. Interactive output goes out at once, so typing feels
// immediate; while output is streaming (see mergeWaits) the pump collects for up to mergeWindow first, which turns a
// flood of small SSH packets into a few large calls.
func (c *Conn) pumpOutput(sink func([]byte), sources ...io.Reader) {
	chunks := make(chan []byte, 4)
	var readers sync.WaitGroup
	for _, source := range sources {
		readers.Go(func() { c.readOutput(source, chunks) })
	}
	go func() {
		readers.Wait()
		close(chunks)
	}()

	var delivered time.Time
	last := 0
	for chunk := range chunks {
		// While output is streaming, wait up to mergeWindow for more; otherwise take only what is already here.
		var window <-chan time.Time
		if mergeWaits(last, time.Since(delivered)) {
			window = time.After(mergeWindow)
		} else {
			// Let the readers queue what has already arrived.
			runtime.Gosched()
		}
		merged := mergeChunks(chunk, chunks, window)
		c.deliver(sink, merged)
		delivered = time.Now()
		last = len(merged)
	}
}

// mergeWaits says whether the next output waits up to mergeWindow for more: only while output is streaming, which is
// a large delivery (streamingChunk or more) under mergeWindow ago. After a small one (the echo of a key, a prompt) the
// next goes out at once: in the browser a timer started after a key is held back until the next frame
// (Chromium's DeferRendererTasksAfterInput), so waiting there would draw the echo a frame or more late.
func mergeWaits(lastDelivery int, since time.Duration) bool {
	return lastDelivery >= streamingChunk && since < mergeWindow
}

// readOutput reads one of the shell's streams into chunks until it ends, and nothing while output is paused.
func (c *Conn) readOutput(source io.Reader, chunks chan<- []byte) {
	for {
		c.waitWhilePaused()
		buffer := make([]byte, readSize)
		n, err := source.Read(buffer)
		if n > 0 {
			chunks <- buffer[:n]
		}
		if err != nil {
			return
		}
	}
}

// mergeChunks appends to chunk the output that follows it, until it holds maxDataChunk or nothing more is to be had.
func mergeChunks(chunk []byte, chunks <-chan []byte, window <-chan time.Time) []byte {
	for len(chunk) < maxDataChunk {
		more, open := nextChunk(chunks, window)
		if !open {
			break
		}
		chunk = append(chunk, more...)
	}
	return chunk
}

// nextChunk takes a chunk that is already queued, or else waits for one until the window ends (not at all without a
// window). It reports false when there was none, or when the output has ended.
func nextChunk(chunks <-chan []byte, window <-chan time.Time) ([]byte, bool) {
	select {
	case more, open := <-chunks:
		return more, open
	default:
	}
	if window == nil {
		return nil, false
	}
	select {
	case more, open := <-chunks:
		return more, open
	case <-window:
		return nil, false
	}
}

// deliver hands output to sink in parts of at most maxDataChunk, waiting while output is paused.
func (c *Conn) deliver(sink func([]byte), chunk []byte) {
	for len(chunk) > 0 {
		part := chunk[:min(len(chunk), maxDataChunk)]
		chunk = chunk[len(part):]
		c.waitWhilePaused()
		c.callback(func() { sink(part) })
	}
}

// waitWhilePaused returns once output isn't paused, or the connection is over.
func (c *Conn) waitWhilePaused() {
	for {
		c.mu.Lock()
		resumed := c.resumed
		c.mu.Unlock()
		if resumed == nil {
			return
		}
		select {
		case <-resumed:
		case <-c.ctx.Done():
			return
		}
	}
}

// keepalive measures a round trip right away and then every KeepaliveInterval, and at once when the page comes back
// into view. ping ends the connection when the server stops answering.
func (c *Conn) keepalive() {
	for {
		latency, measured, err := c.ping()
		if err != nil {
			return
		}
		if measured && c.opts.Latency != nil {
			c.callback(func() { c.opts.Latency(latency) })
		}
		if client := c.sshClient(); client != nil {
			c.reportAlgorithms(client.Conn)
		}
		if !c.nextKeepalive() {
			return
		}
	}
}

// nextKeepalive waits until the next keepalive is due: KeepaliveInterval, or less when the page comes back into view.
// It reports false when the connection is over.
func (c *Conn) nextKeepalive() bool {
	interval := c.opts.clock.After(c.opts.KeepaliveInterval)
	for {
		_, changed := c.live.isHidden()
		select {
		case <-interval:
			return true
		case <-changed:
			if hidden, _ := c.live.isHidden(); !hidden {
				return true
			}
		case <-c.ctx.Done():
			return false
		}
	}
}

// SetHidden says whether the page that shows the connection is hidden (a background tab, a minimised window). While
// it is, keepalives are still sent but their timeouts stand still; when it comes back, one is sent at once and the
// timeouts go on where they stopped. A connection nobody calls this for (the command-line client) is never hidden.
func (c *Conn) SetHidden(hidden bool) {
	c.live.setHidden(hidden)
}

// Ping measures one keepalive round trip. No answer within KeepaliveTimeout closes the connection with
// keepalive_timeout. (OpenSSH answers this request with a failure, which is still an answer.) The timeout is judged
// by the time since the server was last heard from (any bytes count), counts only while the page is in view, and
// starts afresh when the client was not running for a while (see resumeSlack).
func (c *Conn) Ping() (time.Duration, *Error) {
	latency, _, failure := c.ping()
	return latency, failure
}

// ping is Ping, and whether the round trip is a measurement of the path: false when the page was hidden or the client
// stopped while it was waiting.
func (c *Conn) ping() (time.Duration, bool, *Error) {
	client := c.sshClient()
	if client == nil {
		return 0, false, newError(CodeError, "not connected yet")
	}
	// The round trip is measured on the monotonic clock; the timeout is judged by liveness.
	started := time.Now()
	answered := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest(keepaliveRequest, true, nil)
		answered <- err
	}()
	measured, failure := c.awaitAnswer(answered, c.live.visibleNow())
	if failure != nil {
		if failure.Code == CodeKeepaliveTimeout {
			c.finish(failure)
		}
		return 0, false, failure
	}
	return time.Since(started), measured, nil
}

// awaitAnswer waits for a keepalive sent at the visible time sent to be answered. It returns whether nothing
// interrupted the wait (the page stayed in view, the client kept running), or why there was no answer:
// keepalive_timeout, connection_lost or closed.
func (c *Conn) awaitAnswer(answered <-chan error, sent time.Duration) (bool, *Error) {
	timeout := c.opts.KeepaliveTimeout
	since := sent
	measured := true
	for {
		hidden, changed, left := c.live.view(since, timeout)
		var deadline <-chan time.Time
		var due time.Time
		if !hidden {
			due = c.opts.clock.Now().Add(max(0, left))
			deadline = c.opts.clock.After(max(0, left))
		}
		select {
		case err := <-answered:
			if err != nil {
				return false, lostError(c.closeCode())
			}
			return measured, nil
		case <-changed:
			measured = false
		case <-deadline:
			resumed, wasResumed, lost := c.judge(since, due)
			if lost {
				return false, newError(CodeKeepaliveTimeout, "the server has not answered for %d seconds", int(timeout.Seconds()))
			}
			if wasResumed {
				since, measured = resumed, false
			}
		case <-c.ctx.Done():
			return false, newError(CodeClosed, "the connection is closed")
		}
	}
}

// judge decides, when a keepalive's deadline (due, on the wall clock) fired, whether the server is lost. A deadline
// that fired more than resumeSlack late shows the client itself was not running (a frozen tab, a computer that slept):
// the wait starts again from now, whose visible time judge returns with wasResumed. Else the server is lost when
// nothing was heard since the deadline was worked out and the page is still in view.
func (c *Conn) judge(since time.Duration, due time.Time) (resumed time.Duration, wasResumed, lost bool) {
	if c.opts.clock.Now().Sub(due) > resumeSlack {
		return c.live.visibleNow(), true, false
	}
	hidden, _, left := c.live.view(since, c.opts.KeepaliveTimeout)
	return 0, false, !hidden && left <= 0
}

// Write queues keystrokes for the shell. Before the shell is ready, and without a shell, they are dropped.
func (c *Conn) Write(data []byte) {
	if c.opts.NoShell || !c.ready.Load() || len(data) == 0 {
		return
	}
	c.mu.Lock()
	if !c.inputClosed {
		c.input = append(c.input, data...)
	}
	c.mu.Unlock()
	c.wake()
}

// CloseInput says there is no more input: once what Write queued has been sent, the server is told (EOF), as a
// command reading its standard input to the end needs. Writes after it are dropped.
func (c *Conn) CloseInput() {
	c.mu.Lock()
	c.inputClosed = true
	c.mu.Unlock()
	c.wake()
}

// Resize sets the terminal size. Before the shell is ready the size is kept and used when it starts.
func (c *Conn) Resize(cols, rows int) {
	if cols < 1 || rows < 1 {
		return
	}
	c.mu.Lock()
	c.cols, c.rows = cols, rows
	c.mu.Unlock()
	c.wake()
}

func (c *Conn) wake() {
	select {
	case c.work <- struct{}{}:
	default:
	}
}

// SetPaused stops (true) or resumes (false) the delivery of shell output.
func (c *Conn) SetPaused(paused bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case paused && c.resumed == nil:
		c.resumed = make(chan struct{})
	case !paused && c.resumed != nil:
		close(c.resumed)
		c.resumed = nil
	}
}

// Close ends the session; Close of the callbacks is called with code "closed". It returns at once.
func (c *Conn) Close() {
	go c.finish(newError(CodeClosed, "closed"))
}

// finish ends the connection for reason. Only the first call counts: it calls Close, after which no callback runs,
// and releases everything.
func (c *Conn) finish(reason *Error) {
	c.finishing.Do(func() {
		// The context ends before Close is called, so nothing the caller does from then on (SFTP, exec) finds the
		// connection still open.
		c.cancel()
		c.callbacks.Lock()
		c.finished = true
		c.opts.Close(reason)
		c.callbacks.Unlock()

		c.sftpMu.Lock()
		if c.sftp != nil {
			c.sftp.shutdown()
		}
		c.sftpMu.Unlock()
		c.abort()
	})
}

// abort closes the SSH client and the transport, which unblocks whatever is waiting on them.
func (c *Conn) abort() {
	c.mu.Lock()
	client, transport := c.client, c.transport
	c.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
	if transport != nil {
		_ = transport.Close()
	}
}

// callback runs one callback, unless the connection has finished.
func (c *Conn) callback(call func()) {
	c.callbacks.Lock()
	defer c.callbacks.Unlock()
	if !c.finished {
		call()
	}
}

func (c *Conn) isFinished() bool {
	c.callbacks.Lock()
	defer c.callbacks.Unlock()
	return c.finished
}

func (c *Conn) step(step Step) {
	c.callback(func() { c.opts.Step(step) })
}

func (c *Conn) sshClient() *ssh.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client
}

func (c *Conn) closeCode() int {
	c.mu.Lock()
	transport := c.transport
	c.mu.Unlock()
	if coder, ok := transport.(CloseCoder); ok {
		return coder.CloseCode()
	}
	return 0
}

// handshakeError names why ssh.NewClientConn failed, most specific reason first.
func (c *Conn) handshakeError(err error) *Error {
	// No algorithm in common comes before the host key and the login: nothing else can have gone wrong yet.
	if outdated := c.outdated(err); outdated != nil {
		return outdated
	}
	closeCode := c.closeCode()
	switch {
	case c.rejected.Load():
		return newError(CodeHostKeyRejected, "the host key of %s was not accepted", c.opts.Host)
	case c.cancelled.Load():
		return newError(CodeAuthCancelled, "the login to %s was stopped before its question was answered", c.opts.Host)
	case c.unanswerable.Load():
		return newError(CodeAuthCancelled, "%s asked a question and this connection has no way to put it to anyone", c.opts.Host)
	case c.timedOut.Load():
		return newError(CodeHandshakeFailed, "%s did not complete the SSH handshake in time", c.opts.Host)
	case strings.Contains(err.Error(), "unable to authenticate"):
		return c.refusedError()
	case closeCode == RelayTargetUnreachable:
		return newError(CodeTargetUnreachable, "the relay can't reach the SSH port of %s", c.opts.Host)
	case closeCode == RelayNotSSHServer:
		return newError(CodeNotSSHServer, "the port the relay dialled for %s does not answer as an SSH server, and the relay carries only SSH", c.opts.Host)
	case closeCode == RelayNotSSHClient:
		return newError(CodeHandshakeFailed, "the relay did not take this client's first bytes for SSH")
	case closeCode == RelaySSHTimeout:
		return newError(CodeHandshakeFailed, "%s did not start the SSH handshake in time", c.opts.Host)
	case closeCode == RelayTargetClosed:
		return newError(CodeHandshakeFailed, "%s closed the connection during the SSH handshake", c.opts.Host)
	case closeCode == RelayAccessEnded || closeCode == RelayAccessUnknown:
		return lostError(closeCode)
	case closeCode != 0:
		return newError(CodeRelayUnreachable, "%s", lostMessage(closeCode))
	default:
		return newError(CodeHandshakeFailed, "the SSH handshake with %s failed: %s", c.opts.Host, trimLibraryPrefix(err))
	}
}

// outdated is the error for a server that offers only what this client dropped (SHA-1 key exchange, MACs or host
// key signatures, or only ssh-rsa signatures for an RSA key), or nil when that is not why the handshake failed. It
// is decided from x/crypto's own findings (its negotiation error, its own message), never from the server's words.
func (c *Conn) outdated(err error) *Error {
	if strings.HasPrefix(err.Error(), sha1OnlySignatures) {
		return newError(CodeOutdatedServer, "%s only accepts outdated ssh-rsa (SHA-1) signatures from an RSA key, which are no longer made: its SSH server needs updating, or log in with an Ed25519 or ECDSA key", c.opts.Host)
	}
	what, offered, ok := outdatedOnly(err)
	if !ok {
		return nil
	}
	return newError(CodeOutdatedServer, "%s only offers outdated %s (%s), which is not secure enough and is no longer accepted: its SSH server needs updating",
		c.opts.Host, what, strings.Join(offered, ", "))
}

// startError names why the last connection step (what: "start a shell" or "start SFTP") failed after a successful
// login.
func (c *Conn) startError(err error, what string) *Error {
	if c.timedOut.Load() {
		return newError(CodeError, "%s did not %s in time", c.opts.Host, what)
	}
	var open *ssh.OpenChannelError
	if errors.As(err, &open) {
		return newError(CodeError, "%s refused to open a session: %s", c.opts.Host, open.Message)
	}
	if closeCode := c.closeCode(); closeCode != 0 || errors.Is(err, io.EOF) {
		return lostError(closeCode)
	}
	return newError(CodeError, "%s refused to %s: %s", c.opts.Host, what, trimLibraryPrefix(err))
}

// withCode keeps a transport's own *Error and gives anything else the code.
func withCode(err error, code Code) *Error {
	var typed *Error
	if errors.As(err, &typed) {
		return typed
	}
	return &Error{Code: code, Message: err.Error()}
}

func trimLibraryPrefix(err error) string {
	message := err.Error()
	message = strings.TrimPrefix(message, "ssh: handshake failed: ")
	return strings.TrimPrefix(message, "ssh: ")
}
