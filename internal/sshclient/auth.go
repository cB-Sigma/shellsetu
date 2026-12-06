package sshclient

import (
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ChallengeKind says who is asking in a Challenge.
type ChallengeKind string

const (
	// ChallengePassword: the server takes a password (SSH's "password" method) and the client has none to send, so
	// it asks for one. The one question is the client's own.
	ChallengePassword ChallengeKind = "password"
	// ChallengeServer: one round of the server's own questions (SSH's "keyboard-interactive" method: a PAM password
	// prompt, a one-time code). Name, Instruction and the questions are the server's text.
	ChallengeServer ChallengeKind = "server"
)

// Question is one thing to answer. Echo says whether the answer may be shown while it is typed.
type Question struct {
	Text string
	Echo bool
}

// Challenge is the AuthPrompt of the contract: questions that are answered together.
type Challenge struct {
	Kind        ChallengeKind
	Name        string
	Instruction string
	Questions   []Question
}

// errLoginStopped ends the handshake when a challenge was not answered; handshakeError says why.
var errLoginStopped = errors.New("login stopped")

// connectClock is the timer that bounds connecting. It stands still while a person is answering a question (the host
// key, a password, a one-time code) and gives the rest at least a second afterwards.
type connectClock struct {
	timer *time.Timer
	left  time.Duration
	since time.Time
}

func (k *connectClock) pause() {
	k.timer.Stop()
	k.left -= time.Since(k.since)
}

func (k *connectClock) resume() {
	k.since = time.Now()
	k.timer.Reset(max(k.left, time.Second))
}

// promptLogin reports whether this connection logs in with a password or by answering the server's questions.
func (c *Conn) promptLogin() bool {
	return c.hasPassword || c.opts.Prompt != nil
}

// authMethods are the ways this connection can log in, in the order they are tried: the key when there is one, then
// a password, then the server's questions. The server chooses among them by what it accepts.
func (c *Conn) authMethods(signer ssh.Signer, clock *connectClock) []ssh.AuthMethod {
	var methods []ssh.AuthMethod
	if signer != nil {
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if c.promptLogin() {
		methods = append(methods,
			ssh.PasswordCallback(func() (string, error) { return c.passwordAnswer(clock) }),
			ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
				return c.serverAnswers(clock, name, instruction, questions, echos)
			}),
		)
	}
	return methods
}

// takePassword hands out the password given in Options, once: after that the connection no longer has it.
func (c *Conn) takePassword() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	password := c.password
	c.password = ""
	return password
}

// passwordAnswer is the password for SSH's "password" method: the one given, or else one asked for now.
func (c *Conn) passwordAnswer(clock *connectClock) (string, error) {
	if password := c.takePassword(); password != "" {
		c.answered.Store(true)
		return password, nil
	}
	answers, err := c.ask(clock, Challenge{Kind: ChallengePassword, Questions: []Question{{Text: "Password"}}})
	if err != nil {
		return "", err
	}
	return answers[0], nil
}

// serverAnswers answers one keyboard-interactive round. A password that was given and has not been sent yet answers
// a round that is a single hidden question (a server that asks for the password through PAM); every other round is
// put to the person. The password is used once: a second such round, or one after the "password" method has already
// sent it, is a different question (a one-time code, or the same one after a refusal).
func (c *Conn) serverAnswers(clock *connectClock, name, instruction string, questions []string, echos []bool) ([]string, error) {
	if len(questions) == 0 {
		// Nothing to answer: the server is saying something (or closing the exchange).
		if text := strings.TrimSpace(strings.TrimSpace(name) + "\n" + strings.TrimSpace(instruction)); text != "" && c.opts.Banner != nil {
			c.callback(func() { c.opts.Banner(text + "\n") })
		}
		return nil, nil
	}
	if len(questions) == 1 && len(echos) == 1 && !echos[0] {
		if password := c.takePassword(); password != "" {
			c.answered.Store(true)
			return []string{password}, nil
		}
	}
	challenge := Challenge{Kind: ChallengeServer, Name: name, Instruction: instruction, Questions: make([]Question, len(questions))}
	for i, text := range questions {
		challenge.Questions[i] = Question{Text: text, Echo: i < len(echos) && echos[i]}
	}
	return c.ask(clock, challenge)
}

// ask puts a challenge to Options.Prompt and waits for the answers; the connect clock stands still meanwhile.
func (c *Conn) ask(clock *connectClock, challenge Challenge) ([]string, error) {
	if c.opts.Prompt == nil {
		c.unanswerable.Store(true)
		return nil, errLoginStopped
	}
	if c.isFinished() {
		return nil, errLoginStopped
	}
	clock.pause()
	answers, ok := c.opts.Prompt(challenge)
	if !ok || len(answers) != len(challenge.Questions) {
		c.cancelled.Store(true)
		return nil, errLoginStopped
	}
	clock.resume()
	c.answered.Store(true)
	return answers, nil
}

// refusedError says why the server let no login method through.
func (c *Conn) refusedError() *Error {
	switch {
	case c.answered.Load():
		return newError(CodePasswordRefused, "%s refused the password or the answers for user %q", c.opts.Host, c.opts.User)
	case c.promptLogin() && !c.keyLogin:
		return newError(CodePasswordUnavailable, "%s does not take a password for user %q", c.opts.Host, c.opts.User)
	default:
		return newError(CodeAuthFailed, "%s refused the key or certificate for user %q", c.opts.Host, c.opts.User)
	}
}
