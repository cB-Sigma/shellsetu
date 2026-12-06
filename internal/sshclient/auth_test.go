package sshclient

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

const (
	testPassword = "correct horse"
	testCode     = "424242"
)

// asker is an Options.Prompt that records what it was asked and answers from a script: one entry per challenge.
type asker struct {
	mu      sync.Mutex
	asked   []Challenge
	answers [][]string
}

func (a *asker) prompt(challenge Challenge) ([]string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, challenge)
	if len(a.answers) == 0 {
		return nil, false
	}
	answer := a.answers[0]
	a.answers = a.answers[1:]
	return answer, answer != nil
}

func (a *asker) challenges() []Challenge {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.asked)
}

// withoutKey makes a connection log in with a password and/or by being asked, and with no key.
func withoutKey(password string, ask *asker) func(*Options) {
	return func(o *Options) {
		o.Identity = Identity{}
		o.Password = password
		if ask != nil {
			o.Prompt = ask.prompt
		}
	}
}

// twoQuestions is a server that asks for the password and then for a one-time code, as PAM would.
func twoQuestions() devsshd.Options {
	return devsshd.Options{Questions: []devsshd.Question{{Prompt: "Password: ", Answer: testPassword}, {Prompt: "Verification code: ", Echo: true, Answer: testCode}}}
}

func TestPasswordLogin(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	ask := &asker{}
	conn, rec := connect(t, server, withoutKey(testPassword, ask))
	waitReady(t, rec)
	if got := ask.challenges(); len(got) != 0 {
		t.Errorf("a given password was asked for again: %+v", got)
	}
	if server.PasswordAttempts() != 1 {
		t.Errorf("the server was sent %d passwords, want 1", server.PasswordAttempts())
	}
	conn.mu.Lock()
	kept := conn.password
	conn.mu.Unlock()
	if kept != "" || conn.opts.Password != "" {
		t.Error("a connected session still holds the password it was given")
	}
	conn.Write([]byte("echo logged-$((40+2))\n"))
	waitFor(t, "shell output", func() bool { return strings.Contains(rec.text(), "logged-42") })
}

// A Files tab logs in the same way and starts no shell.
func TestPasswordLoginWithoutAShell(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	conn, rec := connect(t, server, func(o *Options) {
		withoutKey(testPassword, nil)(o)
		o.NoShell = true
	})
	waitReady(t, rec)
	files, failure := conn.SFTP()
	if failure != nil {
		t.Fatal(failure)
	}
	if _, failure := files.Home(); failure != nil {
		t.Fatal(failure)
	}
	if server.Shells() != 0 {
		t.Error("a files-only password login started a shell")
	}
}

// Without a password the client asks for one itself when the server takes passwords.
func TestPasswordIsAskedForWhenNoneWasGiven(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	ask := &asker{answers: [][]string{{testPassword}}}
	_, rec := connect(t, server, withoutKey("", ask))
	waitReady(t, rec)
	got := ask.challenges()
	if len(got) != 1 || got[0].Kind != ChallengePassword || len(got[0].Questions) != 1 || got[0].Questions[0].Echo {
		t.Fatalf("asked %+v, want one hidden password question of the client's own", got)
	}
}

func TestWrongPassword(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	_, rec := connect(t, server, withoutKey("wrong", &asker{}))
	reason := waitClosed(t, rec)
	if reason.Code != CodePasswordRefused {
		t.Fatalf("close reason = %+v, want %s", reason, CodePasswordRefused)
	}
	if strings.Contains(reason.Message, "wrong") {
		t.Errorf("the error quotes the password: %q", reason.Message)
	}
	if server.PasswordAttempts() != 1 {
		t.Errorf("the server was sent %d passwords, want 1", server.PasswordAttempts())
	}
}

func TestWrongUserWithPassword(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	_, rec := connect(t, server, func(o *Options) {
		withoutKey(testPassword, nil)(o)
		o.User = "nobody"
	})
	if reason := waitClosed(t, rec); reason.Code != CodePasswordRefused {
		t.Fatalf("close reason = %+v, want %s", reason, CodePasswordRefused)
	}
}

// A server that only takes certificates has nothing to ask a password login.
func TestServerWithoutPasswordLogin(t *testing.T) {
	server := startServer(t, devsshd.Options{})
	ask := &asker{}
	_, rec := connect(t, server, withoutKey(testPassword, ask))
	if reason := waitClosed(t, rec); reason.Code != CodePasswordUnavailable {
		t.Fatalf("close reason = %+v, want %s", reason, CodePasswordUnavailable)
	}
	if got := ask.challenges(); len(got) != 0 {
		t.Errorf("asked %+v although the server takes no password", got)
	}
}

// The server's single hidden question takes the password that was given; its next question goes to the person.
func TestServerQuestions(t *testing.T) {
	server := startServer(t, twoQuestions())
	ask := &asker{answers: [][]string{{testCode}}}
	_, rec := connect(t, server, withoutKey(testPassword, ask))
	waitReady(t, rec)
	got := ask.challenges()
	if len(got) != 1 {
		t.Fatalf("asked %d times (%+v), want once: only for the code", len(got), got)
	}
	want := Challenge{Kind: ChallengeServer, Questions: []Question{{Text: "Verification code: ", Echo: true}}}
	if got[0].Kind != want.Kind || !slices.Equal(got[0].Questions, want.Questions) {
		t.Errorf("asked %+v, want %+v", got[0], want)
	}
}

// With no password given every question of the server is put to the person, in order.
func TestServerQuestionsWithoutAPassword(t *testing.T) {
	server := startServer(t, twoQuestions())
	ask := &asker{answers: [][]string{{testPassword}, {testCode}}}
	_, rec := connect(t, server, withoutKey("", ask))
	waitReady(t, rec)
	got := ask.challenges()
	if len(got) != 2 || got[0].Questions[0] != (Question{Text: "Password: "}) || got[1].Questions[0] != (Question{Text: "Verification code: ", Echo: true}) {
		t.Fatalf("asked %+v, want the password and then the code", got)
	}
}

func TestWrongAnswerToTheServer(t *testing.T) {
	server := startServer(t, twoQuestions())
	_, rec := connect(t, server, withoutKey(testPassword, &asker{answers: [][]string{{"000000"}}}))
	if reason := waitClosed(t, rec); reason.Code != CodePasswordRefused {
		t.Fatalf("close reason = %+v, want %s", reason, CodePasswordRefused)
	}
}

// A password the "password" method was refused is not sent a second time as the answer to the server's question:
// that question goes to the person.
func TestRefusedPasswordIsNotSentAgain(t *testing.T) {
	options := twoQuestions()
	options.Password = testPassword
	server := startServer(t, options)
	ask := &asker{answers: [][]string{{testPassword}, {testCode}}}
	_, rec := connect(t, server, withoutKey("wrong", ask))
	waitReady(t, rec)
	if server.PasswordAttempts() != 1 {
		t.Errorf("the server was sent %d passwords, want 1", server.PasswordAttempts())
	}
	if got := ask.challenges(); len(got) != 2 || got[0].Questions[0].Text != "Password: " {
		t.Fatalf("asked %+v, want the server's password question and then the code", got)
	}
}

func TestQuestionNotAnswered(t *testing.T) {
	cases := map[string]func(*Options){
		"cancelled":           withoutKey("", &asker{}),
		"too few answers":     withoutKey("", &asker{answers: [][]string{{}}}),
		"nobody to ask":       withoutKey(testPassword, nil),
		"cancelled the code":  withoutKey(testPassword, &asker{}),
		"cancelled, with key": func(o *Options) { o.Identity.Certificate = ""; o.Prompt = (&asker{}).prompt },
	}
	for name, adjust := range cases {
		t.Run(name, func(t *testing.T) {
			server := startServer(t, twoQuestions())
			_, rec := connect(t, server, adjust)
			if reason := waitClosed(t, rec); reason.Code != CodeAuthCancelled {
				t.Fatalf("close reason = %+v, want %s", reason, CodeAuthCancelled)
			}
			if slices.Contains(rec.stepList(), StepReady) {
				t.Error("reported ready")
			}
		})
	}
}

// A key stays the first thing tried, and a login that needs no question asks none.
func TestKeyLoginAsksNothing(t *testing.T) {
	options := twoQuestions()
	options.Password = testPassword
	server := startServer(t, options)
	ask := &asker{}
	_, rec := connect(t, server, func(o *Options) { o.Prompt = ask.prompt })
	waitReady(t, rec)
	if got := ask.challenges(); len(got) != 0 || server.PasswordAttempts() != 0 {
		t.Errorf("a certificate login was asked %+v and sent %d passwords", got, server.PasswordAttempts())
	}
}

// Without a password and without anyone to ask, a connection needs a key as before.
func TestNoKeyAndNoPasswordIsABadIdentity(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	_, rec := connect(t, server, func(o *Options) { o.Identity = Identity{} })
	if reason := waitClosed(t, rec); reason.Code != CodeBadIdentity {
		t.Fatalf("close reason = %+v, want %s", reason, CodeBadIdentity)
	}
}

// The time a person takes to answer does not count against the connect timeout, and closing meanwhile is "closed".
func TestCloseWhileAskingForThePassword(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	asked := make(chan struct{})
	answer := make(chan []string)
	conn, rec := connect(t, server, func(o *Options) {
		withoutKey("", nil)(o)
		o.Timeout = 500 * time.Millisecond
		o.Prompt = func(Challenge) ([]string, bool) {
			close(asked)
			got := <-answer
			return got, got != nil
		}
	})
	<-asked
	time.Sleep(700 * time.Millisecond)
	select {
	case reason := <-rec.closed:
		t.Fatalf("closed while the password was being typed: %+v", reason)
	default:
	}
	conn.Close()
	if reason := waitClosed(t, rec); reason.Code != CodeClosed {
		t.Errorf("close reason = %+v, want closed", reason)
	}
	answer <- nil
}

// After a slow answer the rest of the connection still gets its time.
func TestSlowAnswerStillConnects(t *testing.T) {
	server := startServer(t, devsshd.Options{Password: testPassword})
	_, rec := connect(t, server, func(o *Options) {
		withoutKey("", nil)(o)
		o.Timeout = 2 * time.Second
		o.Prompt = func(Challenge) ([]string, bool) {
			time.Sleep(2500 * time.Millisecond)
			return []string{testPassword}, true
		}
	})
	waitReady(t, rec)
}
