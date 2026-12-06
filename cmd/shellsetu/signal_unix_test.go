//go:build unix

package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/cb-sigma/shellsetu/internal/cli/clitest"
)

// Ctrl-C at the password prompt (where echo is off) ends shellsetu with 130 and leaves the terminal with echo on.
func TestCtrlCAtThePasswordPromptLeavesEchoOn(t *testing.T) {
	world := clitest.New(t, clitest.Options{Password: "secret"})
	world.SignIn(t)
	terminal, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no pty here: %v", err)
	}
	defer terminal.Close()
	defer tty.Close()
	command := exec.Command(os.Args[0], "-test.run=^$", "--", "ssh", "--server", world.Relay, "--password", "--accept-new-host-key", "web-1", "--", "true")
	command.Env = append(os.Environ(), "SHELLSETU_TEST_AS_COMMAND=1")
	command.Stdin, command.Stdout, command.Stderr = tty, tty, tty
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var seen bytes.Buffer
	buffer := make([]byte, 1024)
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(seen.String(), "Password for root@web-1") {
		if time.Now().After(deadline) {
			_ = command.Process.Kill()
			t.Fatalf("no password prompt:\n%s", seen.String())
		}
		_ = terminal.SetReadDeadline(time.Now().Add(time.Second))
		n, _ := terminal.Read(buffer)
		seen.Write(buffer[:n])
	}
	// Echo is off while the prompt waits.
	if !strings.Contains(stty(t, tty), "-echo ") {
		t.Fatalf("echo is on at the prompt: %s", stty(t, tty))
	}
	if _, err := terminal.Write([]byte{3}); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- command.Wait() }()
	select {
	case err := <-ended:
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 130 {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = command.Process.Kill()
		t.Fatal("Ctrl-C did not end shellsetu")
	}
	if settings := stty(t, tty); strings.Contains(settings, "-echo ") || !strings.Contains(settings, " echo ") {
		t.Errorf("echo is off after Ctrl-C: %s", settings)
	}
}

// stty is `stty -a` of the terminal.
func stty(t *testing.T, tty *os.File) string {
	t.Helper()
	command := exec.Command("stty", "-a")
	command.Stdin = tty
	out, err := command.Output()
	if err != nil {
		t.Skipf("stty: %v", err)
	}
	return " " + strings.ReplaceAll(string(out), "\n", " ") + " "
}
