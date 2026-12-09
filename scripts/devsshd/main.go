// Command devsshd runs the development SSH server (internal/devsshd) for trying the web app and for end-to-end tests
// without a real server.
//
//	go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd
//
// It prints "port <n>" once it listens and writes the credentials into -dir: id_ed25519 and id_ed25519-cert.pub (sign
// in as -user with these; the certificate is valid for one hour), expired-cert.pub, ca.pub and host.pub. The shell and
// SFTP start in a temporary directory with sample files, removed on exit (or in -root). With -keep the keys in -dir
// are reused, so a restart is the same server; -new-host-key then changes only the host key. To try the other ways
// to log in: -password also accepts that password for -user, and -otp makes the server ask for the password and then
// for that one-time code itself (keyboard-interactive) instead of taking the password directly. For the terminal's
// suggestions: -history writes a file's lines to .bash_history in the served directory, -sudo-password installs
// bin/fakesudo and bin/fakeagain there (they ask for that password, the first the way sudo does), -exec-log appends
// the command line of every exec request to a file, and -exec-path sets the PATH such commands run with (an empty
// directory shows that a command starts no program but its shell). -sftp-hold <file> pauses SFTP while that file
// exists (the end-to-end suite holds a transfer it acts on). Development only: it listens on 127.0.0.1 and must never be deployed.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

// logPrefix starts every message this program prints to stderr.
const logPrefix = "devsshd:"

func main() {
	port := flag.Int("port", 0, "port to listen on, on 127.0.0.1 (0 picks a free one)")
	dir := flag.String("dir", "", "directory to write the credentials to (required)")
	user := flag.String("user", "root", "user name the certificate is valid for")
	keep := flag.Bool("keep", false, "keep the CA, host and user keys in -dir and reuse the ones there: a restart is the same server")
	newHostKey := flag.Bool("new-host-key", false, "with -keep: replace the host key (to see a client's changed-host-key warning)")
	root := flag.String("root", "", "directory to serve instead of a temporary one with sample files (left in place on exit)")
	password := flag.String("password", "", "also let -user log in with this password (certificates stay accepted)")
	otp := flag.String("otp", "", "with -password: ask for the password and then for this one-time code, as questions of the server's own")
	history := flag.String("history", "", "file whose contents become .bash_history in the served directory")
	sudoPassword := flag.String("sudo-password", "", "install bin/fakesudo and bin/fakeagain, which ask for this password (the first the way sudo does)")
	execLog := flag.String("exec-log", "", "file to append the command line of every exec request to, after the number of its connection")
	execPath := flag.String("exec-path", "", "PATH for the commands of exec requests (default: the server's own)")
	sftpHold := flag.String("sftp-hold", "", "file whose existence pauses SFTP: no request is read while it exists (to act on a transfer in progress)")
	flag.Parse()
	if *dir == "" {
		fmt.Fprintln(os.Stderr, logPrefix+" -dir is required")
		os.Exit(2)
	}

	options := devsshd.Options{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)), Principal: *user, Root: *root, NewHostKey: *newHostKey}
	switch {
	case *otp != "" && *password == "":
		fmt.Fprintln(os.Stderr, logPrefix+" -otp needs -password")
		os.Exit(2)
	case *otp != "":
		options.Questions = []devsshd.Question{{Prompt: "Password: ", Answer: *password}, {Prompt: "Verification code: ", Echo: true, Answer: *otp}}
	default:
		options.Password = *password
	}
	options.SudoPassword, options.ExecPath, options.SFTPHold = *sudoPassword, *execPath, *sftpHold
	if *history != "" {
		text, err := os.ReadFile(*history)
		if err != nil {
			fmt.Fprintln(os.Stderr, logPrefix, err)
			os.Exit(2)
		}
		options.History = string(text)
	}
	if *execLog != "" {
		options.OnExec = func(connection int, line string) { appendLine(*execLog, connection, line) }
	}
	if *keep {
		options.StateDir = *dir
	}
	server, err := devsshd.Start(options)
	if err != nil {
		fmt.Fprintln(os.Stderr, logPrefix, err)
		os.Exit(1)
	}
	defer server.Close()
	if err := server.WriteCredentials(*dir); err != nil {
		fmt.Fprintln(os.Stderr, logPrefix, err)
		server.Close()
		os.Exit(1)
	}
	fmt.Printf("port %d\n", server.Addr.Port)
	fmt.Printf("user %s, credentials in %s, files in %s\n", *user, *dir, server.Root)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
}

// appendLine adds one command line to the exec log, after the number of the connection that sent it and a space
// ("3 <command>"); a line break inside it is written as \n, so one line is one command.
func appendLine(file string, connection int, line string) {
	log, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, logPrefix, "exec log:", err)
		return
	}
	defer log.Close()
	_, _ = fmt.Fprintln(log, connection, strings.ReplaceAll(strings.ReplaceAll(line, "\\", "\\\\"), "\n", "\\n"))
}
