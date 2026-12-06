// Package sshclient is the SSH and SFTP client behind the web app, without any browser code: cmd/sshwasm wraps it for
// JavaScript, and it runs unchanged on linux so the tests can drive it against a real SSH server (internal/devsshd).
//
// The names here mirror web/src/ssh/api.ts, which is the contract with the web app.
package sshclient

import (
	"errors"
	"fmt"
)

// Code is an SSHErrorCode of the contract.
type Code string

// The error codes of web/src/ssh/api.ts.
const (
	CodeRelayUnreachable  Code = "relay_unreachable"
	CodeTargetUnreachable Code = "target_unreachable"
	// CodeNotSSHServer: the relay reached the server's port, but what answered there is not an SSH server.
	CodeNotSSHServer    Code = "not_ssh_server"
	CodeHandshakeFailed Code = "handshake_failed"
	CodeHostKeyRejected Code = "hostkey_rejected"
	// CodeOutdatedServer: the server offers only what this client no longer accepts (SHA-1 key exchange, MACs or
	// signatures). Set from the client's own findings only, never from text the server sent.
	CodeOutdatedServer Code = "outdated_server"
	CodeAuthFailed     Code = "auth_failed"
	// CodePasswordRefused: the server refused the password, or the answers to its questions.
	CodePasswordRefused Code = "password_refused"
	// CodePasswordUnavailable: the server offers neither a password login nor questions of its own for this user.
	CodePasswordUnavailable Code = "password_unavailable"
	// CodeAuthCancelled: a question of the login was not answered.
	CodeAuthCancelled      Code = "auth_cancelled"
	CodePassphraseRequired Code = "passphrase_required"
	CodeBadPassphrase      Code = "bad_passphrase"
	CodeBadIdentity        Code = "bad_identity"
	CodeKeepaliveTimeout   Code = "keepalive_timeout"
	CodeConnectionLost     Code = "connection_lost"
	CodeExited             Code = "exited"
	CodeClosed             Code = "closed"
	CodeSFTPFailed         Code = "sftp_failed"
	CodeCancelled          Code = "cancelled"
	CodeAccessEnded        Code = "access_ended"
	CodeAccessUnknown      Code = "access_unknown"
	CodeError              Code = "error"
)

// Error is the SSHError of the contract: what a rejected promise and onClose carry.
type Error struct {
	Code    Code
	Message string
	// ExitStatus is set for CodeExited when the server reported one.
	ExitStatus *int
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

func newError(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// AsError returns err as an *Error, wrapping anything else as CodeError.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var typed *Error
	if errors.As(err, &typed) {
		return typed
	}
	return &Error{Code: CodeError, Message: err.Error()}
}

// The relay's WebSocket close codes (internal/http/relay.go).
const (
	RelayTargetUnreachable = 4001
	RelayTargetClosed      = 4002
	RelayBrowserSilent     = 4003
	// RelayAccessEnded: the access service ended the session or refused it.
	RelayAccessEnded = 4004
	// RelayAccessUnknown: the access service could not be reached to record the session, or went silent.
	RelayAccessUnknown = 4005
	// RelayNotSSHServer: the server's port did not answer as an SSH server (the relay carries only SSH).
	RelayNotSSHServer = 4007
	// RelayNotSSHClient: what this client sent first was not an SSH identification line.
	RelayNotSSHClient = 4008
	// RelaySSHTimeout: the SSH handshake did not start in time (the server, or this client, showed nothing).
	RelaySSHTimeout = 4009
)

// CloseCoder is implemented by a transport that knows why it ended: the WebSocket close code, or 0 while open or when
// there is none (a plain TCP connection in tests).
type CloseCoder interface {
	CloseCode() int
}

// lostError is why a transport that was carrying a session ended: the relay's own reason when it gave one (the access
// service ended the session, or could not be asked), otherwise a lost connection.
func lostError(closeCode int) *Error {
	switch closeCode {
	case RelayAccessEnded:
		return newError(CodeAccessEnded, "your access to this server was ended")
	case RelayAccessUnknown:
		return newError(CodeAccessUnknown, "the relay could not confirm this session with the access service")
	default:
		return newError(CodeConnectionLost, "%s", lostMessage(closeCode))
	}
}

// lostMessage says, for a session that was running, why the transport ended.
func lostMessage(closeCode int) string {
	switch closeCode {
	case RelayTargetClosed:
		return "the server closed the SSH connection"
	case RelayBrowserSilent:
		return "the relay dropped the session because this browser stopped answering"
	case 0:
		return "the connection dropped"
	default:
		return fmt.Sprintf("the connection to the relay dropped (WebSocket close code %d)", closeCode)
	}
}
