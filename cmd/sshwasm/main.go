//go:build js && wasm

// Command sshwasm is the SSH and SFTP client of the web app, compiled to WebAssembly (web/public/ssh.wasm, built by
// `make wasm`). When it starts it sets globalThis.webssh to the WebSSH object described in web/src/ssh/api.ts, then
// calls globalThis.onWebSSHReady when the page set one (so the page need not poll); that file is the contract and this package implements exactly it. The client itself is internal/sshclient: this package
// only translates between JavaScript values and Go, and carries SSH over the relay's WebSocket.
//
// Two rules shape every function here:
//   - a function JavaScript calls must not wait for anything (the browser's one thread is the one calling it), so
//     slow work runs in a goroutine and the result is a promise or a callback;
//   - a panic would end the whole client, so calls into JavaScript and from it are guarded.
//
// Nothing here logs or returns private key material, a password or an answer to a login question, and no session data
// is written to the console.
package main

import (
	"context"
	"math"
	"net"
	"syscall/js"
	"time"

	"github.com/cb-sigma/shellsetu/internal/sshclient"
	"github.com/cb-sigma/shellsetu/internal/sshclient/keychainkdf"
)

// version is set at build time: -ldflags "-X main.version=...".
var version = "dev"

func main() {
	webssh := object.New()
	webssh.Set("version", version)
	webssh.Set("generateKey", exported("generateKey", generateKey))
	webssh.Set("inspectIdentity", exported("inspectIdentity", inspectIdentity))
	webssh.Set("connect", exported("connect", connect))
	webssh.Set("argon2id", exported("argon2id", argon2id))
	js.Global().Set("webssh", webssh)
	// The page waits for this call rather than polling for webssh: a background tab's timers are held back.
	if ready := js.Global().Get("onWebSSHReady"); ready.Type() == js.TypeFunction {
		guard("onWebSSHReady", func() { ready.Invoke() })
	}
	// The exported functions keep working for as long as the page lives.
	select {}
}

func generateKey([]js.Value) any {
	return promise(func() (any, *sshclient.Error) {
		private, public, err := sshclient.GenerateKey()
		if err != nil {
			return nil, sshclient.AsError(err)
		}
		pair := object.New()
		pair.Set("privateKey", private)
		pair.Set("publicKey", public)
		return pair, nil
	})
}

// argon2id derives the key that opens a browser keychain (internal/sshclient/keychainkdf): argon2id(passphrase, salt, memoryKiB,
// passes) resolves with 32 bytes, or rejects with an "error" for parameters out of bounds. The passphrase and the key
// are neither logged nor kept: the Go copies are overwritten once the key has been handed over.
func argon2id(args []js.Value) any {
	passphrase := bytesFromJS(argument(args, 0))
	salt := bytesFromJS(argument(args, 1))
	params := keychainkdf.Params{MemoryKiB: uint32(boundedInt(argument(args, 2))), Passes: uint32(boundedInt(argument(args, 3)))}
	return promise(func() (any, *sshclient.Error) {
		defer clear(passphrase)
		key, err := keychainkdf.Derive(passphrase, salt, params)
		if err != nil {
			return nil, &sshclient.Error{Code: sshclient.CodeError, Message: err.Error()}
		}
		defer clear(key)
		return bytesToJS(key), nil
	})
}

// boundedInt is a JavaScript number as a non-negative integer that fits 32 bits; anything else is 0 (out of bounds).
func boundedInt(value js.Value) int {
	if value.Type() != js.TypeNumber {
		return 0
	}
	number := value.Float()
	if number < 0 || number > math.MaxUint32 || number != math.Trunc(number) {
		return 0
	}
	return int(number)
}

func inspectIdentity(args []js.Value) any {
	identity := identityFrom(argument(args, 0))
	return promise(func() (any, *sshclient.Error) {
		_, info, failure := sshclient.ParseIdentity(identity)
		if failure != nil {
			return nil, failure
		}
		result := object.New()
		result.Set("keyType", info.KeyType)
		result.Set("fingerprint", info.Fingerprint)
		result.Set("publicKey", info.PublicKey)
		if cert := info.Certificate; cert != nil {
			certificate := object.New()
			certificate.Set("keyId", cert.KeyID)
			certificate.Set("serial", cert.Serial)
			certificate.Set("principals", stringArray(cert.Principals))
			certificate.Set("validAfter", float64(cert.ValidAfter))
			certificate.Set("validBefore", float64(cert.ValidBefore))
			certificate.Set("caFingerprint", cert.CAFingerprint)
			certificate.Set("extensions", stringArray(cert.Extensions))
			result.Set("certificate", certificate)
		}
		return result, nil
	})
}

func identityFrom(value js.Value) sshclient.Identity {
	return sshclient.Identity{
		PrivateKey:  text(property(value, "privateKey")),
		Passphrase:  text(property(value, "passphrase")),
		Certificate: text(property(value, "certificate")),
	}
}

// connect is WebSSH.connect: it starts connecting and returns the SSHConnection at once.
func connect(args []js.Value) any {
	options := argument(args, 0)
	url := text(property(options, "url"))
	// A callback is called as a method of the options object, so a caller's `this` keeps working. A missing or
	// throwing callback is the caller's bug and must not end the client.
	notify := func(name string, values ...any) {
		if property(options, name).Type() == js.TypeFunction {
			guard("options."+name, func() { options.Call(name, values...) })
		}
	}

	// Without an onAuthPrompt there is nobody to ask, and the connection logs in with what it was given.
	var prompt func(sshclient.Challenge) ([]string, bool)
	if property(options, "onAuthPrompt").Type() == js.TypeFunction {
		prompt = func(challenge sshclient.Challenge) ([]string, bool) { return askAuthPrompt(options, challenge) }
	}

	conn := sshclient.Connect(sshclient.Options{
		Dial: func(ctx context.Context) (net.Conn, error) {
			return dialWebSocket(ctx, url)
		},
		Host:     text(property(options, "host")),
		User:     text(property(options, "user")),
		Identity: identityFrom(property(options, "identity")),
		Password: text(property(options, "password")),
		Prompt:   prompt,
		Term:     text(property(options, "term")),
		Cols:     integer(property(options, "cols")),
		Rows:     integer(property(options, "rows")),
		// Only exactly `shell: false` leaves the shell out; anything else is a terminal session.
		NoShell: isFalse(property(options, "shell")),
		Timeout: time.Duration(number(property(options, "timeoutSeconds")) * float64(time.Second)),
		Step:    func(step sshclient.Step) { notify("onStep", string(step)) },
		HostKey: func(key sshclient.HostKey) bool { return askHostKey(options, key) },
		Banner:  func(banner string) { notify("onBanner", banner) },
		Algorithms: func(agreed sshclient.Algorithms) {
			notify("onAlgorithms", algorithmsValue(agreed))
		},
		Data: func(chunk []byte) { notify("onData", bytesToJS(chunk)) },
		Latency: func(latency time.Duration) {
			notify("onLatency", milliseconds(latency))
		},
		Close: func(reason *sshclient.Error) { notify("onClose", errorValue(reason)) },
	})
	return connectionObject(conn)
}

// algorithmsValue is the SSHAlgorithms of the contract.
func algorithmsValue(agreed sshclient.Algorithms) js.Value {
	value := object.New()
	value.Set("keyExchange", agreed.KeyExchange)
	value.Set("postQuantum", agreed.PostQuantum)
	value.Set("hostKey", agreed.HostKey)
	value.Set("clientToServer", directionValue(agreed.ClientToServer))
	value.Set("serverToClient", directionValue(agreed.ServerToClient))
	return value
}

func directionValue(direction sshclient.Direction) js.Value {
	value := object.New()
	value.Set("cipher", direction.Cipher)
	if direction.MAC != "" {
		value.Set("mac", direction.MAC)
	}
	return value
}

// askHostKey puts the server's key to options.onHostKey and reports whether it was accepted.
func askHostKey(options js.Value, key sshclient.HostKey) bool {
	info := object.New()
	info.Set("type", key.Type)
	info.Set("fingerprint", key.Fingerprint)
	info.Set("isCertificate", key.IsCertificate)
	if key.CAFingerprint != "" {
		info.Set("caFingerprint", key.CAFingerprint)
	}
	info.Set("publicKey", key.PublicKey)
	// Anything but a promise of exactly true stops the connection: a missing callback, an exception and
	// a rejection all count as "no".
	answer := js.Undefined()
	if property(options, "onHostKey").Type() == js.TypeFunction {
		guard("options.onHostKey", func() { answer = options.Call("onHostKey", info) })
	}
	accepted, err := await(answer)
	return err == nil && accepted.Type() == js.TypeBoolean && accepted.Bool()
}

// askAuthPrompt puts a question of the login to options.onAuthPrompt and returns the answers. Anything but a promise
// of an array of as many strings as there are questions counts as "not answered": null, a rejection, an exception.
func askAuthPrompt(options js.Value, challenge sshclient.Challenge) ([]string, bool) {
	prompts := array.New(len(challenge.Questions))
	for i, question := range challenge.Questions {
		item := object.New()
		item.Set("text", question.Text)
		item.Set("echo", question.Echo)
		prompts.SetIndex(i, item)
	}
	info := object.New()
	info.Set("kind", string(challenge.Kind))
	info.Set("name", challenge.Name)
	info.Set("instruction", challenge.Instruction)
	info.Set("prompts", prompts)

	answer := js.Undefined()
	guard("options.onAuthPrompt", func() { answer = options.Call("onAuthPrompt", info) })
	value, err := await(answer)
	if err != nil || value.Type() != js.TypeObject || !array.Call("isArray", value).Bool() || value.Length() != len(challenge.Questions) {
		return nil, false
	}
	answers := make([]string, value.Length())
	for i := range answers {
		item := value.Index(i)
		if item.Type() != js.TypeString {
			return nil, false
		}
		answers[i] = item.String()
	}
	return answers, true
}

// connectionObject is the SSHConnection the page holds for conn.
func connectionObject(conn *sshclient.Conn) js.Value {
	// These functions are never released: the caller may hold the connection object, and call close() on it, long
	// after the session ended.
	connection := object.New()
	connection.Set("write", exported("write", func(args []js.Value) any {
		conn.Write(bytesFromJS(argument(args, 0)))
		return nil
	}))
	connection.Set("resize", exported("resize", func(args []js.Value) any {
		conn.Resize(integer(argument(args, 0)), integer(argument(args, 1)))
		return nil
	}))
	connection.Set("setPaused", exported("setPaused", func(args []js.Value) any {
		conn.SetPaused(argument(args, 0).Truthy())
		return nil
	}))
	connection.Set("setHidden", exported("setHidden", func(args []js.Value) any {
		conn.SetHidden(argument(args, 0).Truthy())
		return nil
	}))
	connection.Set("ping", exported("ping", func([]js.Value) any {
		return promise(func() (any, *sshclient.Error) {
			latency, failure := conn.Ping()
			if failure != nil {
				return nil, failure
			}
			return milliseconds(latency), nil
		})
	}))
	// One JavaScript object per SFTP client, so repeated sftp() calls resolve to the same object.
	var files *sshclient.SFTP
	var filesObject js.Value
	connection.Set("sftp", exported("sftp", func([]js.Value) any {
		return promise(func() (any, *sshclient.Error) {
			opened, failure := conn.SFTP()
			if failure != nil {
				return nil, failure
			}
			if opened != files {
				files, filesObject = opened, sftpObject(opened)
			}
			return filesObject, nil
		})
	}))
	connection.Set("exec", exported("exec", func(args []js.Value) any {
		// Only the fixed lookups of autocomplete can run: the page names one, and never gives a command line; its
		// stdin is checked against what that lookup reads (sshclient.Lookup).
		lookup := text(argument(args, 0))
		options := argument(args, 1)
		stdin := []byte(text(property(options, "stdin")))
		limits := sshclient.ExecLimits{
			MaxBytes: integer(property(options, "maxBytes")),
			Timeout:  time.Duration(number(property(options, "timeoutSeconds")) * float64(time.Second)),
		}
		return promise(func() (any, *sshclient.Error) {
			result, failure := conn.Lookup(lookup, stdin, limits)
			if failure != nil {
				return nil, failure
			}
			value := object.New()
			value.Set("stdout", string(result.Stdout))
			value.Set("stderr", string(result.Stderr))
			value.Set("code", result.Code)
			value.Set("truncated", result.Truncated)
			value.Set("timedOut", result.TimedOut)
			return value, nil
		})
	}))
	connection.Set("close", exported("close", func([]js.Value) any {
		conn.Close()
		return nil
	}))
	return connection
}

// milliseconds is a duration as the contract reports it, to a tenth of a millisecond.
func milliseconds(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Millisecond)*10) / 10
}
