/**
 * The contract between the web app and the SSH client.
 *
 * The client is Go (golang.org/x/crypto/ssh, github.com/pkg/sftp) compiled to WebAssembly: /ssh.wasm, started with Go's
 * /wasm_exec.js. Once running it sets `globalThis.webssh` to a WebSSH, then calls `globalThis.onWebSSHReady()` if that
 * is a function. The web app talks to it only through this file's types; the Go side (cmd/sshwasm) implements exactly
 * these.
 *
 * Rules both sides keep:
 * - Keys never leave the tab: no method returns or logs a private key except generateKey's own result. connect parses
 *   the identity once and keeps the parsed key for signing, not the key text or the passphrase.
 * - Neither do passwords and answers to a server's questions: they reach the server inside the encrypted SSH
 *   connection and nothing else. connect reads `password` once, sends it at most once and has let go of it when the
 *   handshake is over; answers given through onAuthPrompt are passed on and not kept. Neither is ever logged or put
 *   into an error.
 * - Every callback is called on the main thread and must return quickly (terminal writes are queued by the caller).
 * - A rejected promise or an onClose carries an SSHError: a real `Error` object (so it has a stack and prints well) with
 *   `code` and, for an exit, `exitStatus` set on it. Callers must read `code`, not test `instanceof`: anything the page
 *   itself rejects with may be a plain `{ code, message }` object.
 */

export type SSHErrorCode =
	/**
	 * The relay's WebSocket could not be opened or did not open in time (network, relay down, unknown server, session
	 * limit: a browser does not say which), or it closed during the handshake with a code that is not the relay's own.
	 */
	| "relay_unreachable"
	/** The relay answered, but the server's SSH port could not be reached (relay close code 4001). */
	| "target_unreachable"
	/**
	 * The relay reached the server's port, but what answered there is not an SSH server (relay close code 4007): the
	 * relay carries only SSH, so a port of another service is refused before anything but the client's
	 * identification line reaches it.
	 */
	| "not_ssh_server"
	/** The SSH handshake failed (not an SSH server, no common algorithm, timeout). */
	| "handshake_failed"
	/**
	 * The server offers only what the client no longer accepts because it is built on SHA-1: key exchange
	 * (diffie-hellman-group14-sha1), MACs (hmac-sha1), or, for an RSA key, only ssh-rsa signatures (a server without
	 * server-sig-algs). Decided by the client from its own findings, never from text the server sent; `message`
	 * names what was offered.
	 */
	| "outdated_server"
	/**
	 * onHostKey did not resolve `true`. The client keeps no known hosts: a changed key is the caller's to notice in
	 * onHostKey, and declining it there ends up here.
	 */
	| "hostkey_rejected"
	/** The server refused the key or certificate (expired certificate, principal not allowed, ...). */
	| "auth_failed"
	/**
	 * The server refused the password, or the answers to its own questions (a wrong password or one-time code, a user
	 * that may not log in this way).
	 */
	| "password_refused"
	/**
	 * A connection without a key found nothing to log in with: the server offers this user neither a password login
	 * nor questions of its own (it takes keys or certificates only).
	 */
	| "password_unavailable"
	/**
	 * A question of the login was not answered: onAuthPrompt did not resolve an array with one string per prompt
	 * (`null`, a rejected promise, a thrown exception, the wrong number of answers), or the server asked something
	 * and there was no onAuthPrompt.
	 */
	| "auth_cancelled"
	/** The private key is encrypted and no passphrase was given. */
	| "passphrase_required"
	/** The passphrase is wrong. */
	| "bad_passphrase"
	/** The private key or certificate text could not be parsed, or the certificate is not for this key. */
	| "bad_identity"
	/** The server stopped answering keepalives (30 s without a reply). */
	| "keepalive_timeout"
	/** The connection ended without the shell exiting: relay or network dropped mid-session. */
	| "connection_lost"
	/** The remote shell exited; `exitStatus` is set when the server reported one. */
	| "exited"
	/** close() was called. */
	| "closed"
	/** An SFTP request failed; `message` is the server's reason (no such file, permission denied, ...). */
	| "sftp_failed"
	/** A transfer was cancelled by the caller. */
	| "cancelled"
	/**
	 * The relay ended or refused the session because the access service or the mesh access check said so (relay
	 * close code 4004): an administrator cut it, or the person's access to the server no longer holds.
	 */
	| "access_ended"
	/**
	 * The relay closed the session because it could not reach the access service to record it, or the access service
	 * or the mesh has not confirmed it for too long (relay close code 4005).
	 */
	| "access_unknown"
	/**
	 * Anything else: the server refused to open a session, start a shell or (without a shell) start SFTP, or did not
	 * in time; ping() or sftp() before `ready`; an upload source that cannot be read.
	 */
	| "error";

export interface SSHError {
	code: SSHErrorCode;
	message: string;
	exitStatus?: number;
}

/**
 * Connection steps, in order. The fifth is `shell`, or `sftp` for a connection without a shell (`shell: false`).
 * `ready` means the shell is running or, without one, that SFTP is open.
 */
export type SSHStep = "relay" | "handshake" | "hostkey" | "auth" | "shell" | "sftp" | "ready";

export interface HostKeyInfo {
	/** e.g. "ssh-ed25519", or a "...-cert-v01@openssh.com" type for a host certificate. */
	type: string;
	/** SHA256:... fingerprint of the host key. */
	fingerprint: string;
	/** True when the server presented a host certificate. */
	isCertificate: boolean;
	/** SHA256:... fingerprint of the CA that signed the host certificate. */
	caFingerprint?: string;
	/** The host key in authorized_keys form ("ssh-ed25519 AAAA..."), for the caller to remember. */
	publicKey: string;
}

/** One direction of the connection: its cipher, and its MAC when the cipher is not an AEAD one. */
export interface SSHDirection {
	/** e.g. "aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com". */
	cipher: string;
	/** e.g. "hmac-sha2-256-etm@openssh.com"; absent for an AEAD cipher, which authenticates by itself. */
	mac?: string;
}

/** What the SSH handshake agreed on with the server. */
export interface SSHAlgorithms {
	/** e.g. "mlkem768x25519-sha256" or "curve25519-sha256". */
	keyExchange: string;
	/**
	 * True when the key exchange is a hybrid post-quantum one (mlkem768x25519-sha256, which the client offers first;
	 * the client also knows sntrup761x25519-sha512 and the other ML-KEM hybrids by name): a recording of the session
	 * can't be decrypted later by a quantum computer. False for a classical key exchange.
	 */
	postQuantum: boolean;
	/** The algorithm the server proved its host key with, e.g. "ssh-ed25519", "rsa-sha2-512". */
	hostKey: string;
	clientToServer: SSHDirection;
	serverToClient: SSHDirection;
}

export interface IdentityInfo {
	/** Key type, e.g. "ssh-ed25519". */
	keyType: string;
	/**
	 * SHA256:... fingerprint of the public key ("SHA256:" and 43 characters of unpadded base64). With a certificate
	 * this is also the fingerprint of the certificate's public key, the one a server's log names at login: a
	 * certificate is only accepted for the key it was issued for.
	 */
	fingerprint: string;
	/** The public key in authorized_keys form. */
	publicKey: string;
	certificate?: {
		keyId: string;
		/**
		 * The unsigned 64-bit serial number in canonical decimal: "0" (a CA that numbers nothing), or digits without a
		 * leading zero, as a server's log names it.
		 */
		serial: string;
		principals: string[];
		/** Unix seconds; 0 means "always". */
		validAfter: number;
		/** Unix seconds; 0 means "forever". */
		validBefore: number;
		caFingerprint: string;
		/** e.g. ["permit-pty", "permit-port-forwarding"]. */
		extensions: string[];
	};
}

export interface Identity {
	/** OpenSSH or PEM private key text. */
	privateKey: string;
	/** For an encrypted private key. */
	passphrase?: string;
	/** OpenSSH user certificate ("ssh-ed25519-cert-v01@openssh.com AAAA... comment"). */
	certificate?: string;
}

/** Questions of the login that are answered together: one password, or one round of the server's own questions. */
export interface AuthPrompt {
	/**
	 * "password": the server takes a password (SSH's "password" method) and the connection has none to send, so the
	 * client asks for it; `prompts` is the single hidden question "Password", in the client's words.
	 * "server": one round of the server's own questions (SSH's "keyboard-interactive" method: a PAM password prompt, a
	 * one-time code). `name`, `instruction` and every prompt's `text` are the server's, shown as text only.
	 */
	kind: "password" | "server";
	/** The server's title for the round; often empty. */
	name: string;
	/** The server's instruction for the round; often empty. */
	instruction: string;
	/** At least one. `echo` false: the answer is a secret and must not be shown while it is typed. */
	prompts: { text: string; echo: boolean }[];
}

export interface ConnectOptions {
	/** The relay's WebSocket URL, e.g. wss://ssh.example/api/v1/relay?target=stage-server-1 (with sign-in, plus &ticket=...). */
	url: string;
	/** Shown in errors and passed to host key checks; the relay decides the real address. */
	host: string;
	user: string;
	/**
	 * How the connection logs in is decided by which of `identity`, `password` and `onAuthPrompt` are given; at least
	 * one of them must be. They are tried in this order, each only if the server accepts that kind of login:
	 *
	 * 1. `identity`: the key, with its certificate when there is one. Without `password` and `onAuthPrompt` this is
	 *    the only thing tried, and a refusal is "auth_failed".
	 * 2. `password`, or with none an `onAuthPrompt` of kind "password": SSH's "password" method, tried once.
	 * 3. The server's own questions (SSH's "keyboard-interactive" method). A round with nothing to answer is answered
	 *    by the client (what it says goes to onBanner). A round that is a single hidden question is answered with
	 *    `password`, without asking, if that has not been sent to the server yet: neither by step 2 nor by an earlier
	 *    round. Every other round is put to `onAuthPrompt`.
	 *
	 * With neither `password` nor `onAuthPrompt` an `identity` is required, as it always was ("bad_identity" without).
	 */
	identity?: Identity;
	/** A password to log in with. Read during connect(); the caller may remove it from the options straight after. */
	password?: string;
	/**
	 * Exactly `false`: a connection for files only. No session channel, pty or shell is opened; SFTP is opened as the
	 * last connection step instead (`sftp` in place of `shell`), so a server that offers none fails the connection
	 * with code "error". onData is never called, write, resize and setPaused do nothing, and the connection never
	 * ends with "exited": it lives until close() or until the path drops. Everything else (host key, banner,
	 * keepalives and latency, the relay's close codes) is the same. Anything but `false` is a terminal session.
	 */
	shell?: boolean;
	/** TERM for the remote shell; default "xterm-256color". */
	term?: string;
	cols: number;
	rows: number;
	/**
	 * Seconds allowed for the relay, the handshake, authentication and starting the shell (or SFTP) together; default
	 * 20. The time onHostKey and onAuthPrompt take to resolve is not counted (a person may be reading a fingerprint or
	 * typing a password): the clock stops while one is pending, and at least one second is left for the rest
	 * afterwards.
	 */
	timeoutSeconds?: number;

	onStep(step: SSHStep): void;
	/**
	 * Called once per connection with the server's host key. Resolve exactly `true` to continue. Anything else stops
	 * the connection with hostkey_rejected: `false`, a truthy value that is not `true`, a rejected promise, a thrown
	 * exception, a return value that is not a promise, or no callback at all. The caller keeps known hosts.
	 */
	onHostKey(info: HostKeyInfo): Promise<boolean>;
	/**
	 * Called during the `auth` step, as often as the login has something to ask (see `identity` above). Resolve an
	 * array with one string per prompt, in order. Anything else stops the connection with "auth_cancelled": `null`,
	 * an array of another length or with a non-string, a rejected promise, a thrown exception. The time it takes to
	 * resolve is not counted against `timeoutSeconds`. When the connection ends while a prompt is pending, the caller
	 * resolves it (with `null`) to let the client go.
	 */
	onAuthPrompt?(prompt: AuthPrompt): Promise<string[] | null>;
	/** The server's pre-login banner, if it sends one. */
	onBanner?(text: string): void;
	/**
	 * What the handshake agreed on (key exchange, host key, ciphers). Called when the login has succeeded, before the
	 * `shell` (or `sftp`) step, and again whenever a re-key agreed on something else (looked at with every keepalive).
	 */
	onAlgorithms?(algorithms: SSHAlgorithms): void;
	/**
	 * Shell output (stdout and stderr merged), in arrival order, in chunks of at most 64 KiB. Each chunk is a new
	 * Uint8Array that belongs to the callee: the client keeps no reference and never reuses or changes it, so it may be
	 * queued (term.write) or transferred without copying.
	 */
	onData(chunk: Uint8Array): void;
	/**
	 * Round-trip time of each SSH keepalive, in milliseconds (one right after `ready`, then every 30 s, and one when the
	 * page is shown again; none for a keepalive whose wait the page spent hidden or frozen).
	 */
	onLatency?(milliseconds: number): void;
	/** Called exactly once, after which no other callback is called. */
	onClose(reason: SSHError): void;
}

export interface SSHConnection {
	/** Sends keystrokes. Before `ready`, and on a connection without a shell, they are dropped. */
	write(data: Uint8Array | string): void;
	/** A resize before `ready` is kept and applied when the shell starts. */
	resize(cols: number, rows: number): void;
	/**
	 * Flow control: while paused, the client stops reading shell output from the server (SSH's own window then holds the
	 * sender back). The caller pauses when its terminal's write queue is long and resumes when it has drained.
	 */
	setPaused(paused: boolean): void;
	/**
	 * Whether the page that shows the connection is hidden (a background tab, a minimised window, a frozen page). The
	 * browser holds a hidden page's timers back, or stops it altogether, so while it is hidden keepalives are still
	 * sent but their 30 s stand still; when it is shown again one is sent at once, and the count goes on where it
	 * stopped. Any bytes from the server count as an answer. Never called: never hidden.
	 */
	setHidden(hidden: boolean): void;
	/**
	 * Measures one keepalive round trip now, in milliseconds. Rejects with code "error" before the SSH handshake is
	 * done, and with "closed" or "connection_lost" once the connection has ended; 30 s without an answer ends the
	 * connection (onClose and the rejection both carry "keepalive_timeout"). Those 30 s count only while the page is
	 * shown (setHidden), start again when the client was not running for a while (a frozen tab, a computer that
	 * slept: a deadline more than 5 s late by the wall clock), and any bytes from the server count as an answer.
	 */
	ping(): Promise<number>;
	/**
	 * Opens SFTP on this same connection (no second login). Before `ready` it rejects with code "error". Repeated
	 * calls resolve to the same client until that client's close(); then a new one is opened. On a connection without
	 * a shell the first call resolves to the client opened while connecting.
	 */
	sftp(): Promise<SFTPClient>;
	/**
	 * Runs one of autocomplete's fixed lookups on a session channel of its own on this same connection (SSH's "exec"
	 * request: no pty, no second login, the shell untouched) and resolves once it has ended. `lookup` names the
	 * command ("history" or "paths"); the command itself is fixed in the client (internal/sshclient/lookups.go) and no
	 * other can be run. Its values go on `stdin`. The server starts it the way it starts any command: through the
	 * user's login shell, and with whatever it records about started programs.
	 *
	 * At most `maxBytes` of stdout and of stderr each are kept (1 MiB by default, 8 MiB at most); output beyond that
	 * stops the command and sets `truncated`. A command still running after `timeoutSeconds` (10 by default, 60 at
	 * most) is stopped and resolves with `timedOut` (no output, `code` -1), at most about a second later whatever the
	 * server does. It rejects with code "error" for an unknown lookup, before `ready`, and when the server refuses the
	 * channel or the command (sshd's MaxSessions, a restricted account); with "closed" once the connection has ended.
	 * Output is decoded as UTF-8 (invalid bytes become U+FFFD). `code` is the exit status, or -1 when the server
	 * reported none.
	 */
	exec(lookup: "history" | "paths", options?: ExecOptions): Promise<ExecResult>;
	/** Ends the session; onClose is called with code "closed", unless the session had already ended. */
	close(): void;
}

export interface ExecOptions {
	/**
	 * The command's standard input (at most 64 KiB, as UTF-8), closed after it: how values reach a command without
	 * becoming part of its command line. None by default.
	 */
	stdin?: string;
	maxBytes?: number;
	timeoutSeconds?: number;
}

export interface ExecResult {
	stdout: string;
	stderr: string;
	code: number;
	truncated: boolean;
	/** The command ran past `timeoutSeconds` and was stopped. */
	timedOut: boolean;
}

export interface FileEntry {
	name: string;
	/** Absolute path on the server. */
	path: string;
	kind: "file" | "directory" | "symlink" | "other";
	/** For a symlink: what it points at, and whether that is a directory. */
	linkTarget?: string;
	linkIsDirectory?: boolean;
	size: number;
	/** Unix permission bits, e.g. 0o644. */
	mode: number;
	/** e.g. "-rw-r--r--". */
	modeText: string;
	/** Unix seconds. */
	modified: number;
	uid: number;
	gid: number;
}

export interface TransferProgress {
	/** Bytes moved so far. */
	transferred: number;
	/** Total bytes, when known. */
	total?: number;
}

export interface Transfer {
	/** Resolves when the transfer has finished; rejects with an SSHError (code "cancelled" after cancel()). */
	done: Promise<void>;
	cancel(): void;
}

export interface SFTPClient {
	/** The directory SFTP starts in (normally the user's home). */
	home(): Promise<string>;
	/** Resolves "..", a leading "~" or "~/" (to home()) and symlinks to an absolute path. */
	realpath(path: string): Promise<string>;
	/** Entries of a directory, unsorted, without "." and "..". */
	list(path: string): Promise<FileEntry[]>;
	/** Describes one path. A symlink is described as the link itself, with what it points at. */
	stat(path: string): Promise<FileEntry>;
	/** Creates one directory; fails when it exists or its parent does not. */
	mkdir(path: string): Promise<void>;
	/**
	 * Renames or moves. Fails with sftp_failed when `to` exists (SFTP's plain rename never replaces): to overwrite, the
	 * caller removes the destination first.
	 */
	rename(from: string, to: string): Promise<void>;
	/**
	 * Removes a file, a symlink (never what it points at) or an empty directory; with `recursive`, a directory and
	 * everything in it.
	 */
	remove(path: string, recursive?: boolean): Promise<void>;
	/** Sets the permission bits (at most 0o7777). */
	chmod(path: string, mode: number): Promise<void>;
	/**
	 * Reads at most `maxBytes` from the start of a file, for viewing in the page. `truncated` says the file is longer;
	 * `size` is the whole file's size.
	 */
	read(path: string, maxBytes: number): Promise<{ data: Uint8Array; truncated: boolean; size: number }>;
	/**
	 * Writes a whole (small) file from memory: the save of the in-page editor. The file at `path` is emptied and
	 * written in place (not through a temporary name), so it keeps its owner and mode, and a failure part-way leaves
	 * it short.
	 */
	write(path: string, data: Uint8Array): Promise<void>;
	/**
	 * Streams a file from the server. The caller pipes `stream` to the download (service worker) or to a file handle.
	 * Chunks are at most 256 KiB; the stream applies back-pressure: the client reads two chunks ahead of the consumer
	 * and no further.
	 *
	 * The call returns before the server has been asked anything, so `size` starts as the size this path had in the
	 * client's last `list` or `stat` (0 if it was never listed), and is corrected in place, on the same returned object,
	 * when the file has been opened: before the stream yields its first chunk. Read it then, or use the `total` of a
	 * progress report, which is always the real size. cancel() and cancelling the stream are the same thing; both
	 * reject `done` with code "cancelled".
	 */
	download(path: string, onProgress?: (progress: TransferProgress) => void): { stream: ReadableStream<Uint8Array>; size: number } & Transfer;
	/**
	 * Streams a local file (File.stream()) to `path` on the server, replacing what is there. Reads from `source` only as
	 * fast as the server accepts. The data is written straight to `path`, not to a temporary name: an upload that is
	 * cancelled or fails leaves the part already sent there as a shorter file, for the caller to remove or overwrite.
	 * `source` is cancelled in that case, and has its lock released after a complete upload. Progress is reported at
	 * most every 50 ms while it runs, and once more just before `done` settles, whichever way: `transferred` is the
	 * number of bytes read from `source`, so the part a stopped upload left on the server is never longer than the
	 * last report.
	 */
	upload(path: string, source: ReadableStream<Uint8Array>, size: number, onProgress?: (progress: TransferProgress) => void): Transfer;
	/** Ends SFTP (not the connection); transfers in progress fail. A later SSHConnection.sftp() opens a new client. */
	close(): void;
}

export interface WebSSH {
	/** The client's build version. */
	version: string;
	/** A new Ed25519 key pair, generated in the tab: its public key is signed after sign-in (auth/certificate.ts). */
	generateKey(): Promise<{ privateKey: string; publicKey: string }>;
	/** Parses a key (and certificate) without connecting, to show what was imported and when it expires. */
	inspectIdentity(identity: Identity): Promise<IdentityInfo>;
	/** Starts connecting and returns at once; progress and the result arrive through the callbacks. */
	connect(options: ConnectOptions): SSHConnection;
	/**
	 * Argon2id with one lane (internal/sshclient/keychainkdf): the 32-byte key that opens a browser keychain, from its passphrase
	 * and 16-byte salt. Rejects (code "error") for a memory outside 19-128 MiB (in KiB), passes outside 2-6, another
	 * salt length, or an empty passphrase. Runs on the page's thread: the caller shows that it is working first.
	 */
	argon2id(passphrase: string, salt: Uint8Array, memoryKiB: number, passes: number): Promise<Uint8Array>;
}

declare global {
	var webssh: WebSSH | undefined;
}
