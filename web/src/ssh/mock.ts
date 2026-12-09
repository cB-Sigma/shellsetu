/**
 * An in-browser stand-in for the Go WebAssembly SSH client. DEVELOPMENT AND TESTS ONLY: it is loaded through a
 * dynamic import behind import.meta.env.DEV (loader.ts, targets.ts), so production bundles do not contain it.
 *
 * It follows the contract in api.ts: timed connection steps, host key checks, a small shell with real flow control,
 * keepalive latency, and SFTP over an in-memory tree with streamed, cancellable transfers.
 *
 * Hosts whose name contains a keyword behave specially:
 *   unreachable → target_unreachable    legacy → auth_failed       rekey → a new host key on every connection
 *   edge → presents a host certificate  slow → slow steps
 * Every host agrees on the post-quantum key exchange mlkem768x25519-sha256, except "legacy" (curve25519-sha256).
 * A login without a key (api.ts: `password`, `onAuthPrompt`) takes the password "demo". Hosts with "prod" in the name
 * take no password at all (password_unavailable); "legacy" asks its own questions, the way PAM does: the password and
 * then a verification code, "123456".
 * Shell commands: help, ls, cd, pwd, cat, echo, whoami, hostname, date, uname, colors, clear, spam [MiB],
 * drop [failures], stall, exit [status].
 */
import type { Target } from "../api";
import { KDF_BOUNDS } from "../keychain/drivers/local/crypto";
import { normalizePath } from "../lib/paths";
import { randomInt } from "../lib/random";
import { parseLookup } from "../suggest/lookup";
import type { AuthPrompt, ConnectOptions, ExecOptions, ExecResult, FileEntry, HostKeyInfo, Identity, IdentityInfo, SFTPClient, SSHAlgorithms, SSHConnection, SSHError, SSHStep, Transfer, TransferProgress, WebSSH } from "./api";
import { createTree, MockFs, nodeSize } from "./mockFs";
import { base64Encode, DEMO_CA_BLOB, fail, fingerprint, parseCertificate, parsePrivateKey, sameBytes, WireWriter } from "./mockWire";

export { demoIdentityFiles } from "./mockWire";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const CHUNK = 256 * 1024;

/** The addresses are from the ranges reserved for examples (RFC 5737): they are nobody's. */
export function mockTargets(): Target[] {
	return [
		{ name: "prod-web-1", host: "192.0.2.11" },
		{ name: "prod-web-2", host: "192.0.2.12" },
		{ name: "prod-db-1", host: "192.0.2.21" },
		{ name: "stage-server-1", host: "198.51.100.5" },
		{ name: "stage-worker-1", host: "198.51.100.17" },
		{ name: "edge-fra-1", host: "edge-fra-1.internal" },
		{ name: "rekeyed-build-1", host: "203.0.113.9" },
		{ name: "legacy-bastion", host: "bastion.internal" },
		{ name: "dc2-unreachable", host: "203.0.113.4" },
	];
}

/** A host and port as Go's net.JoinHostPort writes them, as a dial error names them. */
function hostPort(host: string, port: number): string {
	const shown = host.includes(":") ? "[" + host + "]" : host;
	return `${shown}:${port}`;
}

/** Knobs for scripted checks (window.__shellsetuMock in the browser). */
export interface MockControl {
	/** While true every new connection fails with relay_unreachable. */
	offline: boolean;
	/** The next N connections fail with relay_unreachable. */
	failNext: number;
	/** Multiplies every simulated delay (0 in unit tests). */
	delayScale: number;
	/** Simulated transfer speed in bytes per second. */
	transferRate: number;
	stats: { connects: number; pauses: number; resumes: number; bytesOut: number; hidden?: boolean };
	/** Drops every open connection with connection_lost. */
	dropAll(): void;
}

/** What a login without a key has to send: the mock's one password, and the code a "legacy" host asks for after it. */
export const MOCK_PASSWORD = "demo";
export const MOCK_CODE = "123456";

/** What the fake history file holds before anything is typed. */
const MOCK_HISTORY = ["sudo systemctl restart nginx", "journalctl -u nginx -f", "tail -f /var/log/syslog", "git status", "docker ps -a", "cd /var/www"];

const live = new Set<MockConnection>();

export const mockControl: MockControl = {
	offline: false,
	failNext: 0,
	delayScale: 1,
	transferRate: 6 * 1024 * 1024,
	stats: { connects: 0, pauses: 0, resumes: 0, bytesOut: 0 },
	dropAll() {
		// A copy: ending a connection takes it out of the set, and the page may open another at once.
		const open = [...live];
		for (const connection of open) connection.end(fail("connection_lost", "websocket: close 1006 (abnormal closure)"));
	},
};

const trees = new Map<string, MockFs>();
function fsFor(host: string): MockFs {
	let fs = trees.get(host);
	if (!fs) {
		fs = new MockFs(createTree(host));
		trees.set(host, fs);
	}
	return fs;
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms * mockControl.delayScale));

async function inspect(identity: Identity): Promise<IdentityInfo> {
	const key = parsePrivateKey(identity.privateKey ?? "");
	if (key.encrypted) {
		if (!identity.passphrase) throw fail("passphrase_required", "ssh: this private key is passphrase protected");
		if (identity.passphrase === "wrong") throw fail("bad_passphrase", "x509: decryption password incorrect");
	}
	let publicBlob = key.publicBlob;
	let certificate: IdentityInfo["certificate"];
	if (identity.certificate?.trim()) {
		const parsed = await parseCertificate(identity.certificate);
		if (publicBlob && !sameBytes(publicBlob, parsed.publicBlob)) throw fail("bad_identity", "ssh: certificate does not match the private key");
		publicBlob ??= parsed.publicBlob;
		certificate = parsed.certificate;
	}
	publicBlob ??= encoder.encode(identity.privateKey);
	return {
		keyType: key.keyType,
		fingerprint: await fingerprint(publicBlob),
		publicKey: `${key.keyType} ${base64Encode(publicBlob)}`,
		certificate,
	};
}

async function hostKeyFor(name: string): Promise<HostKeyInfo> {
	const seed = name.includes("rekey") ? `${name}:${crypto.getRandomValues(new Uint32Array(1))[0]}` : name;
	const material = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(`mock-host-key:${seed}`)));
	const blob = new WireWriter().string("ssh-ed25519").bytesField(material).finish();
	const isCertificate = name.includes("edge");
	return {
		type: isCertificate ? "ssh-ed25519-cert-v01@openssh.com" : "ssh-ed25519",
		fingerprint: await fingerprint(blob),
		isCertificate,
		caFingerprint: isCertificate ? await fingerprint(DEMO_CA_BLOB) : undefined,
		publicKey: `ssh-ed25519 ${base64Encode(blob)}`,
	};
}

/** What the handshake with a mock host agrees on: post-quantum, except for a "legacy" host. */
export function algorithmsFor(name: string): SSHAlgorithms {
	const legacy = name.includes("legacy");
	const direction = { cipher: "aes128-gcm@openssh.com" };
	return {
		keyExchange: legacy ? "curve25519-sha256" : "mlkem768x25519-sha256",
		postQuantum: !legacy,
		hostKey: "ssh-ed25519",
		clientToServer: direction,
		serverToClient: { ...direction },
	};
}

class MockConnection implements SSHConnection {
	private closed = false;
	private ready = false;
	private paused = false;
	private readonly resumeWaiters: Array<() => void> = [];
	private readonly timers = new Set<ReturnType<typeof setTimeout>>();
	private size: { cols: number; rows: number };
	private readonly name: string;
	private readonly fs: MockFs;
	private cwd = "/root";
	private line = "";
	private readonly history: string[] = [];
	private historyIndex = 0;
	private interrupt: (() => void) | null = null;
	private stalled = false;
	private sftpClient: MockSFTP | null = null;
	private readonly baseLatency = 18 + randomInt(31);

	/** Taken at connect(), as the real client does: the caller removes it from the options straight after. */
	private readonly identity: ConnectOptions["identity"];
	/** Taken at connect() too, and given up the first time it is sent. */
	private password: string | undefined;

	constructor(private readonly options: ConnectOptions) {
		this.identity = options.identity;
		this.password = options.password || undefined;
		this.name = targetName(options);
		this.fs = fsFor(this.name);
		this.size = { cols: options.cols, rows: options.rows };
		live.add(this);
		mockControl.stats.connects++;
	}

	/** Starts connecting; progress and the result arrive through the options' callbacks. */
	start(): void {
		void this.run();
	}

	private later(fn: () => void, ms: number): void {
		const timer = setTimeout(() => {
			this.timers.delete(timer);
			if (!this.closed) fn();
		}, ms * mockControl.delayScale);
		this.timers.add(timer);
	}

	private step(step: SSHStep): void {
		if (!this.closed) this.options.onStep(step);
	}

	private async run(): Promise<void> {
		const slow = this.name.includes("slow") ? 4 : 1;
		try {
			await sleep(0);
			// Each step ends the connection itself when it fails, and reports whether to go on.
			const signedIn = (await this.reachServer(slow)) && (await this.checkHostKey(slow)) && (await this.authenticate(slow));
			if (!signedIn) return;
			this.options.onBanner?.(`${this.name}: authorized access only. Activity is logged.\n`);
			this.options.onAlgorithms?.(algorithmsFor(this.name));
			// A connection for files only opens SFTP as its last step and has no shell to greet anyone.
			const shell = this.options.shell !== false;
			this.step(shell ? "shell" : "sftp");
			await sleep(220 * slow);
			if (this.closed) return;
			if (!shell) this.sftpClient = new MockSFTP(this.fs, this.home);
			this.ready = true;
			this.step("ready");
			if (shell) {
				this.out(this.motd());
				this.prompt();
			}
			this.later(() => this.reportLatency(), 80);
		} catch (error) {
			this.end(isSSHError(error) ? error : fail("error", String(error)));
		}
	}

	private async reachServer(slow: number): Promise<boolean> {
		this.step("relay");
		await sleep(260 * slow);
		if (this.closed) return false;
		if (mockControl.offline || mockControl.failNext > 0) {
			if (mockControl.failNext > 0) mockControl.failNext--;
			return this.endWith("relay_unreachable", "websocket: connection refused");
		}
		if (this.name.includes("unreachable")) {
			await sleep(1400);
			const target = mockTargets().find(t => t.name === this.name);
			return this.endWith("target_unreachable", `dial tcp ${hostPort(target?.host ?? this.options.host, target?.port ?? 22)}: i/o timeout`);
		}
		return true;
	}

	private async checkHostKey(slow: number): Promise<boolean> {
		this.step("handshake");
		await sleep(340 * slow);
		if (this.closed) return false;
		this.step("hostkey");
		await sleep(120 * slow);
		const accepted = await this.options.onHostKey(await hostKeyFor(this.name));
		if (this.closed) return false;
		return accepted || this.endWith("hostkey_rejected", "ssh: host key rejected");
	}

	private async authenticate(slow: number): Promise<boolean> {
		this.step("auth");
		await sleep(380 * slow);
		if (this.closed) return false;
		if (!this.identity && (this.password !== undefined || this.options.onAuthPrompt)) return this.loginByAsking();
		if (!this.identity) return this.endWith("bad_identity", "ssh: no key to log in with");
		const info = await inspect(this.identity);
		const now = Date.now() / 1000;
		if (this.name.includes("legacy")) return this.endWith("auth_failed", "ssh: unable to authenticate, attempted methods [none publickey]");
		if (!info.certificate) return true;
		const { validBefore, validAfter, principals } = info.certificate;
		if ((validBefore && now >= validBefore) || now < validAfter) return this.endWith("auth_failed", "ssh: certificate has expired or is not yet valid");
		if (!principals.includes(this.options.user)) return this.endWith("auth_failed", `ssh: principal "${this.options.user}" not in the certificate's set of valid principals`);
		return true;
	}

	/** A login without a key, as api.ts describes it: the password once, then whatever the server asks. */
	private async loginByAsking(): Promise<boolean> {
		if (this.name.includes("prod")) return this.endWith("password_unavailable", `${this.name} does not take a password for user "${this.options.user}"`);
		const given = this.password;
		this.password = undefined;
		const refused = () => this.endWith("password_refused", `${this.name} refused the password or the answers for user "${this.options.user}"`);
		if (!this.name.includes("legacy")) {
			const password = given ?? (await this.ask({ kind: "password", name: "", instruction: "", prompts: [{ text: "Password", echo: false }] }))?.[0];
			if (password === undefined) return false;
			return password === MOCK_PASSWORD || refused();
		}
		// The server's own questions, one per round. A password that was given answers the first (single, hidden) one.
		const password = given ?? (await this.ask({ kind: "server", name: "", instruction: "", prompts: [{ text: "Password: ", echo: false }] }))?.[0];
		if (password === undefined) return false;
		const code = (await this.ask({ kind: "server", name: "", instruction: "", prompts: [{ text: "Verification code: ", echo: true }] }))?.[0];
		if (code === undefined) return false;
		return (password === MOCK_PASSWORD && code === MOCK_CODE) || refused();
	}

	/** Puts a question to the page; undefined (and the connection ended, unless it already was) when it is not answered. */
	private async ask(prompt: AuthPrompt): Promise<string[] | undefined> {
		let answers: unknown = null;
		try {
			answers = await this.options.onAuthPrompt?.(prompt);
		} catch {
			// A rejection is "not answered".
		}
		if (this.closed) return undefined;
		if (!Array.isArray(answers) || answers.length !== prompt.prompts.length || answers.some(answer => typeof answer !== "string")) {
			this.endWith("auth_cancelled", `the login to ${this.name} was stopped before its question was answered`);
			return undefined;
		}
		return answers as string[];
	}

	/** Ends the connection for a reason; false, for a step to return. */
	private endWith(code: SSHError["code"], message: string): false {
		this.end(fail(code, message));
		return false;
	}

	private reportLatency(): void {
		if (this.stalled) return;
		this.options.onLatency?.(this.sampleLatency());
		this.later(() => this.reportLatency(), 30_000);
	}

	private sampleLatency(): number {
		return this.baseLatency + randomInt(10);
	}

	end(reason: SSHError): void {
		if (this.closed) return;
		this.closed = true;
		live.delete(this);
		for (const timer of this.timers) clearTimeout(timer);
		this.timers.clear();
		this.interrupt?.();
		this.sftpClient?.abortAll(fail("connection_lost", "connection lost"));
		this.options.onClose(reason);
	}

	// --- SSHConnection ---

	write(data: Uint8Array | string): void {
		if (this.closed || !this.ready || this.options.shell === false) return;
		this.input(typeof data === "string" ? data : decoder.decode(data));
	}

	resize(cols: number, rows: number): void {
		this.size = { cols, rows };
	}

	setPaused(paused: boolean): void {
		if (paused === this.paused) return;
		this.paused = paused;
		if (paused) mockControl.stats.pauses++;
		else {
			mockControl.stats.resumes++;
			for (const waiter of this.resumeWaiters.splice(0)) waiter();
		}
	}

	/** The mock's keepalives never time out, hidden or not; it only counts what it was told. */
	setHidden(hidden: boolean): void {
		mockControl.stats.hidden = hidden;
	}

	async ping(): Promise<number> {
		if (this.closed) throw fail("connection_lost", "connection closed");
		const latency = this.sampleLatency();
		await sleep(latency);
		return latency;
	}

	async sftp(): Promise<SFTPClient> {
		if (this.closed || !this.ready) throw fail("error", "ssh: connection is not ready");
		if (!this.sftpClient) {
			await sleep(150);
			this.sftpClient ??= new MockSFTP(this.fs, this.home);
		}
		return this.sftpClient;
	}

	/** Answers autocomplete's lookups (suggest/lookup.ts) from the fake history and file system; nothing else runs. */
	async exec(lookup: string, options?: ExecOptions): Promise<ExecResult> {
		if (this.closed) throw fail("closed", "the connection is closed");
		if (!this.ready) throw fail("error", "a command can run only on a connected session");
		const asked = parseLookup(lookup, options?.stdin);
		if (!asked) throw fail("error", `there is no lookup ${JSON.stringify(lookup)}`);
		await sleep(30);
		let stdout: string;
		if (asked.kind === "history") {
			stdout = [...MOCK_HISTORY, ...this.history].map(line => `${line}\n`).join("");
		} else {
			const dir = asked.home ? `${this.home}/${asked.dir}` : asked.dir;
			stdout = this.lookupPaths(dir, asked.prefix);
		}
		return { stdout, stderr: "", code: 0, truncated: false, timedOut: false };
	}

	private lookupPaths(dir: string, prefix: string): string {
		let entries: FileEntry[];
		try {
			entries = this.fs.list(normalizePath(dir));
		} catch {
			return "";
		}
		const shown = entries.filter(entry => entry.name.startsWith(prefix) && (prefix.startsWith(".") || !entry.name.startsWith(".")));
		return shown.map(entry => `${entry.name}${entry.kind === "directory" ? "/" : ""}\0`).join("");
	}

	close(): void {
		this.end(fail("closed", "closed"));
	}

	// --- shell ---

	private out(text: string): void {
		if (this.closed) return;
		const bytes = encoder.encode(text.replace(/\r?\n/g, "\r\n"));
		mockControl.stats.bytesOut += bytes.length;
		this.options.onData(bytes);
	}

	private motd(): string {
		return [
			`Welcome to Ubuntu 24.04.3 LTS (GNU/Linux 6.8.0-71-generic x86_64)`,
			``,
			`  System load:  0.42               Processes:             187`,
			`  Usage of /:   61.3% of 78.6GB    Users logged in:       1`,
			`  Memory usage: 38%                IPv4 address for ens3: ${mockTargets().find(t => t.name === this.name)?.host ?? "192.0.2.2"}`,
			``,
			`Last login: ${new Date(Date.now() - 5_400_000).toString().slice(0, 24)} from 10.8.0.14`,
			``,
		].join("\n");
	}

	private get home(): string {
		return this.options.user === "root" ? "/root" : `/home/${this.options.user}`;
	}

	/** The working directory as the prompt shows it: "~" for the home directory. */
	private where(): string {
		const home = this.home;
		if (this.cwd === home) return "~";
		return this.cwd.startsWith(home + "/") ? "~" + this.cwd.slice(home.length) : this.cwd;
	}

	private prompt(): void {
		const where = this.where();
		const sign = this.options.user === "root" ? "#" : "$";
		this.out(`\x1b[1;32m${this.options.user}@${this.name}\x1b[0m:\x1b[1;34m${where}\x1b[0m${sign} `);
	}

	private input(text: string): void {
		for (let i = 0; i < text.length; i++) {
			const ch = text[i];
			if (this.interrupt) {
				this.keyWhileBusy(ch);
				continue;
			}
			if (ch === "\x1b") {
				i += this.escapeSequence(text.slice(i));
				continue;
			}
			if (!this.key(ch)) return;
		}
	}

	/** While a command runs only Ctrl+C is heard. */
	private keyWhileBusy(ch: string): void {
		if (ch !== "\x03") return;
		this.interrupt?.();
		this.out("^C\n");
		this.prompt();
	}

	/**
	 * A CSI or SS3 sequence at the start of `text`: arrows walk the history, everything else is ignored. Returns how
	 * many characters after the Esc belong to it.
	 */
	private escapeSequence(text: string): number {
		// eslint-disable-next-line no-control-regex
		const match = /^\x1b[[O][0-9;]*[A-Za-z~]/.exec(text);
		if (!match) return 0;
		const final = match[0].at(-1);
		if (final === "A") this.recall(-1);
		else if (final === "B") this.recall(1);
		return match[0].length - 1;
	}

	/** One key at the prompt. False when it ended the session. */
	private key(ch: string): boolean {
		switch (ch) {
			case "\r":
			case "\n":
				this.enter();
				return true;
			case "\x7f":
			case "\b":
				this.backspace();
				return true;
			case "\x03":
				this.line = "";
				this.out("^C\n");
				this.prompt();
				return true;
			case "\x04":
				return this.endOfInput();
			case "\x0c":
				this.out("\x1b[H\x1b[2J");
				this.prompt();
				this.out(this.line);
				return true;
			case "\x15":
				this.replaceLine("");
				return true;
			default:
				if (ch >= " ") {
					this.line += ch;
					this.out(ch);
				}
				return true;
		}
	}

	private enter(): void {
		this.out("\n");
		const line = this.line.trim();
		this.line = "";
		if (line) this.history.push(line);
		this.historyIndex = this.history.length;
		this.execute(line);
	}

	private backspace(): void {
		if (!this.line) return;
		this.line = this.line.slice(0, -1);
		this.out("\b \b");
	}

	/** Ctrl+D: logs out from an empty line, and does nothing otherwise. */
	private endOfInput(): boolean {
		if (this.line) return true;
		this.out("logout\n");
		this.end({ code: "exited", message: "exit status 0", exitStatus: 0 });
		return false;
	}

	private replaceLine(next: string): void {
		this.out("\b \b".repeat(this.line.length) + next);
		this.line = next;
	}

	private recall(direction: -1 | 1): void {
		const index = Math.min(this.history.length, Math.max(0, this.historyIndex + direction));
		this.historyIndex = index;
		this.replaceLine(this.history[index] ?? "");
	}

	private resolve(path: string | undefined): string {
		const home = this.home;
		if (!path || path === "~") return home;
		if (path.startsWith("~/")) return normalizePath(home + path.slice(1));
		return normalizePath(path.startsWith("/") ? path : `${this.cwd}/${path}`);
	}

	private execute(line: string): void {
		const [command, ...args] = line.split(/\s+/);
		const done = () => this.prompt();
		switch (command) {
			case "":
			case undefined:
				return done();
			case "help":
				this.out("Mock shell. Commands: ls [-la] [path], cd, pwd, cat, echo, whoami, hostname, date, uname, colors, clear,\n  spam [MiB]      flood output to exercise flow control (Ctrl+C stops it)\n  drop [n]        lose the connection; the next n reconnects fail too\n  stall           stop answering keepalives (keepalive_timeout after a moment)\n  exit [status]   end the shell\n");
				return done();
			case "pwd":
				this.out(this.cwd + "\n");
				return done();
			case "whoami":
				this.out(this.options.user + "\n");
				return done();
			case "hostname":
				this.out(this.name + "\n");
				return done();
			case "date":
				this.out(new Date().toString() + "\n");
				return done();
			case "uname":
				this.out(args.includes("-a") ? `Linux ${this.name} 6.8.0-71-generic #71-Ubuntu SMP x86_64 GNU/Linux\n` : "Linux\n");
				return done();
			case "echo":
				this.out(args.join(" ") + "\n");
				return done();
			case "clear":
				this.out("\x1b[H\x1b[2J\x1b[3J");
				return done();
			case "stty":
				this.out(`${this.size.rows} ${this.size.cols}\n`);
				return done();
			case "cd":
				this.cd(args[0]);
				return done();
			case "ls":
			case "ll":
				this.ls(command === "ll" ? ["-la", ...args] : args);
				return done();
			case "cat":
				for (const arg of args) this.cat(arg);
				return done();
			case "colors":
				this.colors();
				return done();
			case "spam":
				return this.spam(Math.max(1, Number(args[0]) || 64));
			case "drop":
				mockControl.failNext = Math.max(0, Number(args[0]) || 0);
				return this.end(fail("connection_lost", "websocket: close 1006 (abnormal closure)"));
			case "stall":
				this.stalled = true;
				this.interrupt = () => undefined;
				return this.later(() => this.end(fail("keepalive_timeout", "ssh: no reply to keepalive for 30s")), 2500);
			case "exit":
			case "logout": {
				const status = Number(args[0]) || 0;
				this.out("logout\n");
				return this.end({ code: "exited", message: `exit status ${status}`, exitStatus: status });
			}
			default:
				this.out(`-bash: ${command}: command not found\n`);
				return done();
		}
	}

	private cd(path: string | undefined): void {
		const target = this.resolve(path);
		const node = this.fs.lookup(target);
		if (!node) this.out(`-bash: cd: ${path}: No such file or directory\n`);
		else if (node.kind === "directory") this.cwd = target;
		else this.out(`-bash: cd: ${path}: Not a directory\n`);
	}

	private cat(path: string): void {
		const node = this.fs.lookup(this.resolve(path));
		if (!node) this.out(`cat: ${path}: No such file or directory\n`);
		else if (node.kind === "directory") this.out(`cat: ${path}: Is a directory\n`);
		else this.out(decoder.decode(this.fs.slice(node, 0, 64 * 1024)));
	}

	private colors(): void {
		let out = "";
		for (let i = 0; i < 16; i++) out += `\x1b[48;5;${i}m   ${i === 7 || i === 15 ? "\x1b[0m\n" : ""}`;
		for (let i = 0; i < 72; i++) out += `\x1b[48;2;${Math.round(255 - i * 3.5)};${Math.round(i * 3.5)};180m `;
		this.out(out + "\x1b[0m\n\x1b[1mbold\x1b[0m \x1b[3mitalic\x1b[0m \x1b[4munderline\x1b[0m \x1b[2mdim\x1b[0m \x1b[31mred\x1b[0m \x1b[32mgreen\x1b[0m \x1b[33myellow\x1b[0m \x1b[34mblue\x1b[0m \x1b[35mmagenta\x1b[0m \x1b[36mcyan\x1b[0m  https://example.com/docs\n");
	}

	private ls(args: string[]): void {
		const flags = args.filter(a => a.startsWith("-")).join("");
		const target = this.resolve(args.find(a => !a.startsWith("-")) ?? this.cwd);
		let entries: FileEntry[];
		try {
			entries = this.fs.list(target);
		} catch {
			return this.out(`ls: cannot access '${target}': No such file or directory\n`);
		}
		entries = entries.filter(e => flags.includes("a") || !e.name.startsWith(".")).sort((a, b) => a.name.localeCompare(b.name));
		if (flags.includes("l")) {
			const shown = entries.slice(0, 400);
			this.out(`total ${entries.length}\n` + shown.map(e => `${e.modeText} 1 root root ${String(e.size).padStart(10)} ${new Date(e.modified * 1000).toISOString().slice(0, 16).replace("T", " ")} ${paint(e)}${e.linkTarget ? " -> " + e.linkTarget : ""}`).join("\n") + (shown.length ? "\n" : ""));
		} else {
			this.out(entries.slice(0, 400).map(paint).join("  ") + (entries.length ? "\n" : ""));
		}
	}

	/** Floods output as fast as the page takes it, honouring setPaused like the real client's channel reads. */
	private spam(megabytes: number): void {
		const total = megabytes * 1024 * 1024;
		let sent = 0;
		let lineNumber = 0;
		let stopped = false;
		this.interrupt = () => {
			stopped = true;
			this.interrupt = null;
		};
		const filler = " the quick brown fox jumps over the lazy dog 0123456789 \x1b[32mok\x1b[0m \x1b[33mwarn\x1b[0m \x1b[31mfail\x1b[0m";
		const pump = () => {
			if (stopped || this.closed) return;
			if (this.paused) {
				this.resumeWaiters.push(pump);
				return;
			}
			for (let burst = 0; burst < 4 && sent < total && !this.paused; burst++) {
				let chunk = "";
				while (chunk.length < 64 * 1024) chunk += `${String(++lineNumber).padStart(9)}${filler}\r\n`;
				const bytes = encoder.encode(chunk);
				sent += bytes.length;
				mockControl.stats.bytesOut += bytes.length;
				this.options.onData(bytes);
			}
			if (sent >= total) {
				this.interrupt = null;
				this.out(`\n${lineNumber} lines, ${megabytes} MiB\n`);
				this.prompt();
				return;
			}
			setTimeout(pump, 0);
		};
		pump();
	}
}

/** A name in the colour `ls` gives its kind. */
function paint(e: FileEntry): string {
	if (e.kind === "directory") return `\x1b[1;34m${e.name}\x1b[0m`;
	if (e.kind === "symlink") return `\x1b[1;36m${e.name}\x1b[0m`;
	return e.mode & 0o111 ? `\x1b[1;32m${e.name}\x1b[0m` : e.name;
}

function targetName(options: ConnectOptions): string {
	try {
		return new URL(options.url).searchParams.get("target") || options.host;
	} catch {
		return options.host;
	}
}

function isSSHError(value: unknown): value is SSHError {
	return !!value && typeof value === "object" && "code" in value;
}

class MockSFTP implements SFTPClient {
	private readonly active = new Set<(reason: SSHError) => void>();

	constructor(
		private readonly fs: MockFs,
		private readonly homeDirectory: string,
	) {}

	abortAll(reason: SSHError): void {
		// A copy: each abort takes itself out of the set.
		const aborts = [...this.active];
		for (const abort of aborts) abort(reason);
	}

	private async call<T>(fn: () => T): Promise<T> {
		await sleep(40 + randomInt(61));
		return fn();
	}

	home(): Promise<string> {
		return this.call(() => (this.fs.lookup(this.homeDirectory) ? this.homeDirectory : "/"));
	}
	realpath(path: string): Promise<string> {
		return this.call(() => {
			const normal = normalizePath(this.expand(path));
			const node = this.fs.need(normal, false);
			return node.kind === "symlink" ? normalizePath(node.target!) : normal;
		});
	}
	/** "~" and "~/…" are the home directory. */
	private expand(path: string): string {
		if (path === "~") return this.homeDirectory;
		return path.startsWith("~/") ? this.homeDirectory + path.slice(1) : path;
	}
	list(path: string): Promise<FileEntry[]> {
		return this.call(() => this.fs.list(path));
	}
	stat(path: string): Promise<FileEntry> {
		return this.call(() => this.fs.entry(path, this.fs.need(path)));
	}
	mkdir(path: string): Promise<void> {
		return this.call(() => this.fs.mkdir(path));
	}
	rename(from: string, to: string): Promise<void> {
		return this.call(() => this.fs.rename(from, to));
	}
	remove(path: string, recursive?: boolean): Promise<void> {
		return this.call(() => this.fs.remove(path, recursive));
	}
	chmod(path: string, mode: number): Promise<void> {
		return this.call(() => {
			this.fs.need(path).mode = mode & 0o7777;
		});
	}
	read(path: string, maxBytes: number): Promise<{ data: Uint8Array; truncated: boolean; size: number }> {
		return this.call(() => {
			const node = this.fs.need(path);
			if (node.kind === "directory") throw fail("sftp_failed", "is a directory");
			const size = nodeSize(node);
			return { data: this.fs.slice(node, 0, maxBytes), truncated: size > maxBytes, size };
		});
	}
	write(path: string, data: Uint8Array): Promise<void> {
		return this.call(() => this.fs.writeFile(path, { data: data.slice() }));
	}

	download(path: string, onProgress?: (progress: TransferProgress) => void): { stream: ReadableStream<Uint8Array>; size: number } & Transfer {
		const node = this.fs.lookup(path);
		const size = node?.kind === "file" ? nodeSize(node) : 0;
		let offset = 0;
		let settle!: { resolve(): void; reject(reason: SSHError): void };
		const done = new Promise<void>((resolve, reject) => (settle = { resolve, reject }));
		done.catch(() => undefined);
		let controller!: ReadableStreamDefaultController<Uint8Array>;
		let finished = false;
		const abort = (reason: SSHError) => {
			if (finished) return;
			finished = true;
			this.active.delete(abort);
			try {
				controller.error(reason);
			} catch {
				// already closed or cancelled
			}
			settle.reject(reason);
		};
		this.active.add(abort);
		const stream = new ReadableStream<Uint8Array>(
			{
				start: c => {
					controller = c;
					if (node?.kind !== "file") queueMicrotask(() => abort(fail("sftp_failed", node ? "is a directory" : "file does not exist")));
				},
				pull: async c => {
					if (finished) return;
					const chunk = this.fs.slice(node!, offset, CHUNK);
					await sleep((chunk.length / mockControl.transferRate) * 1000);
					if (finished) return;
					offset += chunk.length;
					if (chunk.length) c.enqueue(chunk);
					onProgress?.({ transferred: offset, total: size });
					if (offset >= size) {
						finished = true;
						this.active.delete(abort);
						c.close();
						settle.resolve();
					}
				},
				cancel: () => abort(fail("cancelled", "cancelled")),
			},
			{ highWaterMark: 2 },
		);
		return { stream, size, done, cancel: () => abort(fail("cancelled", "cancelled")) };
	}

	upload(path: string, source: ReadableStream<Uint8Array>, size: number, onProgress?: (progress: TransferProgress) => void): Transfer {
		const reader = source.getReader();
		let cancelled: SSHError | null = null;
		const abort = (reason: SSHError) => {
			cancelled ??= reason;
			void reader.cancel(reason).catch(() => undefined);
		};
		this.active.add(abort);
		const keep = size <= 4 * 1024 * 1024;
		const parts: Uint8Array[] = [];
		let transferred = 0;
		const sent = (piece: number) => {
			if (cancelled) throw cancelled;
			transferred += piece;
			onProgress?.({ transferred, total: size });
		};
		const done = (async () => {
			try {
				checkUploadTarget(this.fs, path);
				for (;;) {
					const { value, done } = await reader.read();
					if (cancelled) throw cancelled;
					if (done) break;
					await inPieces(value.length, sent); // NOSONAR: the stand-in paces a transfer chunk by chunk, as a real one arrives
					if (keep) parts.push(value);
				}
				this.fs.writeFile(path, keep ? { data: joined(parts, transferred) } : { virtualSize: transferred });
			} catch (error) {
				throw cancelled ?? (isSSHError(error) ? error : fail("sftp_failed", String(error)));
			} finally {
				this.active.delete(abort);
			}
		})();
		done.catch(() => undefined);
		return { done, cancel: () => abort(fail("cancelled", "cancelled")) };
	}

	close(): void {
		this.abortAll(fail("cancelled", "cancelled"));
	}
}

/** An upload needs a directory to go into, and must not be one itself. */
function checkUploadTarget(fs: MockFs, path: string): void {
	const parent = fs.lookup(normalizePath(path + "/.."));
	if (parent?.kind !== "directory") throw fail("sftp_failed", "file does not exist");
	if (fs.lookup(path)?.kind === "directory") throw fail("sftp_failed", "is a directory");
}

/**
 * Takes `length` bytes in SFTP-sized pieces at the simulated speed, so progress is smooth and a cancel takes effect at
 * once whatever the chunking. `sent` is told of each piece, and stops the upload by throwing.
 */
async function inPieces(length: number, sent: (piece: number) => void): Promise<void> {
	for (let offset = 0; offset < length; offset += CHUNK) {
		const piece = Math.min(CHUNK, length - offset);
		await sleep((piece / mockControl.transferRate) * 1000); // NOSONAR: the stand-in paces a transfer chunk by chunk, as a real one arrives
		sent(piece);
	}
}

function joined(parts: readonly Uint8Array[], length: number): Uint8Array {
	const data = new Uint8Array(length);
	let offset = 0;
	for (const part of parts) {
		data.set(part, offset);
		offset += part.length;
	}
	return data;
}

/**
 * Development only: NOT Argon2id. PBKDF2-SHA-256 with the same inputs, so the mock page's browser keychain works
 * without the WebAssembly; the bounds are those of the real one.
 */
async function mockArgon2id(passphrase: string, salt: Uint8Array, memoryKiB: number, passes: number): Promise<Uint8Array> {
	const { memoryKiB: memory, passes: rounds } = KDF_BOUNDS;
	if (!passphrase || salt.length !== 16 || memoryKiB < memory.min || memoryKiB > memory.max || passes < rounds.min || passes > rounds.max) throw fail("error", "keychain key derivation parameters are out of bounds");
	const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveBits"]);
	const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: new Uint8Array(salt), iterations: passes * 1000 + memoryKiB }, material, 256);
	return new Uint8Array(bits);
}

export function createMockWebSSH(): WebSSH {
	if (typeof window !== "undefined") (window as unknown as { __shellsetuMock: MockControl }).__shellsetuMock = mockControl;
	return {
		version: "mock",
		async generateKey() {
			const { demoIdentityFiles } = await import("./mockWire");
			const { privateKey } = demoIdentityFiles({ bare: true });
			return { privateKey, publicKey: (await inspect({ privateKey })).publicKey };
		},
		inspectIdentity: inspect,
		argon2id: mockArgon2id,
		connect: options => {
			const connection = new MockConnection(options);
			connection.start();
			return connection;
		},
	};
}
