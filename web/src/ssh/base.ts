/**
 * What every tab has, whatever it shows: one SSH connection to a host and the state machine around it (connect steps,
 * host key questions, auto-reconnect, latency). A terminal tab (session.ts) and a Files tab (filesSession.ts) each
 * add what they show; nothing here knows about xterm.js, so a Files tab never loads it.
 */
import { relayAddress, relayRefusal, targetId, type CertificateClaim, type Target } from "../api";
import { ensureCertificate } from "../auth/certificate";
import { certificatesFrom } from "../auth/signIn";
import { checkIdle, credentialFor, keychainStore, unlockKeychain } from "../keychain/store";
import { KeychainError } from "../keychain/vault";
import { isPersonal, knownHostsKey } from "../lib/address";
import { rememberConnection } from "../lib/connections";
import { chosenPortFor, choosePort, listedPort, onChosenPort } from "../lib/ports";
import type { IdentityRef } from "../lib/identityRef";
import { createStore, type Store } from "../lib/store";
import { targetsStore } from "../targets";
import "../styles/pane.css";
import type { LookupId } from "../suggest/lookup";
import type { AuthPrompt, ConnectOptions, ExecOptions, ExecResult, HostKeyInfo, Identity, IdentityInfo, SFTPClient, SSHAlgorithms, SSHConnection, SSHError, SSHStep, WebSSH } from "./api";
import { FINAL_REFUSALS, PageSSHError, preparationError, SessionFailure, toSSHError, type LocalErrorCode, type SessionError } from "./errors";
import { certificateClaim, sameClaim } from "./claim";
import { certificateState } from "./identity";
import { knownHosts, type KnownHost } from "./knownHosts";
import { loadWebSSH } from "./loader";
import { keyFor, loginFrom, type LoginMethod } from "./login";
import { decideOnClose } from "./reconnect";
import { followVisibility, onVisibility, pageHidden } from "./visibility";

/** What a tab shows: a shell in a terminal, or the host's files. */
export type TabKind = "terminal" | "files";

export type SessionStatus = "connecting" | "connected" | "reconnecting" | "ended";

export interface HostKeyPrompt {
	info: HostKeyInfo;
	/** "changed": a different key than the one remembered for this host. */
	kind: "new" | "changed";
	known?: KnownHost;
}

/**
 * The passphrase of a saved key that is stored encrypted, asked for when a connection uses the key. The page's own
 * question, in the shape of the login's questions so the same dialog asks it; the answer unlocks the key in this tab
 * and is not stored anywhere.
 */
export interface PassphrasePrompt {
	kind: "passphrase";
	/** The saved key's label. */
	name: string;
	instruction: "";
	prompts: [{ text: "Passphrase"; echo: false }];
	/** The passphrase given before did not unlock the key. */
	wrong: boolean;
	/** The browser keychain's own passphrase (it is locked), not a key's. */
	keychain?: true;
}

/** A question waiting for the person before or during a login. */
export type LoginQuestion = AuthPrompt | PassphrasePrompt;

export interface SessionState {
	status: SessionStatus;
	/** The step in progress while connecting or reconnecting. */
	step: SSHStep | null;
	/** Why the session ended, or why it is reconnecting. */
	error: SessionError | null;
	/** The connection has been up at least once: the tab has contents worth keeping. */
	everConnected: boolean;
	user: string;
	/** How this tab logs in to its server (login.ts). */
	login: LoginMethod;
	/**
	 * The identity of the person's keychain this tab logs in with, by ID and label; null for a tab that logs in with
	 * `login` alone. What it logs in with (the user name, the password or key) is fetched from Vault for each
	 * connection attempt and not kept.
	 */
	identity: IdentityRef | null;
	/**
	 * A question of the login that is waiting for the person: a password, what the server itself asks, or the
	 * passphrase of a saved key. Only the question is here; the answers go from the dialog straight to the
	 * connection and are not kept.
	 */
	authPrompt: LoginQuestion | null;
	latency: number | null;
	/**
	 * `at` is when the next attempt starts (epoch ms); null while an attempt is in progress, or while the attempt waits
	 * for the page to be shown again. `background`: the connection was lost while the page was hidden.
	 */
	reconnect: { attempt: number; at: number | null; background?: boolean } | null;
	hostKey: HostKeyPrompt | null;
	/** Terminal tabs only: the grid's size. */
	cols: number;
	rows: number;
	/** Terminal tabs only: the find bar is open. */
	findOpen: boolean;
	/** Terminal tabs only: output arrived while this tab was in the background. */
	unread: boolean;
	/** Terminal tabs only: the terminal rang its bell a moment ago (drives the visual bell). */
	bell: boolean;
	/** When the current (or last) connection came up, epoch ms; null before the first. For "Show logs". */
	connectedAt: number | null;
	/** The serial of the certificate that connection logged in with, as the relay was told; null when none or unknown. */
	certificateSerial: string | null;
	/** What the current (or last) connection's handshake agreed on: post-quantum or not; null before the first. */
	algorithms: SSHAlgorithms | null;
	/** The port the person chose for this listed server (lib/ports.ts); null: the port it is listed on. */
	port: number | null;
}

/** The part of ConnectOptions that differs between the kinds of tab. */
export type ConnectionShape = Pick<ConnectOptions, "shell" | "term" | "cols" | "rows">;

/** What one connection attempt logs in with; it lives as long as the attempt's preparation and no longer. */
type Secret = { kind: "password"; password: string | null } | { kind: "key"; identity: Identity };

interface Prepared {
	client: WebSSH;
	url: string;
	user: string;
	secret: Secret;
}

const KEYCHAIN_PROBLEMS: ReadonlyMap<string, LocalErrorCode> = new Map([
	["missing", "identity_missing"],
	["key_missing", "identity_key_missing"],
]);

/** Why an identity could not be fetched from the keychain, as a session error that carries the identity's label. */
function keychainProblem(error: unknown, identity: IdentityRef): SessionError {
	const local = (error instanceof KeychainError ? KEYCHAIN_PROBLEMS.get(error.reason) : undefined) ?? "keychain_unavailable";
	return { code: "error", message: identity.label, local };
}

let nextId = 1;

/** What is wrong with a key (and its certificate) for a new connection; null when it can be used. */
function identityProblem({ identity, info }: { identity: Identity | null; info: IdentityInfo | null }): SessionError | null {
	if (!identity) return { code: "bad_identity", message: "", local: "no_identity" };
	const certificate = certificateState(info, Date.now());
	if (certificate.state === "expired") return { code: "auth_failed", message: "", local: "certificate_expired" };
	if (certificate.state === "not_yet_valid") return { code: "auth_failed", message: "", local: "certificate_not_yet_valid" };
	return null;
}

export abstract class BaseSession {
	abstract readonly kind: TabKind;
	readonly id = `s${nextId++}`;
	readonly store: Store<SessionState>;

	protected connection: SSHConnection | null = null;
	protected disposed = false;
	/** True while this session's tab is the one in front. */
	protected front = false;
	private sftpClient: Promise<SFTPClient> | null = null;
	/** Bumped for every connection attempt; callbacks from an older attempt are ignored. */
	private epoch = 0;
	private started: boolean;
	private resolveHostKey: ((trusted: boolean) => void) | null = null;
	private resolveAuthPrompt: ((answers: string[] | null) => void) | null = null;
	/**
	 * The password typed when the tab was opened, held only until the tab's first connection attempt takes it. No
	 * later attempt has one: a reconnect asks again.
	 */
	private firstPassword: string | null;
	/** The user and login this tab last saved as a connection that worked, so a reconnect does not save it again. */
	private savedAs: string | null = null;
	private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	private latencyTimer: ReturnType<typeof setInterval> | null = null;
	/** Stops telling the connection whether the page is hidden (visibility.ts). */
	private stopVisibility: (() => void) | null = null;
	/** Stops waiting for the page to be shown again before the next reconnect attempt. */
	private stopWaitingToBeShown: (() => void) | null = null;

	/** The port the relay authorized for the latest connection (the ticket says it); undefined until one did. */
	private authorizedPort: number | undefined;
	private readonly onPort = (port: number): void => {
		this.authorizedPort = port;
	};

	/** The target as the relay is asked for it: on the port the person chose, when they did (lib/ports.ts). */
	dialTarget(): Target {
		return onChosenPort(this.target, this.state.port);
	}

	/** The target as it is reached: its port the one the relay authorized, where it said, else the one asked for. */
	shownTarget(): Target {
		const asked = this.dialTarget();
		if (this.authorizedPort === undefined || this.authorizedPort === listedPort(asked)) return asked;
		return { ...asked, port: this.authorizedPort };
	}

	/**
	 * Opens this tab's server on `port` from the next connection on (null: the port it is listed on), and remembers it
	 * for the server, so the next tab, a restored tab and a saved connection open it there too.
	 */
	setPort(port: number | null): void {
		const kept = choosePort(this.target, port);
		if (kept === this.state.port) return;
		this.authorizedPort = undefined;
		this.store.patch({ port: kept });
	}

	/**
	 * `restored`: a tab brought back after a reload. It opens as a placeholder that says so and connects only when
	 * asked, because the identity did not survive the reload. `login`: how the tab logs in (the deployment's default
	 * when left out); `password`: for a password login, the password for the first attempt. `identity`: the identity
	 * of the keychain to log in with instead (see SessionState.identity). `port`: the port to open a listed server on
	 * (null: the one it is listed on); left out, the one remembered for the server (lib/ports.ts).
	 */
	constructor(
		readonly target: Target,
		user: string,
		options: { restored?: boolean; login?: LoginMethod; password?: string; identity?: IdentityRef | null; port?: number | null } = {},
	) {
		this.started = options.restored === true;
		this.firstPassword = options.password || null;
		this.store = createStore<SessionState>({
			status: options.restored ? "ended" : "connecting",
			step: null,
			error: options.restored ? { code: "closed", message: "", local: "restored" } : null,
			everConnected: false,
			user,
			login: loginFrom(options.login),
			identity: options.identity ?? null,
			authPrompt: null,
			latency: null,
			reconnect: null,
			hostKey: null,
			cols: 0,
			rows: 0,
			findOpen: false,
			unread: false,
			bell: false,
			connectedAt: null,
			certificateSerial: null,
			algorithms: null,
			port: onChosenPort(target, options.port === undefined ? chosenPortFor(target) : options.port).chosenPort ?? null,
		});
	}

	get state(): SessionState {
		return this.store.get();
	}

	// --- what a kind of tab adds ---

	/** Whether the connection runs a shell, and the terminal it is for. */
	protected abstract connectionShape(): ConnectionShape;
	/** Hands the keyboard to what the tab shows. */
	abstract focus(): void;
	/** The server's pre-login banner. */
	protected abstract showBanner(text: string): void;
	/** Shell output. */
	protected abstract receive(chunk: Uint8Array): void;
	/** The connection is up; `again` when it had been up before in this tab. */
	protected abstract ready(again: boolean): void;
	/** The connection is gone: whatever was kept per connection is forgotten. */
	protected abstract connectionGone(): void;
	/** Brings the tab in line with the settings (and the theme in effect) after either changed. */
	applySettings(): void {
		// Nothing here follows a setting.
	}

	/** Tells the session whether its tab is the one in front. */
	setFront(front: boolean): void {
		this.front = front;
		if (front && this.state.unread) this.store.patch({ unread: false });
	}

	/** Starts the first connection, once; a restored tab waits to be asked instead. */
	start(): void {
		if (this.started) return;
		this.started = true;
		this.connect();
	}

	// --- connection ---

	/** Starts a connection attempt. "auto" is a reconnect attempt: what the tab shows stays, a banner shows progress. */
	connect(mode: "manual" | "auto" = "manual"): void {
		if (this.disposed) return;
		this.clearReconnectTimer();
		this.dropConnection();
		const epoch = ++this.epoch;
		const state = this.state;
		const attempt = mode === "auto" ? (state.reconnect?.attempt ?? 1) : 0;
		// A method this deployment does not offer (a tab saved under other settings) becomes the default.
		const login = loginFrom(state.login);
		this.store.patch(
			mode === "auto"
				? { status: "reconnecting", step: "relay", reconnect: { attempt, at: null, background: state.reconnect?.background }, hostKey: null, authPrompt: null, login }
				: { status: "connecting", step: "relay", error: null, reconnect: null, hostKey: null, authPrompt: null, latency: null, login },
		);
		// Taken by this attempt, whatever comes of it; from here on it lives in this call only.
		const password = this.firstPassword;
		this.firstPassword = null;
		const identity = state.identity;

		// With an imported key what is wrong with it is known now; with a signed one the certificate may still be on
		// its way (or due for renewal), so that is waited for first. A password login needs neither, and an identity
		// of the keychain brings its own.
		const problem = login === "key" && !identity ? identityProblem(keyFor("key")) : null;
		if (problem) return this.closed(epoch, problem);

		this.prepare(epoch, login, identity, password, mode === "auto").then(
			prepared => {
				if (epoch === this.epoch && !this.disposed) this.open(epoch, prepared);
			},
			(error: unknown) => this.closed(epoch, preparationError(error)),
		);
	}

	/** Hands a prepared attempt to the SSH client, and takes what it logs in with off everything that stays. */
	private open(epoch: number, prepared: Prepared): void {
		const options: ConnectOptions = this.connectOptions(epoch, prepared.user, prepared.url);
		const { secret } = prepared;
		if (secret.kind === "password") {
			if (secret.password) options.password = secret.password;
			// Whatever the server asks beyond that (or the password itself, when none was typed yet) is put to
			// the person. A key login is given no way to ask, so a refused key stays a refusal.
			options.onAuthPrompt = prompt => (epoch === this.epoch && !this.disposed ? this.askAuthPrompt(prompt) : Promise.resolve(null));
		} else {
			options.identity = secret.identity;
		}
		this.connection = prepared.client.connect(options);
		this.stopVisibility = followVisibility(this.connection);
		// The client parsed the identity during connect() and keeps only the key it signs with; a password it
		// reads there too, and drops after the handshake. Its callbacks hold this object for as long as the
		// session lives, so the key text, passphrase and password are taken off it now: "Remove identity" then
		// really leaves no copy behind an open session, and no password outlives its one attempt here. The same
		// goes for what came from the keychain: the next attempt fetches it again.
		delete options.identity;
		delete options.password;
		prepared.secret = { kind: "password", password: null };
	}

	/**
	 * What a connection needs before it can start: with signed certificates one that is valid now, the SSH client,
	 * what it logs in with, and the relay's address for this session (with sign-in, a ticket: asked for last,
	 * because it lasts half a minute). `typed` is a password that was typed for this attempt.
	 *
	 * A login with a certificate tells the relay, with the ticket request, which certificate it is (claim.ts); a
	 * password login and a key without a certificate say nothing. `automatic` for a reconnect nobody asked for just
	 * now: what it reads of a browser keychain does not count as use.
	 */
	private async prepare(epoch: number, login: LoginMethod, identity: IdentityRef | null, typed: string | null, automatic: boolean): Promise<Prepared> {
		if (login === "certificate" && !identity && certificatesFrom()) {
			await ensureCertificate().catch((error: unknown) => {
				throw new SessionFailure({ code: "error", message: error instanceof Error ? error.message : "", local: "certificate_unavailable" });
			});
			const problem = identityProblem(keyFor("certificate"));
			if (problem) throw new SessionFailure(problem);
		}
		const client = await loadWebSSH().catch((error: unknown) => {
			throw new SessionFailure({ code: "error", message: error instanceof Error ? error.message : String(error), local: "engine_failed" });
		});
		// An identity that was saved a moment ago comes with the password that was typed for it: nothing to fetch.
		if (identity && !typed) {
			const { user, secret, claim } = await this.fromKeychain(epoch, identity, client, automatic);
			return { client, user, secret, url: await relayAddress(this.dialTarget(), claim, this.onPort) };
		}
		const user = this.state.user;
		if (login === "password" || identity) return { client, url: await relayAddress(this.dialTarget(), null, this.onPort), user, secret: { kind: "password", password: typed } };
		const { url, identity: own } = await this.withOwnKey(login);
		return { client, url, user, secret: { kind: "key", identity: own } };
	}

	/**
	 * The relay's address for a session that logs in with the person's key or certificate, and that key. The relay
	 * is told which certificate before the key is read, and the key is read last (nothing that outlives this call
	 * may keep the key text, and a key removed while the ticket was on its way is not used). Should the certificate
	 * have been replaced in between (a renewal), the ticket names the old one: another is asked for, so that what
	 * the relay was told is what the session logs in with.
	 */
	private async withOwnKey(login: "certificate" | "key"): Promise<{ url: string; identity: Identity }> {
		for (;;) {
			const claim = certificateClaim(keyFor(login).info);
			const url = await relayAddress(this.dialTarget(), claim, this.onPort);
			const own = keyFor(login);
			if (!own.identity) throw new SessionFailure({ code: "bad_identity", message: "", local: "no_identity" });
			if (sameClaim(claim, certificateClaim(own.info))) return { url, identity: own.identity };
		}
	}

	/**
	 * Fetches from the person's keychain what `ref` logs in with, for this attempt only: the user name and the
	 * password, or the saved key, whose passphrase is asked for when it is stored encrypted.
	 */
	private async fromKeychain(epoch: number, ref: IdentityRef, client: WebSSH, automatic: boolean): Promise<Pick<Prepared, "user" | "secret"> & { claim: CertificateClaim | null }> {
		await this.openKeychain(epoch, ref);
		const credential = await credentialFor(ref, { automatic }).catch((error: unknown) => {
			throw new SessionFailure(keychainProblem(error, ref));
		});
		const { user } = credential;
		// The tab shows who it really logs in as, and how: the keychain says both.
		// (And what the identity is called now, should it have been renamed since the reference was saved.)
		if (epoch === this.epoch && !this.disposed) this.store.patch({ user, login: loginFrom(credential.kind), identity: { id: ref.id, label: credential.label } });
		if (credential.kind === "password") return { user, secret: { kind: "password", password: credential.password }, claim: null };
		const identity: Identity = { privateKey: credential.privateKey };
		if (credential.certificate) identity.certificate = credential.certificate;
		const info = await this.unlock(epoch, client, identity, credential.keyLabel);
		// A saved key that has its certificate logs in with it: the relay is told which, as for any certificate.
		return { user, secret: { kind: "key", identity }, claim: certificateClaim(info) };
	}

	/**
	 * A browser keychain that is locked is unlocked first, in the tab's own question: its passphrase is asked for until
	 * it opens the keychain or the person cancels. One whose auto-lock is due by the clock (its timer held back in a
	 * background tab, or a computer that slept) locks first, and is asked for too. Nothing is asked of a keychain
	 * that is not locked.
	 */
	private async openKeychain(epoch: number, ref: IdentityRef): Promise<void> {
		checkIdle();
		let wrong = false;
		while (keychainStore.get().status === "locked") {
			if (epoch !== this.epoch || this.disposed) throw new SessionFailure({ code: "auth_cancelled", message: "" });
			const answers = await this.askAuthPrompt({ kind: "passphrase", name: "Keychain", instruction: "", prompts: [{ text: "Passphrase", echo: false }], wrong, keychain: true }); // NOSONAR: asks the person again until the passphrase is right
			if (!answers?.[0]) throw new SessionFailure({ code: "auth_cancelled", message: "" });
			try {
				await unlockKeychain(answers[0]); // NOSONAR: asks the person again until the passphrase is right
			} catch (error) {
				if (!(error instanceof KeychainError) || error.reason !== "locked") throw new SessionFailure(keychainProblem(error, ref));
			}
			wrong = true;
		}
	}

	/**
	 * Has the SSH client read a saved key, asking for its passphrase for as long as the key needs one. Resolves with
	 * what the client read: the key's description, never the key.
	 */
	private async unlock(epoch: number, client: WebSSH, identity: Identity, keyLabel: string): Promise<IdentityInfo> {
		for (;;) {
			let failure: SSHError;
			try {
				return await client.inspectIdentity(identity); // NOSONAR: asks the person again until the passphrase is right
			} catch (reason) {
				failure = toSSHError(reason);
			}
			if (failure.code !== "passphrase_required" && failure.code !== "bad_passphrase") throw new SessionFailure({ code: "bad_identity", message: failure.message });
			if (epoch !== this.epoch || this.disposed) throw new SessionFailure({ code: "auth_cancelled", message: "" });
			const answers = await this.askAuthPrompt({ kind: "passphrase", name: keyLabel, instruction: "", prompts: [{ text: "Passphrase", echo: false }], wrong: failure.code === "bad_passphrase" }); // NOSONAR: asks the person again until the passphrase is right
			if (!answers?.[0]) throw new SessionFailure({ code: "auth_cancelled", message: "" });
			identity.passphrase = answers[0];
		}
	}

	/** The relay's address as this kind of tab connects to it; a terminal adds its AI handle (ssh/session.ts). */
	protected relayURLFor(url: string): string {
		return url;
	}

	/** Everything connect() needs except what it logs in with, which is added at the last moment and removed straight after. */
	private connectOptions(epoch: number, user: string, url: string): ConnectOptions {
		const current = () => epoch === this.epoch && !this.disposed;
		return {
			url: this.relayURLFor(url),
			host: this.target.name,
			user,
			...this.connectionShape(),
			onStep: step => current() && this.stepped(step),
			onHostKey: hostKey => (current() ? this.checkHostKey(hostKey) : Promise.resolve(false)),
			onBanner: text => current() && this.showBanner(text),
			onAlgorithms: algorithms => current() && this.store.patch({ algorithms }),
			onData: chunk => current() && this.receive(chunk),
			onLatency: milliseconds => current() && this.store.patch({ latency: Math.round(milliseconds) }),
			onClose: reason => this.closed(epoch, toSSHError(reason)),
		};
	}

	private stepped(step: SSHStep): void {
		if (step !== "ready") {
			this.store.patch({ step });
			return;
		}
		const again = this.state.everConnected;
		// What worked is what the next click on this server uses (the user and the login's name, nothing it logged in
		// with). A reconnect of the same tab is not a new choice and does not move it to the front again.
		const { user, login, identity } = this.state;
		const saved = `${user} ${login} ${identity?.id ?? ""}`;
		if (this.savedAs !== saved) {
			this.savedAs = saved;
			rememberConnection(this.target, user, login, Date.now(), identity);
		}
		// What "Show logs" searches for: this connection's start and, for the person's own key or certificate, its serial.
		const certificateSerial = login === "password" || identity ? null : (certificateClaim(keyFor(login).info)?.certificateSerial ?? null);
		this.store.patch({ status: "connected", step: null, error: null, reconnect: null, everConnected: true, authPrompt: null, connectedAt: Date.now(), certificateSerial });
		this.ready(again);
		this.latencyTimer = setInterval(() => this.measureLatency(), 15_000);
	}

	/** Keeps the latency reading fresh between the client's own 30 s keepalives, while the tab is visible. */
	private measureLatency(): void {
		if (document.visibilityState !== "visible" || !this.connection) return;
		const epoch = this.epoch;
		this.connection.ping().then(
			milliseconds => epoch === this.epoch && this.state.status === "connected" && this.store.patch({ latency: Math.round(milliseconds) }),
			() => undefined,
		);
	}

	private checkHostKey(info: HostKeyInfo): Promise<boolean> {
		const { key, legacy } = knownHostsKey(this.shownTarget());
		// A listed server called so keeps what is kept under that name; while the list is not loaded, any name might be
		// one, so the entry is kept (as the CLI does when it cannot read the list).
		const servers = targetsStore.get();
		const listed = legacy !== undefined && (servers.status !== "ready" || servers.targets.some(target => !isPersonal(target) && target.name === legacy.name));
		const verdict = knownHosts.check(key, info, legacy, listed);
		if (verdict.status === "trusted") return Promise.resolve(true);
		return new Promise<boolean>(resolve => {
			this.resolveHostKey = resolve;
			this.store.patch({ hostKey: { info, kind: verdict.status, known: verdict.status === "changed" ? verdict.known : undefined } });
		});
	}

	/** The user's answer to the host key question. Trusting remembers the key for this host name and port. */
	answerHostKey(trust: boolean): void {
		const prompt = this.state.hostKey;
		const resolve = this.resolveHostKey;
		this.resolveHostKey = null;
		if (!prompt) return;
		if (trust) knownHosts.trust(knownHostsKey(this.shownTarget()).key, prompt.info);
		this.store.patch({ hostKey: null });
		resolve?.(trust);
	}

	/** Shows a question of the login and resolves with the person's answers, or null when they give none. */
	private askAuthPrompt(prompt: LoginQuestion): Promise<string[] | null> {
		// One question at a time: an unanswered one that is still here was abandoned by the client.
		this.resolveAuthPrompt?.(null);
		return new Promise<string[] | null>(resolve => {
			this.resolveAuthPrompt = resolve;
			this.store.patch({ authPrompt: prompt });
		});
	}

	/** The person's answers to the login's question, one per prompt; null stops the login (auth_cancelled). */
	answerAuthPrompt(answers: string[] | null): void {
		const resolve = this.resolveAuthPrompt;
		this.resolveAuthPrompt = null;
		if (this.state.authPrompt) this.store.patch({ authPrompt: null });
		resolve?.(answers);
	}

	private closed(epoch: number, reason: SessionError): void {
		if (epoch !== this.epoch || this.disposed) return;
		const settling = ++this.epoch;
		this.connection = null;
		this.forgetConnectionState();
		if (reason.code !== "relay_unreachable" || reason.local) return this.settle(reason);
		// The WebSocket would not open. Ask the relay whether it refused (and why) before deciding what to show and
		// whether to try again.
		void relayRefusal(targetId(this.target), this.state.port ?? 0).then(refusal => {
			if (settling !== this.epoch || this.disposed) return;
			this.settle(refusal ? { ...reason, local: refusal } : reason);
		});
	}

	/** Decides what follows a closed connection: wait and reconnect, or stop and say why. */
	private settle(reason: SessionError): void {
		const state = this.state;
		const decision = decideOnClose(reason, {
			everConnected: state.everConnected,
			failedAttempts: state.status === "reconnecting" ? (state.reconnect?.attempt ?? 0) : 0,
			// A server the relay no longer lists, a refusal or a lapsed sign-in will not come right by waiting.
			stopped: reason.local !== undefined && FINAL_REFUSALS.has(reason.local),
		});
		if (decision.action === "reconnect") {
			const at = Date.now() + decision.delaySeconds * 1000;
			// Lost while the page was hidden; a failed attempt keeps what was said of the loss it is retrying.
			const background = (state.status === "reconnecting" ? state.reconnect?.background : pageHidden()) || undefined;
			this.store.patch({ status: "reconnecting", step: null, error: reason, hostKey: null, authPrompt: null, reconnect: { attempt: decision.attempt, at, background } });
			this.reconnectTimer = setTimeout(() => this.attemptWhenShown(), decision.delaySeconds * 1000);
			return;
		}
		this.store.patch({ status: "ended", step: null, error: reason, hostKey: null, authPrompt: null, reconnect: null });
	}

	/**
	 * The next reconnect attempt, now, or when the page is shown again if it is hidden: nobody is there to answer a
	 * question it might ask (a password, a changed host key), and attempts in a hidden page would only add up.
	 */
	private attemptWhenShown(): void {
		this.reconnectTimer = null;
		if (!pageHidden()) return this.connect("auto");
		// Only a connection that was lost while the page was hidden is said to have been (settle notes it).
		const { attempt = 1, background } = this.state.reconnect ?? {};
		this.store.patch({ reconnect: { attempt, at: null, background } });
		this.stopWaitingToBeShown = onVisibility(hidden => {
			if (!hidden) this.connect("auto");
		});
	}

	private forgetConnectionState(): void {
		this.stopVisibility?.();
		this.stopVisibility = null;
		this.sftpClient = null;
		this.connectionGone();
		if (this.latencyTimer) clearInterval(this.latencyTimer);
		this.latencyTimer = null;
		const resolve = this.resolveHostKey;
		this.resolveHostKey = null;
		resolve?.(false);
		// A question still open belongs to the connection that is gone: answered with nothing, which lets the client go.
		const answer = this.resolveAuthPrompt;
		this.resolveAuthPrompt = null;
		answer?.(null);
	}

	/** Closes the current connection without reacting to its onClose. */
	private dropConnection(): void {
		const connection = this.connection;
		this.connection = null;
		this.epoch++;
		this.forgetConnectionState();
		try {
			connection?.close();
		} catch {
			// already gone
		}
	}

	private clearReconnectTimer(): void {
		if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
		this.reconnectTimer = null;
		this.stopWaitingToBeShown?.();
		this.stopWaitingToBeShown = null;
	}

	/** Skips the wait: used by "Reconnect now", and when the network or the tab comes back. */
	reconnectNow(): void {
		const state = this.state;
		if (state.status === "reconnecting" && state.reconnect?.at != null) this.connect("auto");
	}

	/** The status bar's Reconnect: a fresh connection, whatever the current state. */
	reconnect(): void {
		this.connect(this.state.everConnected && this.state.status !== "ended" ? "auto" : "manual");
	}

	/** Stop reconnecting, or disconnect a live session; the tab and what it shows stay. */
	disconnect(): void {
		if (this.state.status === "ended") return;
		const reason: SessionError = this.state.status === "reconnecting" && this.state.error ? this.state.error : { code: "closed", message: "" };
		this.clearReconnectTimer();
		this.dropConnection();
		this.store.patch({ status: "ended", step: null, error: reason, hostKey: null, authPrompt: null, reconnect: null });
	}

	/**
	 * Chooses how the next connection of this tab logs in: with `login`, or with an identity of the keychain. Choosing
	 * a login lets go of the identity the tab used before.
	 */
	setLogin(login: LoginMethod, identity: IdentityRef | null = null): void {
		this.store.patch({ login: loginFrom(login), identity });
	}

	setUser(user: string): void {
		this.store.patch({ user });
	}

	/** SFTP on this session's connection; one client per connection. */
	sftp(): Promise<SFTPClient> {
		if (!this.connection || this.state.status !== "connected") return Promise.reject<SFTPClient>(new PageSSHError("connection_lost", "not connected"));
		this.sftpClient ??= this.connection.sftp();
		const pending = this.sftpClient;
		pending.catch(() => {
			if (this.sftpClient === pending) this.sftpClient = null;
		});
		return pending;
	}

	/**
	 * Runs one of autocomplete's fixed lookups on this session's connection, beside its shell (api.ts
	 * SSHConnection.exec). Rejects when the tab is not connected.
	 */
	exec(lookup: LookupId, options?: ExecOptions): Promise<ExecResult> {
		if (!this.connection || this.state.status !== "connected") return Promise.reject<ExecResult>(new PageSSHError("connection_lost", "not connected"));
		return this.connection.exec(lookup, options);
	}

	/** Ends the connection for good; the tab is being closed. */
	dispose(): void {
		if (this.disposed) return;
		this.clearReconnectTimer();
		this.dropConnection();
		this.disposed = true;
	}
}
