/** App-level UI state and the actions several components share. */
import { APIError, checkPersonal, relayNotices, type Target } from "./api";
import { renewCertificate } from "./auth/certificate";
import { authStore, canUseRelay, certificatesFrom, signIn, signOut } from "./auth/signIn";
import { keychainPresent } from "./keychain/store";
import { listedAt, personalId, shownAddress, typedEndpoint } from "./lib/address";
import { forgetConnection, preferredConnection, savedFor } from "./lib/connections";
import type { IdentityRef } from "./lib/identityRef";
import { matchTarget, notFoundMessage, parseOpenLink, withoutOpenLink } from "./lib/openLink";
import { drawerStore } from "./lib/drawer";
import { createStore } from "./lib/store";
import { nameProblem, targetOf, type PersonalHost } from "./personal/model";
import { declineMove, moveToKeychain, personalAvailable, personalStore, removePersonal, renamePersonal, savePersonal } from "./personal/store";
import { snippetKeystrokes, terminalCdCommand } from "./lib/terminalText";
import { transfersStore } from "./sftp/transfers";
import type { TabKind } from "./ssh/base";
import { canConnect, certificateState, clearIdentity, clearOwnKey, identityStore } from "./ssh/identity";
import { refusalText } from "./ssh/errors";
import { defaultLogin, keyFor, loginFrom, type LoginMethod } from "./ssh/login";
import type { Session } from "./ssh/session";
import { targetsStore } from "./targets";
import { activate, closeAll, closeSession, connectRestored, openFiles, openOrFocus, openSession, restoredSessions, sessionsStore, tabsSettled, type AnySession } from "./ssh/sessions";

export interface IdentityDialogState {
	/** Why it opened by itself, shown as a notice. */
	reason?: "missing" | "expired";
	/** The host to connect to once an identity is imported, and how (see connectTo). */
	pending?: { target: Target } & ConnectChoice;
	/** Connect the tabs restored after a reload once an identity is imported. */
	reconnectRestored?: boolean;
	/** The tab (its session's id) to connect again once a key is imported: its login was changed to "My key". */
	retry?: string;
	/** Opened from the keychain: the key is saved there and not taken into this tab's memory. */
	saveOnly?: boolean;
}

/** The dialogs opened from the sidebar, the palette or a shortcut; one at a time. */
export type AppDialog = "settings" | "shortcuts" | "about" | "snippets" | "keychain" | "newConnection";

export interface Toast {
	id: number;
	message: string;
	tone: "neutral" | "ok" | "error";
}

export interface ConfirmRequest {
	kind: "confirm";
	title: string;
	body: string;
	/** Text shown under the body exactly as given, in the terminal's font (what is about to be pasted, say). */
	preview?: string;
	confirmLabel: string;
	danger?: boolean;
	resolve(value: boolean): void;
}

export interface PromptRequest {
	kind: "prompt";
	title: string;
	label: string;
	initial: string;
	confirmLabel: string;
	/** Selects the name without its extension, the way file managers do. */
	selectStem?: boolean;
	/** Runs the action; a thrown error is shown under the field and the dialog stays open. */
	submit(value: string): Promise<void>;
	resolve(value: boolean): void;
}

/** How connectTo opens a host. */
export interface ConnectChoice {
	/** A terminal (the default) or the host's files. */
	kind?: TabKind;
	/** Always a new tab; otherwise the host's open tab of that kind is brought to the front when there is one. */
	newTab?: boolean;
	/** Connect as this user, in a new tab. */
	user?: string;
	/** Terminal tabs: keystrokes typed into the new shell, already made safe to type. Always a new tab. */
	startWith?: string;
	/**
	 * How to log in, in a new tab. Left out together with `user`: what last worked on this host (its most recent saved
	 * connection), else the deployment's default (the certificate from sign-in, or the imported key).
	 */
	login?: LoginMethod;
	/**
	 * Log in with this identity of the person's keychain, in a new tab: its user name and its password or key are
	 * fetched from Vault when the tab connects. Left out together with `user` and `login`: the identity the host's
	 * most recent saved connection used, if it used one.
	 */
	identity?: IdentityRef;
	/**
	 * Open a listed server on this port (lib/ports.ts), in a new tab; null: on its own port. Left out: the port
	 * remembered for it.
	 */
	port?: number | null;
}

export interface UIState {
	palette: boolean;
	/** What the palette's field holds when it opens. */
	paletteQuery: string;
	identityDialog: IdentityDialogState | null;
	dialog: AppDialog | null;
	toasts: readonly Toast[];
	request: ConfirmRequest | PromptRequest | null;
}

export const uiStore = createStore<UIState>({ palette: false, paletteQuery: "", identityDialog: null, dialog: null, toasts: [], request: null });

let toastId = 1;
/** Shows a message for a few seconds; `ms` keeps a longer one up for longer. */
export function toast(message: string, tone: Toast["tone"] = "neutral", ms: number = tone === "error" ? 6000 : 3200): void {
	const id = toastId++;
	uiStore.set(state => ({ ...state, toasts: [...state.toasts.slice(-3), { id, message, tone }] }));
	setTimeout(() => uiStore.set(state => ({ ...state, toasts: state.toasts.filter(t => t.id !== id) })), ms);
}

export function confirm(options: Omit<ConfirmRequest, "kind" | "resolve">): Promise<boolean> {
	return new Promise(resolve => uiStore.patch({ request: { kind: "confirm", ...options, resolve } }));
}

export function prompt(options: Omit<PromptRequest, "kind" | "resolve">): Promise<boolean> {
	return new Promise(resolve => uiStore.patch({ request: { kind: "prompt", ...options, resolve } }));
}

export function closeRequest(value: boolean): void {
	const { request } = uiStore.get();
	if (!request) return;
	uiStore.patch({ request: null });
	request.resolve(value);
}

/** True while something modal is open (the phone layout's drawer too): global shortcuts wait until it is closed. */
export function modalOpen(): boolean {
	const { palette, identityDialog, dialog, request } = uiStore.get();
	return palette || identityDialog !== null || dialog !== null || request !== null || drawerStore.get().open;
}

export const openPalette = () => uiStore.patch({ palette: true, paletteQuery: "" });
/** What to type into the palette to see the "Open files on <host>" entries. */
export const FILES_QUERY = "Open files on ";
/** The palette, already narrowed to the hosts whose files can be opened. */
export const openFilesPalette = () => uiStore.patch({ palette: true, paletteQuery: FILES_QUERY });
export const openDialog = (dialog: AppDialog) => uiStore.patch({ dialog, palette: false });
/** Opens the keychain, where the person has one (or a browser keychain to set up or unlock). */
export function openKeychain(): void {
	if (keychainPresent()) openDialog("keychain");
}
/** Opens "New connection", where the service has connections of a person's own and their list could be read. */
export function openNewConnection(): void {
	if (personalAvailable()) openDialog("newConnection");
}
export const closeDialog = () => uiStore.patch({ dialog: null });
export const closePalette = () => uiStore.patch({ palette: false });
export const openIdentityDialog = (state: IdentityDialogState = {}) => uiStore.patch({ identityDialog: state, palette: false });
export const closeIdentityDialog = () => uiStore.patch({ identityDialog: null });

/** True when nothing can be opened yet because the person has to sign in; says so. */
function signInFirst(): boolean {
	if (canUseRelay()) return false;
	toast(authStore.get().status === "signed_out" ? "Sign in to connect." : "This service can't open sessions right now.", "error");
	return true;
}

/**
 * True when a connection can start with what `login` logs in with. A password login always can (the password is
 * asked for), and so can one with the certificate from sign-in: the session waits for the certificate itself. With
 * an imported key the import dialog opens first when it is missing or its certificate has expired, so an expired
 * certificate never reaches the server.
 */
function identityReady(login: LoginMethod, pending: Pick<IdentityDialogState, "pending" | "reconnectRestored" | "retry">): boolean {
	if (login !== "key") return true;
	const { identity, info } = keyFor("key");
	if (!identity) {
		openIdentityDialog({ reason: "missing", ...pending });
		return false;
	}
	if (!canConnect(certificateState(info, Date.now()))) {
		openIdentityDialog({ reason: "expired", ...pending });
		return false;
	}
	return true;
}

/**
 * Opens a host: a terminal tab, or with `kind: "files"` a Files tab. With no user and no login asked for, the host's
 * most recently used saved connection says both (lib/connections.ts); with none saved, the defaults. For a login
 * with an imported key and without a usable one, the import dialog opens first and the connection follows once a
 * key is imported: an expired certificate never reaches the server. `password` is a password login's password for
 * the first attempt; it goes to the new tab's session and nowhere else (never into the import dialog's state: a
 * password login does not open it). With an identity of the keychain, the tab fetches what it logs in with itself.
 */
export function connectTo(target: Target, options: ConnectChoice = {}, password?: string): void {
	const preferred = preferredConnection(target);
	const asSaved = options.user === undefined && options.login === undefined;
	// The identity that was asked for, or the one the saved connection used. It is not checked here: the tab fetches
	// it when it connects, and says so and offers the other logins when it cannot (ConnectOverlay).
	const identity = options.identity ?? (asSaved ? preferred.identity : undefined);
	const user = options.user ?? preferred.user;
	// A user that was asked for is not the saved one, so the saved login does not go with it.
	const login = loginFrom(options.login ?? (options.user === undefined ? preferred.login : undefined));
	if (signInFirst() || (!identity && !identityReady(login, { pending: { target, ...options } }))) return;
	closePalette();
	const kind = options.kind ?? "terminal";
	const fresh = options.newTab === true || options.user !== undefined || options.startWith !== undefined || options.login !== undefined || options.identity !== undefined || options.port !== undefined;
	const how = { login, password: login === "password" ? password : undefined, identity, port: options.port };
	if (!fresh) openOrFocus(target, kind, user, login, identity);
	else if (kind === "files") void openFiles(target, user, how);
	else void openSession(target, user, options.startWith, how);
}

/**
 * The card of a tab that did not connect: tries again as `user`, logging in with `login`. A key that still has to be
 * imported is asked for first, and the tab connects once it is there.
 */
export function retryWith(session: AnySession, user: string, login: LoginMethod): void {
	session.setUser(user);
	// Choosing a login here lets go of the identity of the keychain the tab used before.
	session.setLogin(login);
	if (!identityReady(session.state.login, { retry: session.id })) return;
	session.connect();
}

/** After a key was imported for it: connects the tab the import dialog was opened for, if it is still there. */
export function retryAfterImport(id: string): void {
	sessionsStore
		.get()
		.sessions.find(session => session.id === id)
		?.connect();
}

/**
 * A link that names a server (lib/openLink.ts), acted on once the host list is known: the server of `targets` it
 * selects opens through connectTo like a click on its name (the same sign-in, identity, access and host key checks),
 * or the open tab of that kind comes to the front. A link that matches nothing opens nothing and says what it asked
 * for. Either way the link leaves the address bar, so a reload does not act on it again.
 */
export async function openFromLink(targets: readonly Target[], href: string = location.href): Promise<void> {
	const link = parseOpenLink(new URL(href).search);
	if (!link) return;
	history.replaceState(history.state, "", withoutOpenLink(href));
	const target = matchTarget(targets, link.candidates);
	if (!target) return toast(notFoundMessage(link), "error", 20_000);
	// The tabs of before a reload are still being put back: the link's tab may be one of them.
	await tabsSettled();
	const open = sessionsStore.get().sessions.find(session => session.kind === link.kind && session.target.name === target.name);
	if (open) activate(open.id);
	else connectTo(target, { kind: link.kind });
}

/** What "New connection" asks for. */
export interface NewConnection {
	/** The address as typed. */
	address: string;
	/** The port as typed: empty for 22. */
	port: string;
	/** A name for the sidebar; empty for the address itself. */
	name: string;
	user: string;
	login: LoginMethod;
	identity?: IdentityRef;
	kind: TabKind;
}

/** Why the relay would not take an address, as a sentence. */
function addressRefusal(address: string, error: unknown): string {
	if (!(error instanceof APIError)) return "The relay could not be asked about this address. Check your connection and try again.";
	if (error.code === "address_not_allowed" || error.code === "address_invalid") return `This service does not connect to ${address}: ${error.message}.`;
	if (error.code === "access_refused") return refusalText(error.reason);
	if (error.code === "access_unavailable") return "Your access can't be checked right now (the access service or the network's access rules could not be asked), so it is not known whether this address is one of your listed servers. Try again shortly.";
	if (error.code === "sign_in_required") return "Your sign-in has expired. Sign in again.";
	return error.message;
}

/** An address that turned out to be a listed server: that server is opened, the listed way, and the person is told. */
function openListedInstead(listed: Target, address: string, how: ConnectChoice, password?: string): void {
	toast(`${address} is “${listed.name}”, a server in your list: it is opened from the list instead.`, "neutral", 9000);
	connectTo(listed, how, password);
}

/**
 * "New connection": a server by its address, which is not in the host list. The address is read here for a good
 * message, and the relay is asked before anything is saved or opened: it is the one that decides. An address that is
 * one of the listed servers opens that server instead (the listed way, with the access service where there is one).
 * Otherwise the connection is saved among the person's own and opened. Resolves with a sentence when nothing was
 * opened, null when it was. `password` is for a password login's first attempt and goes to the tab only.
 */
export async function connectToAddress(input: NewConnection, password?: string): Promise<string | null> {
	if (signInFirst()) return "Sign in to connect.";
	const parsed = typedEndpoint(input.address, input.port);
	if (!parsed.ok) return parsed.problem;
	const address = parsed.endpoint;
	const how: ConnectChoice = { kind: input.kind, user: input.user, login: input.login, identity: input.identity };
	const listedTargets = targetsStore.get().targets;
	const listed = listedAt(listedTargets, address);
	if (listed) {
		openListedInstead(listed, address, how, password);
		return null;
	}
	const { hosts } = personalStore.get();
	const name = input.name.trim() || hosts.find(host => host.address === address)?.name || address;
	const problem = nameProblem(name, address, hosts, listedTargets.map(target => target.name));
	if (problem) return problem;
	try {
		await checkPersonal(personalId(address));
	} catch (error) {
		return afterRefusal(error, address, listedTargets, how, password);
	}
	const host: PersonalHost = { address, name, user: input.user, at: Date.now() };
	if (input.login !== defaultLogin()) host.login = input.login;
	if (input.identity) host.identity = input.identity;
	try {
		await savePersonal(host);
	} catch (error) {
		return error instanceof Error ? error.message : "This connection could not be saved.";
	}
	connectTo(targetOf(host), how, password);
	return null;
}

/**
 * The relay would not take the address. When that is because it is a listed server, that server is opened (null);
 * otherwise the reason comes back as a sentence.
 */
function afterRefusal(error: unknown, address: string, listedTargets: readonly Target[], how: ConnectChoice, password?: string): string | null {
	if (!(error instanceof APIError) || error.code !== "listed_target") return addressRefusal(address, error);
	const known = listedTargets.find(target => target.id === error.target);
	if (!known) return `${address} is one of your listed servers. Refresh the host list and open it from there.`;
	openListedInstead(known, address, how, password);
	return null;
}

/** Asks for another name for a connection of the person's own. */
export function renamePersonalHost(host: PersonalHost): void {
	void prompt({
		title: `Rename ${host.name}`,
		label: `Name for ${host.address}`,
		initial: host.name,
		confirmLabel: "Rename",
		async submit(value) {
			const name = value.trim() || host.address;
			const problem = nameProblem(name, host.address, personalStore.get().hosts, targetsStore.get().targets.map(target => target.name));
			if (problem) throw new Error(problem);
			await renamePersonal(host.address, name);
		},
	});
}

/** Removes a connection of the person's own, and what this browser remembered about logging in to it, after asking. */
export async function removePersonalHost(host: PersonalHost): Promise<void> {
	const yes = await confirm({
		title: `Remove ${host.name}?`,
		body: `${host.address} leaves your own connections${personalStore.get().where === "keychain" ? ", on every device that reads your keychain" : ""}. Open tabs stay open. Nothing on the server changes.`,
		confirmLabel: "Remove",
		danger: true,
	});
	if (!yes) return;
	try {
		await removePersonal(host.address);
	} catch (error) {
		return toast(error instanceof Error ? error.message : "This connection could not be removed.", "error");
	}
	const target = targetOf(host);
	for (const saved of savedFor(target)) forgetConnection(target, saved.user);
}

let offering = false;

/**
 * The one question asked when a person who has connections in this browser turns out to have a keychain: move them
 * there? Nothing is moved without a yes; after a no the sidebar keeps a line that offers it again.
 */
export async function offerMoveToKeychain(): Promise<void> {
	const { local, offer } = personalStore.get();
	if (offering || !offer || local.length === 0) return;
	offering = true;
	try {
		const many = local.length === 1 ? "1 connection of your own" : `${local.length} connections of your own`;
		const yes = await confirm({
			title: "Move your connections to your keychain?",
			body: `This browser holds ${many}. In your keychain (your own folder in Vault) they follow you to every device you sign in on. They hold names, addresses and user names, never a password or a key.`,
			confirmLabel: "Move to keychain",
		});
		if (!yes) return declineMove();
		await movePersonalToKeychain();
	} finally {
		offering = false;
	}
}

/** Moves the connections this browser holds into the keychain and says how it went. */
export async function movePersonalToKeychain(): Promise<void> {
	try {
		const moved = await moveToKeychain();
		toast(moved === 1 ? "1 connection moved to your keychain" : `${moved} connections moved to your keychain`, "ok");
	} catch (error) {
		toast(error instanceof Error ? error.message : "Your connections could not be moved.", "error");
	}
}

// A connection of the person's own whose address has since become a listed server: the relay sends it the listed way.
relayNotices.listedInstead = (target, listedId) => {
	const listed = targetsStore.get().targets.find(entry => entry.id === listedId);
	const named = listed ? `“${listed.name}”, ` : "";
	toast(`${shownAddress(target)} is ${named}a server in your list now: this tab is connected through the list.`, "neutral", 9000);
};

/**
 * "Open terminal here" of a Files tab: a new terminal tab on the same host as the same user, whose shell starts with
 * `cd -- <path>`. A path that cannot be typed safely opens nothing and says so.
 */
export function openTerminalAt(session: AnySession, path: string): void {
	const command = terminalCdCommand(path);
	// Never escaped, never sent: a control character would act on the tty before any quoting could apply.
	if (command === null) return toast("This folder's name contains control characters; cd to it by hand.", "error");
	connectTo(session.target, { user: session.state.user, startWith: command, login: session.state.login, identity: session.state.identity ?? undefined });
}

/** The shortcut and the status bar's button: the files of the host of the tab in front, or the palette to pick one. */
export function openFilesForActive(session: AnySession | null): void {
	if (!session) {
		openFilesPalette();
		return;
	}
	const { sessions } = sessionsStore.get();
	// The Files tab of this host and user that is already open comes to the front; otherwise a new one opens.
	const user = session.state.user;
	const open = sessions.some(other => other.kind === "files" && other.target.name === session.target.name && other.state.user === user);
	connectTo(session.target, open ? { kind: "files" } : { kind: "files", user, login: session.state.login, identity: session.state.identity ?? undefined });
}

/** Connects the tabs restored after a reload, asking for the identity first when there is none to use. */
export function reconnectRestored(): void {
	if (signInFirst()) return;
	// Only tabs that log in with an imported key need one first; the others get their certificate or ask for a password.
	const needsKey = restoredSessions().some(session => !session.state.identity && loginFrom(session.state.login) === "key");
	if (needsKey && !identityReady("key", { reconnectRestored: true })) return;
	connectRestored();
}

/**
 * What the button next to an identity problem does: for a login with the certificate from sign-in it asks for a new
 * one, otherwise (an imported key) it opens the import dialog.
 */
export function fixIdentity(reason: "missing" | "expired", login: LoginMethod = loginFrom(undefined)): void {
	if (login !== "certificate" || !certificatesFrom()) return openIdentityDialog({ reason });
	renewCertificate().then(
		() => toast("Certificate renewed", "ok"),
		(error: unknown) => toast(error instanceof Error ? error.message : "The certificate could not be renewed.", "error"),
	);
}

/** Goes to the sign-in page. Live shells end with the page, so that is asked about first. */
export async function requestSignIn(): Promise<void> {
	const live = sessionsStore.get().sessions.filter(session => session.state.status === "connected").length;
	if (live > 0) {
		const yes = await confirm({
			title: "Sign in again?",
			body: "Signing in leaves this page for a moment, which ends the open sessions. They come back as tabs to reconnect.",
			confirmLabel: "Sign in",
		});
		if (!yes) return;
	}
	await signIn();
}

/** Signs out: ends every session, forgets the certificate and the sign-in. */
export async function requestSignOut(): Promise<void> {
	const open = sessionsStore.get().sessions.length;
	const yes = await confirm({
		title: "Sign out?",
		body: open > 0 ? "Your open sessions are ended, and the certificate and sign-in are forgotten in this tab." : "The certificate and sign-in are forgotten in this tab.",
		confirmLabel: "Sign out",
		danger: open > 0,
	});
	if (!yes) return;
	closeAll();
	if (identityStore.get().source === "signed") clearIdentity();
	clearOwnKey();
	signOut();
}

/** Saves text as a file through the browser's downloads (small, in-memory content only). */
export function downloadText(text: string, filename: string): void {
	const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
	const link = document.createElement("a");
	link.href = url;
	link.download = filename;
	link.hidden = true;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Downloads the terminal's scrollback and screen as a text file named after the host and the time. */
export function saveScrollback(session: Session): void {
	const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
	downloadText(session.bufferText(), `${session.target.name}-${stamp}.txt`);
	toast("Scrollback saved to your downloads", "ok");
}

export async function copyText(text: string, what = "Copied"): Promise<void> {
	try {
		await navigator.clipboard.writeText(text);
		toast(what, "ok");
	} catch {
		toast("The browser did not allow copying.", "error");
	}
}

/** What closing a connected tab ends, for the question asked first. */
function closeQuestion(session: AnySession): { title: string; body: string; confirmLabel: string } {
	const host = session.target.name;
	if (session.kind === "terminal") return { title: `Close the session on ${host}?`, body: "The remote shell and anything running in it will be ended.", confirmLabel: "Close session" };
	const running = transfersStore.get().filter(item => item.sessionId === session.id && (item.status === "active" || item.status === "queued")).length;
	const transfers = running === 1 ? "The transfer in progress is stopped" : `The ${running} transfers in progress are stopped`;
	const body = running > 0 ? `${transfers}, and the connection for these files is ended.` : "The connection for these files is ended. Nothing on the server changes.";
	return { title: `Close the files on ${host}?`, body, confirmLabel: "Close files" };
}

/** Closing a live tab asks first; anything else closes at once. */
export async function requestClose(session: AnySession): Promise<void> {
	if (session.state.status === "connected") {
		const yes = await confirm({ ...closeQuestion(session), danger: true });
		if (!yes) return;
	}
	closeSession(session.id);
}

/** Types a snippet into the session: with Enter to run it, without to leave it at the prompt for editing. */
export function runSnippet(session: Session, command: string, run: boolean): boolean {
	const keys = snippetKeystrokes(command, run);
	if (keys === null) {
		toast("This snippet contains control characters; it was not typed.", "error");
		return false;
	}
	if (!session.send(keys)) {
		toast("This session is not connected.", "error");
		return false;
	}
	session.focus();
	return true;
}
