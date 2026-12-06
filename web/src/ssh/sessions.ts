/** The open tabs. */
import type { Target } from "../api";
import { preferredConnection } from "../lib/connections";
import type { IdentityRef } from "../lib/identityRef";
import { onSystemThemeChange, settingsStore } from "../lib/settings";
import { markStale } from "../lib/staleBuild";
import { createStore } from "../lib/store";
import { loadSavedTabs, restorable, saveTabs, type SavedTab } from "../lib/tabs";
import { isPersonal, shownAddress } from "../lib/address";
import { targetOf as personalTarget } from "../personal/model";
import { nameOnPort } from "../lib/ports";
import type { SessionState, SessionStatus, TabKind } from "./base";
import { FilesSession } from "./filesSession";
import { defaultLogin, type LoginMethod } from "./login";
import type { Session } from "./session";

/** A tab: a terminal or a file browser. `kind` tells them apart. */
export type AnySession = Session | FilesSession;

export interface SessionsState {
	sessions: readonly AnySession[];
	activeId: string | null;
}

export const sessionsStore = createStore<SessionsState>({ sessions: [], activeId: null });

/** Bumped whenever any session's status, unread mark or user changes, so the host list and the page title can follow. */
export const statusTick = createStore(0);

const unsubscribe = new Map<string, () => void>();

/**
 * The terminal (session.ts with xterm.js, about half of the app's script) is not needed to paint the first screen, so
 * it loads separately: started at app start by preloadTerminal, and awaited by whatever opens the first tab.
 */
let terminal: Promise<typeof import("./session")> | null = null;
function loadTerminal(): Promise<typeof import("./session")> {
	terminal ??= import("./session");
	terminal.catch(() => {
		terminal = null;
		// After a deploy the old build's terminal file is gone: the page offers a reload (lib/staleBuild.ts).
		markStale();
	});
	return terminal;
}

/** Starts loading the terminal and its font in the background. */
export function preloadTerminal(): void {
	void loadTerminal().then(
		module => module.terminalFontsReady(),
		() => undefined,
	);
}

/** Tabs open in creation order even when several are asked for before the terminal has loaded. */
let opening: Promise<unknown> = Promise.resolve();

interface CreateOptions {
	restored?: boolean;
	activate?: boolean;
	/** Terminal tabs: keystrokes for the first shell (see Session). */
	startWith?: string;
	/** How the tab logs in; the deployment's default when left out. */
	login?: LoginMethod;
	/** A password login's password for the first connection attempt (see BaseSession). */
	password?: string;
	/** The identity of the keychain to log in with, instead of `login` alone. */
	identity?: IdentityRef | null;
	/** The port to open a listed server on (null: its own); left out, the one remembered for it (lib/ports.ts). */
	port?: number | null;
}

/** How a new tab logs in, and on which port. */
export type How = Pick<CreateOptions, "login" | "password" | "identity" | "port">;

/** Puts a new session into the tab strip and keeps the app in step with it. */
function adopt<T extends AnySession>(session: T, activate: boolean): T {
	// What the host list, the page title and the saved tab list depend on.
	const signature = () => `${session.state.status} ${session.state.unread} ${session.state.user} ${session.state.login} ${session.state.identity?.id ?? ""} ${session.state.port ?? ""}`;
	let last = signature();
	unsubscribe.set(
		session.id,
		session.store.subscribe(() => {
			const now = signature();
			if (now !== last) {
				last = now;
				statusTick.set(n => n + 1);
			}
		}),
	);
	sessionsStore.set(state => ({ sessions: [...state.sessions, session], activeId: activate ? session.id : state.activeId }));
	statusTick.set(n => n + 1);
	return session;
}

function create(kind: "terminal", target: Target, user: string, options?: CreateOptions): Promise<Session | null>;
function create(kind: TabKind, target: Target, user: string, options?: CreateOptions): Promise<AnySession | null>;
function create(kind: TabKind, target: Target, user: string, options: CreateOptions = {}): Promise<AnySession | null> {
	const activate = options.activate !== false;
	const created: Promise<AnySession | null> =
		kind === "files"
			? opening.then(() => {
					// A Files tab has no terminal to wait for: it connects as soon as it exists.
					const session = adopt(new FilesSession(target, user, { restored: options.restored, login: options.login, password: options.password, identity: options.identity, port: options.port }), activate);
					session.start();
					return session;
				})
			: opening.then(loadTerminal).then(
					({ Session }) => adopt(new Session(target, user, { restored: options.restored, startWith: options.startWith, login: options.login, password: options.password, identity: options.identity, port: options.port }), activate),
					() => null,
				);
	opening = created;
	return created;
}

/**
 * Opens a new terminal tab on `target` and brings it to the front. Resolves with null if the terminal could not be
 * loaded. `startWith` is typed into its first shell.
 */
export function openSession(target: Target, user = preferredConnection(target).user, startWith?: string, login?: How): Promise<Session | null> {
	return create("terminal", target, user, { startWith, ...login });
}

/** Opens a new Files tab on `target` and brings it to the front. */
export function openFiles(target: Target, user = preferredConnection(target).user, login?: How): Promise<AnySession | null> {
	return create("files", target, user, login);
}

/** Focuses the host's existing tab of that kind, or opens one as `user`, logging in with `login` (or an identity of the keychain). */
export function openOrFocus(target: Target, kind: TabKind = "terminal", user = preferredConnection(target).user, login?: LoginMethod, identity?: IdentityRef | null): void {
	const existing = sessionsStore.get().sessions.find(s => s.target.name === target.name && s.kind === kind);
	if (existing) activate(existing.id);
	else void create(kind, target, user, { login, identity });
}

/** Resolves once every tab asked for so far is in the tab strip (those restored after a reload included). */
export async function tabsSettled(): Promise<void> {
	await opening;
}

/**
 * A second tab of the same kind on the same host as the same user, logging in the same way (a password is asked for
 * again; an identity of the keychain is fetched again).
 */
export function duplicateSession(session: AnySession): void {
	void create(session.kind, session.target, session.state.user, { login: session.state.login, identity: session.state.identity, port: session.state.port });
}

export function activate(id: string): void {
	sessionsStore.set(state => (state.activeId === id || !state.sessions.some(s => s.id === id) ? state : { ...state, activeId: id }));
}

/** Moves to the tab `delta` places to the right (negative: left), wrapping around. */
export function cycleTab(delta: number): void {
	const { sessions, activeId } = sessionsStore.get();
	if (sessions.length < 2) return;
	const index = sessions.findIndex(s => s.id === activeId);
	activate(sessions[(index + delta + sessions.length) % sessions.length].id);
}

export function closeSession(id: string): void {
	const { sessions, activeId } = sessionsStore.get();
	const index = sessions.findIndex(s => s.id === id);
	if (index < 0) return;
	const remaining = sessions.filter(s => s.id !== id);
	const next = activeId === id ? (remaining[index] ?? remaining[index - 1] ?? null) : null;
	sessionsStore.set({ sessions: remaining, activeId: activeId === id ? (next?.id ?? null) : activeId });
	unsubscribe.get(id)?.();
	unsubscribe.delete(id);
	sessions[index].dispose();
	statusTick.set(n => n + 1);
}

export function moveSession(id: string, toIndex: number): void {
	sessionsStore.set(state => {
		const from = state.sessions.findIndex(s => s.id === id);
		if (from < 0 || from === toIndex) return state;
		const sessions = [...state.sessions];
		const [moved] = sessions.splice(from, 1);
		sessions.splice(Math.max(0, Math.min(sessions.length, toIndex)), 0, moved);
		return { ...state, sessions };
	});
}

export function activeSession(): AnySession | null {
	const { sessions, activeId } = sessionsStore.get();
	return sessions.find(s => s.id === activeId) ?? null;
}

export function closeAll(): void {
	for (const session of sessionsStore.get().sessions) session.dispose();
}

/** What a tab names its server by: the host name, with ":port" when the person chose a port for it (lib/ports.ts). */
export function shownName(session: Pick<AnySession, "target"> & { state?: Pick<SessionState, "port"> }): string {
	return nameOnPort(session.target.name, session.state?.port);
}

/**
 * Tab labels: the host name (with the port the person chose, shownName), numbered when the same host is open more
 * than once in tabs of the same kind.
 */
export function sessionLabels(sessions: readonly (Pick<AnySession, "id" | "kind" | "target"> & { state?: Pick<SessionState, "port"> })[]): Map<string, string> {
	const counts = new Map<string, number>();
	const labels = new Map<string, string>();
	for (const session of sessions) {
		const name = shownName(session);
		const key = `${session.kind} ${name}`;
		const n = (counts.get(key) ?? 0) + 1;
		counts.set(key, n);
		labels.set(session.id, n === 1 ? name : `${name} (${n})`);
	}
	return labels;
}

/** A tab's label with its kind in words, where there is no icon to say it: "Files: dev", "Terminal: dev (2)". */
export function kindLabel(kind: TabKind, label: string): string {
	return `${kind === "files" ? "Files" : "Terminal"}: ${label}`;
}

export type HostStatus = "idle" | "connecting" | "connected" | "reconnecting" | "error";

const RANK: Record<HostStatus, number> = { idle: 0, error: 1, connecting: 2, reconnecting: 3, connected: 4 };

export function dotFor(status: SessionStatus, errorCode?: string): HostStatus {
	if (status === "ended") return errorCode && errorCode !== "closed" && errorCode !== "exited" ? "error" : "idle";
	return status;
}

/** The dot shown next to a host: the "most alive" of its sessions. */
export function hostStatus(sessions: readonly AnySession[], host: string): HostStatus {
	let best: HostStatus = "idle";
	for (const session of sessions) {
		if (session.target.name !== host) continue;
		const status = dotFor(session.state.status, session.state.error?.code);
		if (RANK[status] > RANK[best]) best = status;
	}
	return best;
}

/** Network or tab came back: skip the wait for every session that is counting down. */
export function reconnectWaiting(): void {
	for (const session of sessionsStore.get().sessions) session.reconnectNow();
}

/** The tabs brought back after a reload that have not been connected since. */
export function restoredSessions(): AnySession[] {
	return sessionsStore.get().sessions.filter(session => session.state.status === "ended" && session.state.error?.local === "restored");
}

/** Connects every restored tab: the one click after importing the identity again. A password tab asks for its password. */
export function connectRestored(): void {
	for (const session of restoredSessions()) session.connect();
}

// --- remembered tabs ---

let restored = false;

/**
 * Brings back the tabs that were open before a reload, as placeholders, once the host list is known. Hosts the relay
 * no longer offers are left out. Runs once; later calls do nothing.
 */
export function restoreTabs(targets: readonly Target[], personal = false): void {
	if (restored) return;
	restored = true;
	const byName = new Map(targets.map(target => [target.name, target]));
	const saved = restorable(loadSavedTabs(), new Set(byName.keys()), personal);
	// A tab on a connection of the person's own carries its address: it needs no list to come back.
	const targetOf = (tab: SavedTab): Target => (tab.address ? personalTarget({ name: tab.host, address: tab.address }) : byName.get(tab.host)!);
	const made = saved.tabs.map(tab => create(tab.kind ?? "terminal", targetOf(tab), tab.user, { restored: true, activate: false, login: tab.login, identity: tab.identity, port: tab.port ?? null }));
	void Promise.all(made).then(sessions => {
		const front = sessions[saved.active];
		// Only if nothing was opened by hand in the meantime.
		if (front && sessionsStore.get().activeId === null) activate(front.id);
		remember();
	});
}

function remember(): void {
	// Until the saved tabs have been read back, an empty tab strip must not overwrite them.
	if (!restored) return;
	const { sessions, activeId } = sessionsStore.get();
	const tabs = sessions.map((session): SavedTab => {
		const tab: SavedTab = { host: session.target.name, user: session.state.user };
		// Only a choice is saved: a tab that logs in the default way is saved as it always was.
		if (session.state.login !== defaultLogin()) tab.login = session.state.login;
		if (session.state.identity) tab.identity = session.state.identity;
		if (isPersonal(session.target)) tab.address = shownAddress(session.target);
		if (session.state.port !== null) tab.port = session.state.port;
		return session.kind === "files" ? { ...tab, kind: "files" } : tab;
	});
	saveTabs({ tabs, active: sessions.findIndex(session => session.id === activeId) });
}

// One place keeps every session in step with the app: which tab is in front, the settings, the saved tab list.
sessionsStore.subscribe(() => {
	const { sessions, activeId } = sessionsStore.get();
	for (const session of sessions) session.setFront(session.id === activeId);
	remember();
});
statusTick.subscribe(remember);
const applySettings = () => {
	for (const session of sessionsStore.get().sessions) session.applySettings();
};
settingsStore.subscribe(applySettings);
onSystemThemeChange(applySettings);
