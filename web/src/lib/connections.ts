/**
 * Saved connections: per server, the user names a person connected as and the way each one logged in when it last
 * worked. Kept in localStorage so the next click on that server connects the same way.
 *
 * Nothing secret is stored, and nothing but these fields: the server's ID and its name at the time, the user name,
 * the NAME of the login method ("password", never the password), when it was last used and, for a connection that
 * logged in with an identity of the person's keychain, that identity's ID and label (lib/identityRef.ts). No key,
 * certificate, passphrase, password, token or answer to a server's question ever comes near this file.
 *
 * With sign-in each person has a list of their own (the storage key carries who is signed in), so two people sharing
 * a browser profile do not see each other's entries; without sign-in there is one list. Whatever storage holds is
 * validated on the way in: a blocked, full or scribbled-over storage only costs what was remembered.
 *
 * Where the person has a Vault keychain, the list is kept in it instead, so it follows them between devices
 * (personal/connectionsSync.ts): this browser's copy then holds only what has not reached Vault yet.
 */
import type { Target } from "../api";
import { authStore, type AuthState } from "../auth/signIn";
import { defaultLogin, loginFrom, type LoginMethod } from "../ssh/login";
import { sanitizeIdentityRef, type IdentityRef } from "./identityRef";
import { DEFAULT_USER, isValidUser } from "./prefs";
import { createStore } from "./store";
import type { SavedLogin } from "./tabs";

export interface SavedConnection {
	/** What the relay is asked for to reach the server (api.ts targetId); what an entry is found by. */
	id: string;
	/** The server's name when this was saved. */
	name: string;
	user: string;
	/**
	 * How it logged in, when that was not the deployment's default at the time; an entry without it logs in the
	 * default way, like a saved tab (tabs.ts), so it follows a deployment that later starts signing certificates.
	 */
	login?: SavedLogin;
	/** The identity of the person's keychain it logged in with, by ID and label: fetched from Vault at each connection. */
	identity?: IdentityRef;
	/** When it last connected (epoch ms). */
	at: number;
}

/** User names kept per server: the ones last used. */
export const MAX_PER_SERVER = 5;
/** Entries kept per person, servers no longer in their list included; the oldest go first. */
export const MAX_CONNECTIONS = 200;
const MAX_TEXT = 255;
const LOGINS: ReadonlySet<unknown> = new Set(["certificate", "key", "password"]);
const KEY = "shellsetu.connections.v1";

type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

function text(value: unknown): value is string {
	return typeof value === "string" && value.length > 0 && value.length <= MAX_TEXT;
}

/** One stored entry → a valid one with only the known fields, or null. */
function sanitizeOne(raw: unknown): SavedConnection | null {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
	const { id, name, user, login, identity, at } = raw as Record<string, unknown>;
	if (!text(id) || !text(name) || typeof user !== "string" || !isValidUser(user)) return null;
	if (typeof at !== "number" || !Number.isFinite(at) || at < 0) return null;
	const entry: SavedConnection = { id, name, user, at };
	if (LOGINS.has(login)) entry.login = login as SavedLogin;
	const ref = sanitizeIdentityRef(identity);
	if (ref) entry.identity = ref;
	return entry;
}

/**
 * Stored JSON → valid entries, the most recently used first: one per server and user name (the newest), at most
 * MAX_PER_SERVER per server and MAX_CONNECTIONS in all. Anything else in there is left out.
 */
export function sanitizeConnections(raw: unknown): SavedConnection[] {
	if (!Array.isArray(raw)) return [];
	// Looked at before sorting, so an enormous array is never sorted.
	const valid = raw.slice(0, MAX_CONNECTIONS * 4).map(sanitizeOne).filter((entry): entry is SavedConnection => entry !== null);
	valid.sort((a, b) => b.at - a.at);
	const seen = new Set<string>();
	const perServer = new Map<string, number>();
	const kept: SavedConnection[] = [];
	for (const entry of valid) {
		if (kept.length >= MAX_CONNECTIONS) break;
		// A user name has no space, so the pair cannot be mistaken for another.
		const pair = `${entry.user} ${entry.id}`;
		const count = perServer.get(entry.id) ?? 0;
		if (seen.has(pair) || count >= MAX_PER_SERVER) continue;
		seen.add(pair);
		perServer.set(entry.id, count + 1);
		kept.push(entry);
	}
	return kept;
}

/** Where a person's list is kept: `owner` is who is signed in, "" where there is no sign-in. */
export function storageKey(owner: string): string {
	return owner ? `${KEY}:${owner}` : KEY;
}

export function loadConnections(owner: string, storage: StorageLike | null = safeStorage()): SavedConnection[] {
	try {
		return sanitizeConnections(JSON.parse(storage?.getItem(storageKey(owner)) ?? "null"));
	} catch {
		return [];
	}
}

function store(owner: string, connections: readonly SavedConnection[], storage: StorageLike | null): void {
	try {
		if (connections.length === 0) storage?.removeItem(storageKey(owner));
		else storage?.setItem(storageKey(owner), JSON.stringify(sanitizeConnections(connections)));
	} catch {
		// Blocked or full storage: the connection is simply not remembered.
	}
}

/** Replaces this browser's list for `owner`. */
export function storeConnections(owner: string, connections: readonly SavedConnection[], storage: StorageLike | null = safeStorage()): void {
	store(owner, connections, storage);
}

/** Remembers a connection that worked: it becomes the newest for its server, replacing the entry of the same user. */
export function saveConnection(owner: string, connection: SavedConnection, storage: StorageLike | null = safeStorage()): void {
	const entry = sanitizeOne(connection);
	if (!entry) return;
	const others = loadConnections(owner, storage).filter(other => other.id !== entry.id || other.user !== entry.user);
	store(owner, [entry, ...others], storage);
}

/** Forgets one user name on one server. */
export function removeConnection(owner: string, id: string, user: string, storage: StorageLike | null = safeStorage()): void {
	const before = loadConnections(owner, storage);
	const after = before.filter(entry => entry.id !== id || entry.user !== user);
	if (after.length !== before.length) store(owner, after, storage);
}

/** Forgets every saved connection of this person. */
export function removeConnections(owner: string, storage: StorageLike | null = safeStorage()): void {
	try {
		storage?.removeItem(storageKey(owner));
	} catch {
		// Nothing to forget where nothing can be stored.
	}
}

/** The saved connections of one server, the most recently used first. */
export function connectionsFor(connections: readonly SavedConnection[], id: string): SavedConnection[] {
	return connections.filter(entry => entry.id === id).sort((a, b) => b.at - a.at);
}

/** What a connection is opened with when nothing was chosen. */
export interface Preferred {
	user: string;
	/** Left out: the deployment's default login. */
	login?: SavedLogin;
	/** The identity of the keychain the saved connection logs in with. */
	identity?: IdentityRef;
	/** True when this is a saved connection, false when it is only the defaults. */
	saved: boolean;
}

/**
 * What a plain click on a server uses: its most recently used saved connection, or, with none, `fallbackUser` (the
 * user name remembered before there were saved connections, else "root") and the default login.
 */
export function preferredFrom(connections: readonly SavedConnection[], id: string, fallbackUser: string): Preferred {
	const [latest] = connectionsFor(connections, id);
	if (!latest) return { user: fallbackUser, saved: false };
	const preferred: Preferred = latest.login ? { user: latest.user, login: latest.login, saved: true } : { user: latest.user, saved: true };
	if (latest.identity) preferred.identity = latest.identity;
	return preferred;
}

/**
 * Whose list is in use: "" where the service has no sign-in, the signed-in person's address with one, and null while
 * nobody is signed in (nothing is read or written then).
 */
export function ownerOf(auth: Pick<AuthState, "status" | "user">): string | null {
	if (auth.status === "off") return "";
	const user = auth.user.trim().toLowerCase();
	return auth.status === "signed_in" && user && user.length <= MAX_TEXT ? user : null;
}

// --- the page's own list ---

/** Bumped whenever the saved connections change, so what shows them can follow. */
export const connectionsTick = createStore(0);

function id(target: Target): string {
	return target.id ?? target.name;
}

/**
 * Where the list is kept besides this browser (personal/connectionsSync.ts says here; kept apart so that neither file
 * imports the other). Without it, or while it is not in use, this browser's list is the list.
 */
export interface SyncedConnections {
	/** The person's list: what is kept elsewhere, with this browser's `local` entries that have not reached it yet. */
	view(owner: string, local: SavedConnection[]): SavedConnection[];
	/** One user name on one server (`user` null: everything) was forgotten at `at`: forgotten there too. */
	forgot(owner: string, id: string | null, user: string | null, at: number): void;
	/** Something changed in this browser's copy: take it there. */
	changed(owner: string): void;
}

let synced: SyncedConnections | null = null;

export function setSyncedConnections(place: SyncedConnections | null): void {
	synced = place;
}

/** Every saved connection of the person using the page, the most recently used first. */
export function savedConnections(): SavedConnection[] {
	const owner = ownerOf(authStore.get());
	if (owner === null) return [];
	const local = loadConnections(owner);
	return synced ? synced.view(owner, local) : local;
}

/** The saved connections of a server. */
export function savedFor(target: Target): SavedConnection[] {
	return connectionsFor(savedConnections(), id(target));
}

/** What a connection of the person's own was set up to log in with, where this browser has no saved connection for it. */
let defaultsFor: (target: Target) => Omit<Preferred, "saved"> | null = () => null;

/** personal/store.ts says here what its connections start with; kept apart so that neither file imports the other. */
export function setConnectionDefaults(lookup: typeof defaultsFor): void {
	defaultsFor = lookup;
}

/** What a click on a server connects with (see preferredFrom). */
export function preferredConnection(target: Target): Preferred {
	const preferred = preferredFrom(savedConnections(), id(target), DEFAULT_USER);
	if (preferred.saved) return preferred;
	const defaults = defaultsFor(target);
	return defaults ? { ...defaults, saved: false } : preferred;
}

/**
 * A connection came up: remember the user and how it logged in for this server. Never anything it logged in with: of
 * an identity of the keychain, only which one it was.
 */
export function rememberConnection(target: Target, user: string, login: LoginMethod, now: number = Date.now(), identity?: IdentityRef | null): void {
	const owner = ownerOf(authStore.get());
	if (owner === null) return;
	const entry: SavedConnection = { id: id(target), name: target.name, user, at: now };
	if (login !== defaultLogin()) entry.login = login;
	if (identity) entry.identity = identity;
	saveConnection(owner, entry);
	synced?.changed(owner);
	connectionsTick.set(n => n + 1);
}

/** Forgets one saved connection. */
export function forgetConnection(target: Target, user: string): void {
	const owner = ownerOf(authStore.get());
	if (owner !== null) {
		removeConnection(owner, id(target), user);
		synced?.forgot(owner, id(target), user, Date.now());
		synced?.changed(owner);
	}
	connectionsTick.set(n => n + 1);
}

/** Forgets every saved connection of the person using the page. */
export function forgetConnections(): void {
	const owner = ownerOf(authStore.get());
	if (owner !== null) {
		removeConnections(owner);
		synced?.forgot(owner, null, null, Date.now());
		synced?.changed(owner);
	}
	connectionsTick.set(n => n + 1);
}

/** The login a saved connection uses on this deployment: its own where that is offered here, else the default. */
export function loginOf(connection: Pick<SavedConnection, "login">): LoginMethod {
	return loginFrom(connection.login);
}

/** The names of the servers whose saved connections log in with this identity of the keychain, each once. */
export function serversUsing(connections: readonly SavedConnection[], identityId: string): string[] {
	return [...new Set(connections.filter(entry => entry.identity?.id === identityId).map(entry => entry.name))];
}
