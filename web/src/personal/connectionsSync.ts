/**
 * Saved connections (lib/connections.ts) and the ports chosen for listed servers (lib/ports.ts) in the person's Vault
 * keychain, so that they follow the person between devices, as their connections of their own do (store.ts). One
 * document beside the keychain's index, `connections`: `{"v":1,"connections":[...],"ports":[...]}`, with the same
 * fields as this browser keeps and nothing secret. It is read and written through the keychain's own Vault visits
 * (storage.ts keychainDocument: a fresh login per visit, check-and-set, the token revoked after).
 *
 * Where it is used: exactly where the personal connections' list is (store.ts listPlace: a Vault keychain that is
 * available). Anywhere else (no sign-in, no Vault, Vault says no, the browser, AWS and GCP keychains) nothing here
 * runs and this browser's copy is the list, as before.
 *
 * With a keychain, this browser's copy is the outbox: a change is written here first, as without one, and then taken
 * to Vault together with what Vault holds (the newest `at` wins for a server and user name, or for a server's port),
 * and only once Vault has stored it is it cleared here. The first time that happens is the move of what this browser
 * had saved before. Forgetting is written down here too (`shellsetu.connections.forgotten.v1`), so that what was
 * forgotten while Vault could not be reached is forgotten there later. A Vault that cannot be reached costs nothing
 * but the wait: the page goes on with what it read last and this browser's copy, and tries again in 30 seconds and
 * at the next change.
 */
import { authStore } from "../auth/signIn";
import type { KeychainEnv } from "../keychain/keychain";
import { keychainEnv, keychainStore } from "../keychain/store";
import { KeychainError, type VaultSession } from "../keychain/vault";
import { connectionsTick, loadConnections, ownerOf, sanitizeConnections, setSyncedConnections, storeConnections, type SavedConnection } from "../lib/connections";
import { loadPorts, portsTick, sanitizePorts, setSyncedPorts, storePorts, type ChosenPort } from "../lib/ports";
import { listPlace } from "./store";
import { keychainDocument, type KeychainDocument } from "./storage";

/** The document beside the keychain's index that holds the saved connections. */
export const CONNECTIONS_DOCUMENT = "connections";
const FORMAT = 1;
/** How long after a failed visit to Vault it is tried again. */
export const RETRY_MS = 30_000;
const FORGOTTEN = "shellsetu.connections.forgotten.v1";
/** What is remembered as forgotten until Vault has been told; past that, the oldest go. */
const MAX_FORGOTTEN = 200;
const MAX_TEXT = 255;

export interface ConnectionsDocument {
	connections: SavedConnection[];
	ports: ChosenPort[];
	/**
	 * What was forgotten, kept in Vault too (at most MAX_FORGOTTEN, for FORGOTTEN_FOR), so that an older entry another
	 * device has not taken to Vault yet does not bring back what was forgotten after it was saved.
	 */
	forgotten: Forgotten[];
}

/**
 * Something forgotten, to be forgotten everywhere: one user name on one server (`connection`), the port chosen for a
 * server (`port`), or everything (`all`, "Clear saved connections"), as it stood at `at`.
 */
export interface Forgotten {
	kind: "connection" | "port" | "all";
	id?: string;
	user?: string;
	at: number;
}

/** How long a record of something forgotten is kept: longer than a device stays away with changes of its own. */
export const FORGOTTEN_FOR = 90 * 24 * 60 * 60 * 1000;
/** How far ahead of this page's clock a record of something forgotten may be: clocks differ a little between devices. */
export const FUTURE_ALLOWANCE = 5 * 60 * 1000;
/** How long the retries after failed visits to Vault wait at most. */
export const MAX_RETRY_MS = 10 * 60 * 1000;

type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

const EMPTY: ConnectionsDocument = { connections: [], ports: [], forgotten: [] };

/** A stored document → its valid entries; anything that is not one holds none. */
export function documentFrom(raw: unknown): ConnectionsDocument {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return EMPTY;
	const { connections, ports, forgotten } = raw as Record<string, unknown>;
	return { connections: sanitizeConnections(connections), ports: sanitizePorts(ports), forgotten: sanitizeForgotten(forgotten) };
}

/** What is written to Vault: only the known fields. */
export function documentTo(document: ConnectionsDocument): Record<string, unknown> {
	return { v: FORMAT, connections: sanitizeConnections(document.connections), ports: sanitizePorts(document.ports), forgotten: sanitizeForgotten(document.forgotten) };
}

/** Whether two documents would be stored the same. */
function sameDocument(a: ConnectionsDocument, b: ConnectionsDocument): boolean {
	return JSON.stringify(documentTo(a)) === JSON.stringify(documentTo(b));
}

function text(value: unknown): value is string {
	return typeof value === "string" && value.length > 0 && value.length <= MAX_TEXT;
}

/** One stored record of something forgotten → a valid one, or null. */
function forgottenOne(raw: unknown, now: number): Forgotten | null {
	const { kind, id, user, at: told } = (raw ?? {}) as Record<string, unknown>;
	if (typeof told !== "number" || !Number.isFinite(told) || told < 0) return null;
	// A device whose clock runs ahead would otherwise forget, for as long as its clock is ahead, what is saved after.
	const at = Math.min(told, now + FUTURE_ALLOWANCE);
	if (kind === "all") return { kind, at };
	if (kind === "port" && text(id)) return { kind, id, at };
	if (kind === "connection" && text(id) && text(user)) return { kind, id, user, at };
	return null;
}

/**
 * Stored JSON → the valid records of what was forgotten, at most MAX_FORGOTTEN, the newest kept; a time later than
 * `now` by more than FUTURE_ALLOWANCE is taken as that.
 */
export function sanitizeForgotten(raw: unknown, now: number = Date.now()): Forgotten[] {
	if (!Array.isArray(raw)) return [];
	return raw
		.slice(-MAX_FORGOTTEN * 2)
		.map(entry => forgottenOne(entry, now))
		.filter((entry): entry is Forgotten => entry !== null)
		.slice(-MAX_FORGOTTEN);
}

function forgottenKey(owner: string): string {
	return owner ? `${FORGOTTEN}:${owner}` : FORGOTTEN;
}

export function loadForgotten(owner: string, storage: StorageLike | null = safeStorage()): Forgotten[] {
	try {
		return sanitizeForgotten(JSON.parse(storage?.getItem(forgottenKey(owner)) ?? "null"));
	} catch {
		return [];
	}
}

function storeForgotten(owner: string, forgotten: readonly Forgotten[], storage: StorageLike | null = safeStorage()): void {
	try {
		if (forgotten.length === 0) storage?.removeItem(forgottenKey(owner));
		else storage?.setItem(forgottenKey(owner), JSON.stringify(sanitizeForgotten(forgotten)));
	} catch {
		// Blocked or full storage: what was forgotten here may come back from Vault.
	}
}

function coversConnection(forgotten: Forgotten, entry: SavedConnection): boolean {
	if (entry.at > forgotten.at) return false;
	return forgotten.kind === "all" || (forgotten.kind === "connection" && forgotten.id === entry.id && forgotten.user === entry.user);
}

function coversPort(forgotten: Forgotten, entry: ChosenPort): boolean {
	if (entry.at > forgotten.at) return false;
	return forgotten.kind === "all" || (forgotten.kind === "port" && forgotten.id === entry.id);
}

/** The records of what was forgotten worth keeping at `now`: the newest of each, at most MAX_FORGOTTEN, none too old. */
function keptForgotten(records: readonly Forgotten[], now: number): Forgotten[] {
	const seen = new Set<string>();
	const kept: Forgotten[] = [];
	const clamped = records.map(record => ({ ...record, at: Math.min(record.at, now + FUTURE_ALLOWANCE) }));
	clamped.sort((a, b) => b.at - a.at);
	for (const record of clamped) {
		const key = `${record.kind} ${record.id ?? ""} ${record.user ?? ""}`;
		if (record.at < now - FORGOTTEN_FOR || seen.has(key) || kept.length >= MAX_FORGOTTEN) continue;
		seen.add(key);
		kept.push(record);
	}
	return kept.sort((a, b) => a.at - b.at);
}

/**
 * What Vault and this browser hold together: for each server and user name, and for each server's port, the entry
 * used most recently (this browser's on a tie), less what was forgotten (here or anywhere else) after it was saved.
 */
export function mergeDocuments(remote: ConnectionsDocument, local: ConnectionsDocument, forgottenHere: readonly Forgotten[], now: number = Date.now()): ConnectionsDocument {
	const forgotten = keptForgotten([...remote.forgotten, ...local.forgotten, ...forgottenHere], now);
	// Sorting is stable and sanitizing keeps the first of a kind: the newest, this browser's first among equals.
	const connections = sanitizeConnections([...local.connections, ...remote.connections].filter(entry => !forgotten.some(record => coversConnection(record, entry))));
	const ports = [...local.ports, ...remote.ports].filter(entry => !forgotten.some(record => coversPort(record, entry))).sort((a, b) => b.at - a.at);
	return { connections, ports: sanitizePorts(ports), forgotten };
}

/** Whether the document holds anything at all. */
function holdsAnything(document: ConnectionsDocument, forgotten: readonly Forgotten[]): boolean {
	return document.connections.length + document.ports.length + forgotten.length > 0;
}

// --- the page's own copy ---

interface Active {
	owner: string;
	document: KeychainDocument<ConnectionsDocument>;
	/** What Vault held when it was last read or written; null until then. */
	mirror: ConnectionsDocument | null;
	/** The Vault entity this owner's visits log in as, from the first visit on: a visit as another is stopped. */
	entity: string | null;
	/** Whether Vault lets the person keep the document; null until asked. */
	allowed: boolean | null;
	/** Failed visits in a row, for the wait before the next. */
	failures: number;
}

let active: Active | null = null;
let flushing: Promise<void> | null = null;
let again = false;
let retry: ReturnType<typeof setTimeout> | null = null;

function bump(): void {
	connectionsTick.set(n => n + 1);
	portsTick.set(n => n + 1);
}

function localDocument(owner: string): ConnectionsDocument {
	return { connections: loadConnections(owner), ports: loadPorts(owner), forgotten: [] };
}

/** Takes out of this browser what Vault now holds: exactly what was sent, never what was changed meanwhile. */
function clearSent(owner: string, sent: ConnectionsDocument, forgotten: readonly Forgotten[]): void {
	const connectionKey = (entry: SavedConnection) => `${entry.id} ${entry.user} ${entry.at}`;
	const sentConnection = new Set(sent.connections.map(connectionKey));
	storeConnections(
		owner,
		loadConnections(owner).filter(entry => !sentConnection.has(connectionKey(entry))),
	);
	const portKey = (entry: ChosenPort) => `${entry.id} ${entry.port} ${entry.at}`;
	const sentPort = new Set(sent.ports.map(portKey));
	storePorts(
		owner,
		loadPorts(owner).filter(entry => !sentPort.has(portKey(entry))),
	);
	const sentForgotten = new Set(forgotten.map(record => JSON.stringify(record)));
	storeForgotten(
		owner,
		loadForgotten(owner).filter(record => !sentForgotten.has(JSON.stringify(record))),
	);
}

/** Whether a failed visit is worth trying again: this browser holds changes, or Vault has never been read. */
function worthRetrying(current: Active): boolean {
	return current.mirror === null || holdsAnything(localDocument(current.owner), loadForgotten(current.owner));
}

/** Tries again later, waiting twice as long after each failure in a row (RETRY_MS, at most MAX_RETRY_MS). */
function retryLater(current: Active): void {
	if (retry !== null || !worthRetrying(current)) return;
	const wait = Math.min(RETRY_MS * 2 ** Math.max(0, current.failures - 1), MAX_RETRY_MS);
	retry = setTimeout(() => {
		retry = null;
		sync();
	}, wait);
}

/**
 * Stops a visit that is not the owner's: the person signed in now must be the one whose copy is sent, and the Vault
 * login the same entity as at the first visit.
 */
function checkVisit(current: Active, session: VaultSession): void {
	const signedIn = ownerOf(authStore.get());
	if (signedIn !== current.owner || (current.entity !== null && session.entityId !== current.entity)) {
		throw new KeychainError("refused", "The keychain belongs to someone else than the saved connections.");
	}
	current.entity ??= session.entityId;
}

/** One visit: reads Vault, writes it what this browser holds that it does not (only when that changes it), and clears that here. */
async function flush(): Promise<void> {
	const current = active;
	if (!current) return;
	const local = localDocument(current.owner);
	const forgotten = loadForgotten(current.owner);
	try {
		current.allowed ??= await current.document.allowed();
		if (!current.allowed) {
			// Vault says no: this browser keeps the list, as without a keychain.
			if (current === active) active = null;
			bump();
			return;
		}
		const stored = await current.document.update(remote => {
			const merged = mergeDocuments(remote, local, forgotten);
			return sameDocument(merged, remote) ? remote : merged;
		});
		if (current !== active) return;
		current.mirror = stored;
		current.failures = 0;
		if (holdsAnything(local, forgotten)) clearSent(current.owner, local, forgotten);
	} catch {
		if (current !== active) return;
		current.failures++;
		retryLater(current);
	}
	bump();
}

/** Takes this browser's copy to Vault, one visit at a time; a change during a visit makes one more. */
function sync(): void {
	if (flushing) {
		again = true;
		return;
	}
	flushing = (async () => {
		do {
			again = false;
			await flush(); // NOSONAR: one flush at a time; another runs only if something changed meanwhile
		} while (again && active);
		flushing = null;
	})();
}

/** Resolves once nothing is on its way to Vault (for tests). */
export async function connectionsSettled(): Promise<void> {
	while (flushing) await flushing; // NOSONAR: waits for the flush in progress, and any that follows it
}

/**
 * Starts keeping `owner`'s saved connections in Vault (`keychain` true), or stops (false, or owner null): from then on
 * this browser's copy is the list again. Reads Vault and moves this browser's entries there.
 */
export function startConnectionsSync(owner: string | null, keychain: boolean, env: () => KeychainEnv = keychainEnv): void {
	if (retry !== null) clearTimeout(retry);
	retry = null;
	if (owner === null || !keychain) {
		active = null;
	} else {
		const current: Active = { owner, document: undefined as unknown as KeychainDocument<ConnectionsDocument>, mirror: null, entity: null, allowed: null, failures: 0 };
		current.document = keychainDocument(env, CONNECTIONS_DOCUMENT, documentFrom, documentTo, { check: session => checkVisit(current, session) });
		active = current;
	}
	bump();
	if (active) sync();
}

/** Where the list is: in Vault while `owner` has an available Vault keychain (the personal connections' rule). */
export function followConnections(): void {
	const owner = () => ownerOf(authStore.get());
	const signature = () => `${owner() ?? "\0"} ${listPlace()}`;
	let was = signature();
	const changed = () => {
		const now = signature();
		if (now === was) return;
		was = now;
		startConnectionsSync(owner(), listPlace() === "keychain");
	};
	authStore.subscribe(changed);
	keychainStore.subscribe(changed);
	startConnectionsSync(owner(), listPlace() === "keychain");
}

function activeFor(owner: string): Active | null {
	return active?.owner === owner ? active : null;
}

function remember(owner: string, record: Forgotten): void {
	if (activeFor(owner)) storeForgotten(owner, [...loadForgotten(owner), record]);
}

setSyncedConnections({
	view(owner, local) {
		const mirror = activeFor(owner)?.mirror;
		return mirror ? mergeDocuments(mirror, { connections: local, ports: [], forgotten: [] }, loadForgotten(owner)).connections : local;
	},
	forgot(owner, id, user, at) {
		remember(owner, id === null || user === null ? { kind: "all", at } : { kind: "connection", id, user, at });
	},
	changed(owner) {
		if (activeFor(owner)) sync();
	},
});

setSyncedPorts({
	view(owner, local) {
		const mirror = activeFor(owner)?.mirror;
		return mirror ? mergeDocuments(mirror, { connections: [], ports: local, forgotten: [] }, loadForgotten(owner)).ports : local;
	},
	forgot(owner, id, at) {
		remember(owner, { kind: "port", id, at });
	},
	changed(owner) {
		if (activeFor(owner)) sync();
	},
});
