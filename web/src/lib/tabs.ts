/**
 * Which tabs were open, kept in localStorage so a reload brings them back as placeholders. Only host names, user
 * names, the kind of tab and the way it logs in (by name: "password", never the password; for an identity of the
 * keychain its ID and label) are stored: no terminal contents, and never a key or a password, which is why a
 * restored tab has to be reconnected.
 */
import { canonicalEndpoint } from "./address";
import { sanitizeIdentityRef, type IdentityRef } from "./identityRef";
import { isValidUser } from "./prefs";

export interface SavedTab {
	host: string;
	user: string;
	/** Set for a Files tab; a tab saved without it (every tab saved before there were Files tabs) is a terminal. */
	kind?: "files";
	/** How the tab logged in, when that was not the default; a tab saved without it uses the default. */
	login?: SavedLogin;
	/** The identity of the keychain the tab logged in with, by ID and label. */
	identity?: IdentityRef;
	/**
	 * Set for a tab on a connection of the person's own (personal/): the address it goes to, with its port when that
	 * is not 22 (lib/address.ts, endpointText); `host` is then its name.
	 */
	address?: string;
	/** The port the person chose for the tab's listed server (lib/ports.ts), when they chose one. */
	port?: number;
}

export type SavedLogin = "certificate" | "key" | "password";
const LOGINS: ReadonlySet<unknown> = new Set(["certificate", "key", "password"]);

export interface SavedTabs {
	tabs: SavedTab[];
	/** Index of the tab that was in front; -1 when there are none. */
	active: number;
}

export const MAX_SAVED_TABS = 30;
const EMPTY: SavedTabs = { tabs: [], active: -1 };

/** One stored tab → a valid one with only the known fields, or null. */
function sanitizeTab({ host, user, kind, login, identity, address, port }: Record<string, unknown>): SavedTab | null {
	if (typeof host !== "string" || !host || typeof user !== "string" || !isValidUser(user)) return null;
	const saved: SavedTab = kind === "files" ? { host, user, kind } : { host, user };
	if (LOGINS.has(login)) saved.login = login as SavedLogin;
	const ref = sanitizeIdentityRef(identity);
	if (ref) saved.identity = ref;
	const own = canonicalEndpoint(address);
	if (own) saved.address = own;
	else if (typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535) saved.port = port;
	return saved;
}

/** Stored JSON → valid saved tabs; the active index follows the tabs that survive. */
export function sanitizeSavedTabs(raw: unknown): SavedTabs {
	if (!raw || typeof raw !== "object") return EMPTY;
	const { tabs, active } = raw as Record<string, unknown>;
	if (!Array.isArray(tabs)) return EMPTY;
	const kept: SavedTab[] = [];
	let front = -1;
	tabs.forEach((tab, index) => {
		if (kept.length >= MAX_SAVED_TABS || !tab || typeof tab !== "object") return;
		const saved = sanitizeTab(tab as Record<string, unknown>);
		if (!saved) return;
		if (index === active) front = kept.length;
		kept.push(saved);
	});
	if (kept.length === 0) return EMPTY;
	return { tabs: kept, active: Math.max(front, 0) };
}

/**
 * The saved tabs whose host the relay still offers, with the active index moved along. A tab on a connection of the
 * person's own comes back where the service has such connections (`personal`), whatever the host list says.
 */
export function restorable(saved: SavedTabs, hosts: ReadonlySet<string>, personal = false): SavedTabs {
	const keep = (tab: SavedTab) => (tab.address ? personal : hosts.has(tab.host));
	return sanitizeSavedTabs({ tabs: saved.tabs.map(tab => (keep(tab) ? tab : null)), active: saved.active });
}

type StorageLike = Pick<Storage, "getItem" | "setItem">;
const KEY = "shellsetu.tabs.v1";

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

export function loadSavedTabs(storage: StorageLike | null = safeStorage()): SavedTabs {
	try {
		return sanitizeSavedTabs(JSON.parse(storage?.getItem(KEY) ?? "null"));
	} catch {
		return EMPTY;
	}
}

export function saveTabs(saved: SavedTabs, storage: StorageLike | null = safeStorage()): void {
	try {
		storage?.setItem(KEY, JSON.stringify(sanitizeSavedTabs(saved)));
	} catch {
		// Blocked or full storage: the tabs are simply not restored.
	}
}
