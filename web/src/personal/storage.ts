/**
 * Where a person's connections of their own are kept. Two places, one interface: their folder in Vault where they
 * have a keychain (so the list follows them between devices), this browser's localStorage where they do not. Neither
 * holds a secret (model.ts).
 */
import { allows, type KeychainEnv } from "../keychain/keychain";
import { capabilities, folderPath, KeychainError, kvRead, kvWrite, withVault, type VaultSession } from "../keychain/vault";
import { hostsFrom, storedHosts, type PersonalHost } from "./model";
import { settle } from "../lib/settle";

export interface PersonalStorage {
	/** Shown to the person: where the list is. */
	readonly where: "keychain" | "browser";
	/** The list as it is stored now. Rejects when it cannot be read. */
	load(): Promise<PersonalHost[]>;
	/**
	 * Changes the list: `change` gets what is stored now and returns what to store; it may throw to stop. Resolves
	 * with what was stored.
	 */
	update(change: (hosts: PersonalHost[]) => PersonalHost[]): Promise<PersonalHost[]>;
}

type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

const KEY = "shellsetu.personal.v1";

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

/** Where a person's list is kept in the browser: `owner` is who is signed in, "" where there is no sign-in. */
export function browserKey(owner: string): string {
	return owner ? `${KEY}:${owner}` : KEY;
}

/**
 * The list in this browser, per signed-in person (as saved connections are, lib/connections.ts). A blocked, full or
 * scribbled-over storage costs only what was remembered: reading it gives an empty list.
 */
export function browserStorage(owner: string, storage: StorageLike | null = safeStorage()): PersonalStorage {
	const read = (): PersonalHost[] => {
		try {
			return hostsFrom(JSON.parse(storage?.getItem(browserKey(owner)) ?? "null"));
		} catch {
			return [];
		}
	};
	return {
		where: "browser",
		load: () => settle(read),
		update: change =>
			settle(() => {
				const next = storedHosts(change(read()));
				try {
					if (next.hosts.length === 0) storage?.removeItem(browserKey(owner));
					else storage?.setItem(browserKey(owner), JSON.stringify(next));
				} catch {
					// Blocked or full storage: the list lasts as long as the page.
				}
				return next.hosts;
			}),
	};
}

/** The document beside the keychain's index that holds the list. */
export const HOSTS_DOCUMENT = "hosts";
/** How often a write is tried again after another tab or device wrote first. */
const ATTEMPTS = 5;

/** One document of the person's own folder in Vault, read and changed as a whole (keychainDocument). */
export interface KeychainDocument<T> {
	/** What is stored now (`from` of nothing when the document was never written). Rejects when it cannot be read. */
	load(): Promise<T>;
	/**
	 * Changes the document: `change` gets what is stored now and returns what to store, or the very value it was given
	 * to store nothing. Resolves with what is stored.
	 */
	update(change: (current: T) => T): Promise<T>;
	/** Whether Vault lets this person read and write the document (sys/capabilities-self); rejects when it cannot say. */
	allowed(): Promise<boolean>;
}

export interface KeychainDocumentOptions {
	/**
	 * Called in every visit, once logged in and before anything is read or written: it throws to stop the visit (a
	 * login that is not the person the document's caller holds data for).
	 */
	check?(session: VaultSession): void;
}

/**
 * A document beside the keychain's index: `name` below the person's folder, read with `from` (which must accept
 * anything, nothing included) and written as `to` gives it. Every call is one visit: a fresh login, the operation, and
 * the token's revocation (keychain/vault.ts withVault). A write is check-and-set against the version that was read,
 * and starts again from what is there when somebody else wrote in between. The personal connections' `hosts` and the
 * saved connections' `connections` (connectionsSync.ts) are two of them.
 */
export function keychainDocument<T>(
	env: () => KeychainEnv,
	name: string,
	from: (data: unknown) => T,
	to: (value: T) => Record<string, unknown>,
	options: KeychainDocumentOptions = {},
): KeychainDocument<T> {
	const visit = <R>(operation: (session: VaultSession) => Promise<R>): Promise<R> => {
		const { settings, token, fetcher } = env();
		return withVault(settings, token, fetcher, session => {
			options.check?.(session);
			return operation(session);
		});
	};
	return {
		allowed: () =>
			visit(async session => {
				const path = folderPath(session, "data", name);
				return allows((await capabilities(session, [path])).get(path), ["create", "read", "update"]);
			}),
		load: () => visit(async session => from((await kvRead(session, name))?.data)),
		update: change =>
			visit(async session => {
				for (let attempt = 1; ; attempt++) {
					const stored = await kvRead(session, name);
					const current = from(stored?.data);
					const next = change(current);
					if (next === current) return current;
					const written = to(next);
					try {
						await kvWrite(session, name, written, stored?.version ?? 0);
						return from(written);
					} catch (error) {
						if (!(error instanceof KeychainError) || error.reason !== "conflict" || attempt >= ATTEMPTS) throw error;
					}
				}
			}),
	};
}

/**
 * The list in the person's own folder in Vault: one document, `hosts`, beside the keychain's index (which is left
 * as it is, so a page of before this feature never drops the list).
 */
export function keychainStorage(env: () => KeychainEnv): PersonalStorage {
	const document = keychainDocument(env, HOSTS_DOCUMENT, hostsFrom, storedHosts);
	return {
		where: "keychain",
		load: () => document.load(),
		// A copy, so that a change that gives back the list it was given is still stored (it may need sanitizing).
		update: change => document.update(hosts => [...change(hosts)]),
	};
}
