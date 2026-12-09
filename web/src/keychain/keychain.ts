/**
 * What can be done with a keychain. Every exported operation is one visit to Vault: a fresh login, the operation,
 * and the token's revocation (vault.ts withVault). None of them keeps a secret: a key's text or a password passes
 * through on its way to Vault, or comes back to the one caller that connects with it.
 *
 * An entry is two things in Vault: its secret (keys/<id>, identities/<id>) and its line in the index. They are
 * written secret first and removed index first, so the index never names something that was not stored; what an
 * interrupted save or delete leaves behind is a secret without a line, which `open` finds and the keychain panel
 * offers to remove. The index is written with check-and-set and read again when another tab wrote first, so two tabs
 * never overwrite each other's entries.
 */
import { credentialFrom, prepareIdentity, prepareKey, renamedIn, withIdentity, withKey, withoutEntry, type Credential, type NewIdentity, type NewKey, type Orphan } from "./entries";
import { EMPTY_INDEX, FORMAT, LIMITS, listedIds, sanitizeIndex, storedIndex, type EntryKind, type IdentitySummary, type KeychainIndex, type KeySummary } from "./model";
import { capabilities, folderPath, KeychainError, kvList, kvRead, kvRemove, kvWrite, withVault, type KeychainSettings, type VaultSession } from "./vault";

// Shared by every driver (entries.ts); imports of them from here keep working.
export type { Credential, NewIdentity, NewKey, Orphan } from "./entries";

/** What an operation needs from outside; tests replace all of it. */
export interface KeychainEnv {
	settings: KeychainSettings;
	fetcher: typeof fetch;
	/** The person's sign-in token; null when there is no sign-in. */
	token(): Promise<string | null>;
}

const INDEX = "index";
/** How often an index write is tried again after another tab wrote first. */
const INDEX_ATTEMPTS = 5;

function visit<T>(env: KeychainEnv, operation: (session: VaultSession) => Promise<T>): Promise<T> {
	return withVault(env.settings, env.token, env.fetcher, operation);
}

async function readIndex(session: VaultSession): Promise<{ index: KeychainIndex; version: number }> {
	const stored = await kvRead(session, INDEX);
	return stored ? { index: sanitizeIndex(stored.data), version: stored.version } : { index: EMPTY_INDEX, version: 0 };
}

/**
 * Changes the index: reads it, applies `change` and writes the result on the condition that nobody wrote in between;
 * when somebody did, it starts again from what they wrote. `change` throws to stop.
 */
async function updateIndex(session: VaultSession, change: (index: KeychainIndex) => KeychainIndex): Promise<KeychainIndex> {
	for (let attempt = 1; ; attempt++) {
		const { index, version } = await readIndex(session);
		const next = change(index);
		try {
			await kvWrite(session, INDEX, storedIndex(next), version);
			return next;
		} catch (error) {
			if (!(error instanceof KeychainError) || error.reason !== "conflict" || attempt >= INDEX_ATTEMPTS) throw error;
		}
	}
}

/** The capabilities the keychain needs on a path. */
export function allows(granted: ReadonlySet<string> | undefined, needed: readonly string[]): boolean {
	if (!granted) return false;
	return granted.has("root") || needed.every(capability => granted.has(capability));
}

/**
 * Whether the signed-in person has a keychain: Vault is asked what this login may do in the person's own folder,
 * which changes nothing and is answered for any path. When it may, the index is read in the same visit. Anything
 * else (no policy, no entity, Vault not reachable, a refused login) is "no", without an error.
 */
export async function probe(env: KeychainEnv): Promise<{ available: false } | { available: true; index: KeychainIndex }> {
	try {
		return await visit(env, async session => {
			if (!session.entityId) return { available: false };
			const data = folderPath(session, "data", INDEX);
			const metadata = folderPath(session, "metadata", "keys/probe");
			const granted = await capabilities(session, [data, metadata]);
			if (!allows(granted.get(data), ["create", "read", "update"]) || !allows(granted.get(metadata), ["list", "delete"])) return { available: false };
			return { available: true, index: (await readIndex(session)).index };
		});
	} catch {
		return { available: false };
	}
}

/**
 * The keychain's contents (never a secret), and the secrets in the folder that the index does not name: what a save
 * or a delete that was interrupted left behind.
 */
export function open(env: KeychainEnv): Promise<{ index: KeychainIndex; orphans: Orphan[] }> {
	return visit(env, async session => {
		const { index } = await readIndex(session);
		const orphans: Orphan[] = [];
		const known: Record<EntryKind, ReadonlySet<string>> = { keys: new Set(index.keys.map(key => key.id)), identities: new Set(index.identities.map(identity => identity.id)) };
		for (const kind of ["keys", "identities"] as const) {
			const listed = listedIds(await kvList(session, kind), LIMITS[kind] * 2); // NOSONAR: one request at a time to the person's Vault folder
			for (const id of listed) if (!known[kind].has(id)) orphans.push({ kind, id });
		}
		return { index, orphans };
	});
}

/** Stores a secret under a new ID and adds its line to the index; when the line cannot be added, the secret goes again. */
async function addEntry(session: VaultSession, kind: EntryKind, id: string, secret: Record<string, unknown> | null, add: (index: KeychainIndex) => KeychainIndex): Promise<KeychainIndex> {
	// cas 0: only if nothing is there. A new random ID never meets an entry, and could not replace one if it did.
	if (secret) await kvWrite(session, `${kind}/${id}`, { v: FORMAT, ...secret }, 0);
	try {
		return await updateIndex(session, add);
	} catch (error) {
		if (secret) await kvRemove(session, `${kind}/${id}`).catch(() => undefined);
		throw error;
	}
}

/** Saves a key. Resolves with its line and the index as it is now. */
export function addKey(env: KeychainEnv, key: NewKey): Promise<{ key: KeySummary; index: KeychainIndex }> {
	let entry: ReturnType<typeof prepareKey>;
	try {
		entry = prepareKey(key);
	} catch (error) {
		return Promise.reject(error instanceof Error ? error : new Error(String(error)));
	}
	const { summary, secret } = entry;
	return visit(env, async session => {
		const index = await addEntry(session, "keys", summary.id, { ...secret }, current => withKey(current, summary));
		return { key: summary, index };
	});
}

/** Saves an identity: a user name with a password, or with one of the saved keys. */
export function addIdentity(env: KeychainEnv, identity: NewIdentity): Promise<{ identity: IdentitySummary; index: KeychainIndex }> {
	let entry: ReturnType<typeof prepareIdentity>;
	try {
		entry = prepareIdentity(identity);
	} catch (error) {
		return Promise.reject(error instanceof Error ? error : new Error(String(error)));
	}
	const { summary, secret } = entry;
	return visit(env, async session => {
		const index = await addEntry(session, "identities", summary.id, secret, current => withIdentity(current, summary));
		return { identity: summary, index };
	});
}

/** Gives a key or an identity another label. Only the index is written: no secret is read for it. */
export function rename(env: KeychainEnv, kind: EntryKind, id: string, label: string): Promise<KeychainIndex> {
	return visit(env, session => updateIndex(session, current => renamedIn(current, kind, id, label)));
}

/** Deletes a key or an identity: its line first, then its secret with every version. Identities that use a deleted key stay. */
export function remove(env: KeychainEnv, kind: EntryKind, id: string): Promise<KeychainIndex> {
	return visit(env, async session => {
		const index = await updateIndex(session, current => withoutEntry(current, kind, id));
		await kvRemove(session, `${kind}/${id}`);
		return index;
	});
}

/** Removes secrets the index does not name (see `open`). One that the index names by now is left alone. */
export function removeOrphans(env: KeychainEnv, orphans: readonly Orphan[]): Promise<void> {
	return visit(env, async session => {
		const { index } = await readIndex(session);
		const named = new Set([...index.keys.map(key => `keys/${key.id}`), ...index.identities.map(identity => `identities/${identity.id}`)]);
		for (const orphan of orphans.slice(0, LIMITS.keys + LIMITS.identities)) {
			const path = `${orphan.kind}/${orphan.id}`;
			if (!named.has(path)) await kvRemove(session, path); // NOSONAR: one request at a time to the person's Vault folder
		}
	});
}

/**
 * Fetches what an identity logs in with: its user name from the index, and the one secret it needs. Rejects with a
 * KeychainError "missing" when the identity is not in the keychain any more, and "key_missing" when its key is not.
 */
export function fetchCredential(env: KeychainEnv, identityId: string): Promise<Credential> {
	return visit(env, async session => {
		const { index } = await readIndex(session);
		return credentialFrom(index, identityId, async path => (await kvRead(session, path))?.data);
	});
}
