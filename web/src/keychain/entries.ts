/**
 * What saving, renaming, deleting and reading an entry means, whichever driver keeps the keychain: the checks a new
 * key or identity goes through, how the index changes, and how a credential is put together from the index and one
 * secret. Every function here is pure apart from `newId`; the drivers do the storing (keychain.ts for Vault,
 * drivers/local for the browser).
 */
import { isLabel } from "../lib/identityRef";
import { isValidUser } from "../lib/prefs";
import { KeychainError } from "./errors";
import { isStorablePassword, keyTextProblem, labelTaken, LIMITS, newId, sanitizeIndex, sanitizeKeySecret, sanitizePassword, type EntryKind, type IdentitySummary, type KeychainIndex, type KeySecret, type KeySummary } from "./model";

/** A secret stored without a line in the index. */
export interface Orphan {
	kind: EntryKind;
	id: string;
}

export interface NewKey {
	label: string;
	/** The private key's text exactly as it was imported: an encrypted key stays encrypted. Never a passphrase. */
	privateKey: string;
	certificate?: string;
	type: string;
	fingerprint: string;
	encrypted: boolean;
}

export type NewIdentity = { label: string; user: string; password: string } | { label: string; user: string; key: string };

/** What a connection logs in with, fetched for that one connection. */
export type Credential =
	| { kind: "password"; label: string; user: string; password: string }
	/** `privateKey` is as it was imported: when `encrypted`, its passphrase has to be asked for. */
	| { kind: "key"; label: string; user: string; keyLabel: string; privateKey: string; certificate?: string; encrypted: boolean };

export function invalid(message: string): KeychainError {
	return new KeychainError("invalid", message);
}

const LABEL_RULE = "A label is 1 to 64 characters, without line breaks.";

export function checkLabel(list: readonly { id: string; label: string }[], label: string, what: string, exceptId?: string): void {
	if (!isLabel(label)) throw invalid(LABEL_RULE);
	if (labelTaken(list, label, exceptId)) throw invalid(`Another ${what} is already called “${label}”.`);
}

/** A new key's line and secret, under a new ID. Throws a KeychainError "invalid" for what the keychain does not keep. */
export function prepareKey(key: NewKey): { summary: KeySummary; secret: KeySecret } {
	const problem = keyTextProblem(key.privateKey, key.certificate);
	if (problem) throw invalid(problem);
	const summary: KeySummary = { id: newId(), label: key.label, type: key.type, fingerprint: key.fingerprint, certificate: key.certificate !== undefined, encrypted: key.encrypted };
	const secret: KeySecret = key.certificate === undefined ? { privateKey: key.privateKey } : { privateKey: key.privateKey, certificate: key.certificate };
	// What the index would not take back is not written at all.
	if (sanitizeIndex({ keys: [summary] }).keys.length !== 1) throw invalid("This key's type or fingerprint is not one the keychain can list.");
	return { summary, secret };
}

/** The index with a new key's line added; throws when its label is taken or the keychain is full. */
export function withKey(current: KeychainIndex, summary: KeySummary): KeychainIndex {
	checkLabel(current.keys, summary.label, "key");
	if (current.keys.length >= LIMITS.keys) throw invalid(`A keychain holds ${LIMITS.keys} keys at most. Delete one first.`);
	return { ...current, keys: [...current.keys, summary] };
}

/** A new identity's line, under a new ID, and its secret (the password; none for one that logs in with a key). */
export function prepareIdentity(identity: NewIdentity): { summary: IdentitySummary; secret: Record<string, unknown> | null } {
	if (!isValidUser(identity.user)) throw invalid("That is not a user name a server would accept.");
	const base = { id: newId(), label: identity.label, user: identity.user };
	let summary: IdentitySummary;
	let secret: Record<string, unknown> | null = null;
	if ("password" in identity) {
		if (!isStorablePassword(identity.password)) throw invalid(`A password to keep is 1 to ${LIMITS.password} characters on one line.`);
		summary = { ...base, kind: "password" };
		secret = { password: identity.password };
	} else {
		summary = { ...base, kind: "key", key: identity.key };
	}
	if (!isLabel(summary.label)) throw invalid(LABEL_RULE);
	return { summary, secret };
}

/** The index with a new identity's line added; throws when its label is taken, the keychain is full, or its key is gone. */
export function withIdentity(current: KeychainIndex, summary: IdentitySummary): KeychainIndex {
	checkLabel(current.identities, summary.label, "identity");
	if (current.identities.length >= LIMITS.identities) throw invalid(`A keychain holds ${LIMITS.identities} identities at most. Delete one first.`);
	if (summary.kind === "key" && !current.keys.some(key => key.id === summary.key)) throw new KeychainError("key_missing", "The key chosen for this identity is not in your keychain any more.");
	return { ...current, identities: [...current.identities, summary] };
}

export function entryWhat(kind: EntryKind): string {
	return kind === "keys" ? "key" : "identity";
}

/** The index with an entry relabelled; throws when it is gone or the label is taken. */
export function renamedIn(current: KeychainIndex, kind: EntryKind, id: string, label: string): KeychainIndex {
	const what = entryWhat(kind);
	const list: readonly { id: string; label: string }[] = current[kind];
	if (!list.some(entry => entry.id === id)) throw new KeychainError("missing", `This ${what} is not in your keychain any more.`);
	checkLabel(list, label, what, id);
	return { keys: current.keys.map(key => (kind === "keys" && key.id === id ? { ...key, label } : key)), identities: current.identities.map(identity => (kind === "identities" && identity.id === id ? { ...identity, label } : identity)) };
}

/** The index without an entry. Identities that use a deleted key stay. */
export function withoutEntry(current: KeychainIndex, kind: EntryKind, id: string): KeychainIndex {
	return { keys: current.keys.filter(key => kind !== "keys" || key.id !== id), identities: current.identities.filter(identity => kind !== "identities" || identity.id !== id) };
}

/**
 * What an identity logs in with: its user name from the index, and the one secret it needs, read by `read` (the
 * secret's path below the keychain, e.g. "identities/<id>"). Throws a KeychainError "missing" when the identity is not
 * in the keychain any more, and "key_missing" when its key is not.
 */
export async function credentialFrom(index: KeychainIndex, identityId: string, read: (path: string) => Promise<unknown>): Promise<Credential> {
	const identity = index.identities.find(entry => entry.id === identityId);
	if (!identity) throw new KeychainError("missing", "This identity is not in your keychain any more.");
	const { label, user } = identity;
	if (identity.kind === "password") {
		const password = sanitizePassword(await read(`identities/${identity.id}`));
		if (password === null) throw new KeychainError("missing", "The password of this identity is not in your keychain any more.");
		return { kind: "password", label, user, password };
	}
	const key = index.keys.find(entry => entry.id === identity.key);
	const secret = key ? sanitizeKeySecret(await read(`keys/${key.id}`)) : null;
	if (!key || !secret) throw new KeychainError("key_missing", "The key this identity logs in with is not in your keychain any more.");
	return { kind: "key", label, user, keyLabel: key.label, ...secret, encrypted: key.encrypted };
}

/** Runs `prepare`, turning what it throws into a rejection: the drivers' operations never throw synchronously. */
export function prepared<T>(prepare: () => T): Promise<T> {
	try {
		return Promise.resolve(prepare());
	} catch (error) {
		return Promise.reject(error instanceof Error ? error : new Error(String(error)));
	}
}
