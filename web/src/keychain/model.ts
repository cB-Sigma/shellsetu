/**
 * What a keychain holds, and the checks everything read from Vault goes through. A keychain is one person's folder
 * in a KV version 2 secrets engine (docs/KEYCHAIN.md):
 *
 *   <mount>/data/<prefix>/<entity ID>/index            what there is: labels, user names, key types, fingerprints
 *   <mount>/data/<prefix>/<entity ID>/keys/<id>        one private key, as it was imported, and its certificate
 *   <mount>/data/<prefix>/<entity ID>/identities/<id>  one password
 *
 * The index holds nothing secret, so listing never reads a secret: a key or a password is read only when a
 * connection needs it. What Vault answers is not trusted: only the known fields are taken, each checked for type and
 * size, and anything else is left out.
 */
import { isValidUser } from "../lib/prefs";
import { isLabel, KEYCHAIN_ID } from "../lib/identityRef";
import { randomToken } from "../lib/random";
import { classifyKeyText } from "../ssh/identity";

export const LIMITS = {
	keys: 100,
	identities: 200,
	/** Bytes of a private key's text, and of a certificate's. */
	keyText: 16 * 1024,
	/** Characters of a password. */
	password: 1024,
	/** Bytes of any answer of Vault that is read at all. */
	answer: 512 * 1024,
} as const;

/** The version of the stored shapes, written as `v` into each. */
export const FORMAT = 1;

export interface KeySummary {
	id: string;
	label: string;
	/** The key's type, e.g. "ssh-ed25519". */
	type: string;
	/** SHA256:... fingerprint of the public key. */
	fingerprint: string;
	/** A certificate is stored with the key. */
	certificate: boolean;
	/** The key is stored encrypted: its passphrase is asked for when it is used, and never stored. */
	encrypted: boolean;
}

export type IdentitySummary =
	| { id: string; label: string; user: string; kind: "password" }
	/** `key` is the ID of the saved key it logs in with. */
	| { id: string; label: string; user: string; kind: "key"; key: string };

export interface KeychainIndex {
	keys: KeySummary[];
	identities: IdentitySummary[];
}

export const EMPTY_INDEX: KeychainIndex = { keys: [], identities: [] };

/** A stored key: the private key's text exactly as it was imported, and the certificate when there is one. */
export interface KeySecret {
	privateKey: string;
	certificate?: string;
}

export type EntryKind = "keys" | "identities";

/** A new ID: 20 random characters, which is also what a path segment may safely be. */
export function newId(): string {
	return randomToken(20);
}

const KEY_TYPE = /^[a-z0-9@.-]{1,64}$/;
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const bytes = (text: string) => new TextEncoder().encode(text).length;

function record(raw: unknown): Record<string, unknown> | null {
	return raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
}

function validId(value: unknown): value is string {
	return typeof value === "string" && KEYCHAIN_ID.test(value);
}

function keySummary(raw: unknown): KeySummary | null {
	const fields = record(raw);
	if (!fields) return null;
	const { id, label, type, fingerprint, certificate, encrypted } = fields;
	if (!validId(id) || !isLabel(label)) return null;
	if (typeof type !== "string" || !KEY_TYPE.test(type) || typeof fingerprint !== "string" || !FINGERPRINT.test(fingerprint)) return null;
	return { id, label, type, fingerprint, certificate: certificate === true, encrypted: encrypted === true };
}

function identitySummary(raw: unknown): IdentitySummary | null {
	const fields = record(raw);
	if (!fields) return null;
	const { id, label, user, kind, key } = fields;
	if (!validId(id) || !isLabel(label) || typeof user !== "string" || !isValidUser(user)) return null;
	if (kind === "password") return { id, label, user, kind };
	return kind === "key" && validId(key) ? { id, label, user, kind, key } : null;
}

/** The valid entries of a stored list, at most `limit`, each ID once. */
function listOf<T extends { id: string }>(raw: unknown, limit: number, one: (item: unknown) => T | null): T[] {
	if (!Array.isArray(raw)) return [];
	const seen = new Set<string>();
	const kept: T[] = [];
	// Looked at before anything else, so an enormous array is never walked.
	for (const item of raw.slice(0, limit * 4)) {
		const entry = one(item);
		if (!entry || seen.has(entry.id) || kept.length >= limit) continue;
		seen.add(entry.id);
		kept.push(entry);
	}
	return kept;
}

/** A stored index → a valid one. Anything that is not an index is an empty one. */
export function sanitizeIndex(raw: unknown): KeychainIndex {
	const fields = record(raw);
	if (!fields) return { keys: [], identities: [] };
	return { keys: listOf(fields.keys, LIMITS.keys, keySummary), identities: listOf(fields.identities, LIMITS.identities, identitySummary) };
}

/** The index as it is stored. */
export function storedIndex(index: KeychainIndex): Record<string, unknown> {
	const clean = sanitizeIndex(index);
	return { v: FORMAT, keys: clean.keys, identities: clean.identities };
}

/** What is wrong with a key's text for storing it, as a sentence; null when it can be stored. */
export function keyTextProblem(privateKey: string, certificate?: string): string | null {
	if (classifyKeyText(privateKey) !== "private_key") return "That is not a private key.";
	if (bytes(privateKey) > LIMITS.keyText) return "This private key is too large to keep in the keychain (16 KB at most).";
	if (certificate === undefined) return null;
	if (classifyKeyText(certificate) !== "certificate") return "That is not an SSH certificate.";
	return bytes(certificate) > LIMITS.keyText ? "This certificate is too large to keep in the keychain (16 KB at most)." : null;
}

/** A stored key → a valid one, or null. */
export function sanitizeKeySecret(raw: unknown): KeySecret | null {
	const fields = record(raw);
	if (!fields) return null;
	const { privateKey, certificate } = fields;
	if (typeof privateKey !== "string") return null;
	if (certificate === undefined || certificate === "") return keyTextProblem(privateKey) === null ? { privateKey } : null;
	if (typeof certificate !== "string" || keyTextProblem(privateKey, certificate) !== null) return null;
	return { privateKey, certificate };
}

/** True for a password that can be kept: not empty, not enormous, one line. */
export function isStorablePassword(value: unknown): value is string {
	return typeof value === "string" && value.length > 0 && value.length <= LIMITS.password && !/[\r\n]/.test(value) && !value.includes("\0");
}

/** A stored password → the password, or null. */
export function sanitizePassword(raw: unknown): string | null {
	const password = record(raw)?.password;
	return isStorablePassword(password) ? password : null;
}

/** The IDs among the names a folder's listing answered; folders and anything that is not an ID are left out. */
export function listedIds(names: readonly unknown[], limit: number): string[] {
	return names.filter(validId).slice(0, limit);
}

/** The label of the key an identity logs in with; null when that key is not in the keychain any more. */
export function keyOf(index: KeychainIndex, identity: IdentitySummary): KeySummary | null {
	return identity.kind === "key" ? (index.keys.find(key => key.id === identity.key) ?? null) : null;
}

/** The identities that log in with a key. */
export function identitiesUsing(index: KeychainIndex, keyId: string): IdentitySummary[] {
	return index.identities.filter(identity => identity.kind === "key" && identity.key === keyId);
}

/** True when another entry of the list already has this label (compared without regard to case). */
export function labelTaken(list: readonly { id: string; label: string }[], label: string, exceptId?: string): boolean {
	const wanted = label.toLowerCase();
	return list.some(entry => entry.id !== exceptId && entry.label.toLowerCase() === wanted);
}
