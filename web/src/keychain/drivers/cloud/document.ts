/**
 * A cloud keychain (AWS Secrets Manager, GCP Secret Manager) is one secret per person holding the whole keychain as
 * JSON (AWS: the SecretString; GCP: a version's payload):
 *
 *   {"v":1,"seq":7,"history":[[6,"<version>"],[7,"<version>"]],"index":{"v":1,"keys":[…],"identities":[…]},
 *    "keys":{"<id>":{"privateKey":…,"certificate":…}},"identities":{"<id>":{"password":…}}}
 *
 * `seq` counts the saves: each stores one more than the version it read. `history` is the last HISTORY saves that led
 * to this version, each as its `seq` and version ID, known before it is sent (AWS: the save's ClientRequestToken, which
 * AWS makes the version's ID; GCP: a random save ID of the page's, since Google numbers versions only once they are
 * added). With the last save this browser made, they tell a read that is behind it, and a version that replaced it
 * (standing.ts).
 *
 * The index is the same as a Vault keychain's, and each entry the same as a Vault entry (model.ts). What is read is
 * not trusted: the index goes through sanitizeIndex, each secret through the same checks as Vault's when it is used
 * (entries.ts credentialFrom), and only entries under a valid ID are kept at all.
 */
import { KEYCHAIN_ID } from "../../../lib/identityRef";
import { KeychainError } from "../../errors";
import type { Orphan } from "../../entries";
import { EMPTY_INDEX, FORMAT, labelTaken, LIMITS, sanitizeIndex, storedIndex, type EntryKind, type KeychainIndex } from "../../model";

/** The most either store keeps in one secret's value (AWS's SecretString, GCP's version payload): 64 KiB. */
export const SECRET_BYTES = 64 * 1024;

/** How a store is named in what the page says about a document (`cloud`: "AWS"; `service`: "AWS Secrets Manager"). */
export interface StoreNames {
	cloud: string;
	service: string;
	/** Who to ask: "an AWS administrator". */
	administrator: string;
}

/** How many saves a document's history keeps: about 1 KiB of the 64. */
export const HISTORY = 16;
/** A version ID as a document's history and the remembered last save keep it. */
export const VERSION_ID = /^[\w-]{1,64}$/;

/** One save in a document's history: its `seq` and version ID. */
export type Saved = readonly [seq: number, versionId: string];

export interface KeychainDocument {
	/** How many writes made this document (0: none, or written before `seq` was kept). */
	seq: number;
	/** The last saves that led to this document, oldest first (none: written before `history` was kept). */
	history: readonly Saved[];
	index: KeychainIndex;
	/** Entries by kind and ID, as stored; checked when used. */
	keys: ReadonlyMap<string, Record<string, unknown>>;
	identities: ReadonlyMap<string, Record<string, unknown>>;
}

export const EMPTY_DOCUMENT: KeychainDocument = { seq: 0, history: [], index: EMPTY_INDEX, keys: new Map(), identities: new Map() };

function record(raw: unknown): Record<string, unknown> | null {
	return raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
}

/** The entries of one kind under valid IDs, at most `limit` (the rest is never looked at). */
function entries(raw: unknown, limit: number): Map<string, Record<string, unknown>> {
	const kept = new Map<string, Record<string, unknown>>();
	for (const [id, value] of Object.entries(record(raw) ?? {}).slice(0, limit)) {
		const entry = record(value);
		if (entry && KEYCHAIN_ID.test(id)) kept.set(id, entry);
	}
	return kept;
}

/** The secret's text → the keychain. Text that is not a keychain is refused, never overwritten. */
export function parseDocument(text: string, names: StoreNames): KeychainDocument {
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch {
		raw = null;
	}
	const fields = record(raw);
	if (fields?.v !== FORMAT) throw new KeychainError("refused", `Your keychain's secret in ${names.cloud} holds something this page does not recognise. Ask ${names.administrator} to look at it; the page leaves it as it is.`);
	// A secret holds at most 64 KiB, so this many entries can never be valid; more than that is not walked.
	const limit = (LIMITS.keys + LIMITS.identities) * 4;
	const seq = typeof fields.seq === "number" && Number.isSafeInteger(fields.seq) && fields.seq > 0 ? fields.seq : 0;
	return { seq, history: historyFrom(fields.history), index: sanitizeIndex(fields.index), keys: entries(fields.keys, limit), identities: entries(fields.identities, limit) };
}

/** The keychain → the secret's text. Throws a KeychainError "invalid" when it would not fit in one secret. */
export function documentText(document: KeychainDocument, names: StoreNames): string {
	const text = JSON.stringify({ v: FORMAT, seq: document.seq, history: document.history, index: storedIndex(document.index), keys: Object.fromEntries(document.keys), identities: Object.fromEntries(document.identities) });
	const bytes = new TextEncoder().encode(text).length;
	if (bytes > SECRET_BYTES) {
		const kib = Math.ceil(bytes / 1024);
		throw new KeychainError("invalid", `This does not fit: ${names.service} keeps at most 64 KiB in your keychain's secret, and with this change it would be ${kib} KiB. Delete a key or identity you no longer use first (large RSA keys take the most room).`);
	}
	return text;
}

/** The stored secret of an entry, or undefined. */
export function entryOf(document: KeychainDocument, kind: EntryKind, id: string): Record<string, unknown> | undefined {
	return document[kind].get(id);
}

/** The saves a document lists, checked: [] for anything that is not such a list. */
function historyFrom(raw: unknown): Saved[] {
	if (!Array.isArray(raw)) return [];
	const saved = raw.slice(-HISTORY).filter((entry): entry is [number, string] => Array.isArray(entry) && entry.length === 2 && Number.isSafeInteger(entry[0]) && entry[0] > 0 && typeof entry[1] === "string" && VERSION_ID.test(entry[1]));
	return saved.length === Math.min(raw.length, HISTORY) ? saved : [];
}

/** The document as a save numbered `seq` with this version ID makes it: one more entry in its history. */
export function savedAs(document: KeychainDocument, seq: number, versionId: string): KeychainDocument {
	return { ...document, seq, history: [...document.history, [seq, versionId] as const].slice(-HISTORY) };
}

/** The document with entries added (`put`) and taken away (`remove`), and its index replaced; `seq` and history are kept. */
export function changed(document: KeychainDocument, index: KeychainIndex, put: readonly [EntryKind, string, Record<string, unknown>][] = [], remove: readonly [EntryKind, string][] = []): KeychainDocument {
	const keys = new Map(document.keys);
	const identities = new Map(document.identities);
	const of = (kind: EntryKind) => (kind === "keys" ? keys : identities);
	for (const [kind, id, secret] of put) of(kind).set(id, { v: FORMAT, ...secret });
	for (const [kind, id] of remove) of(kind).delete(id);
	return { seq: document.seq, history: document.history, index, keys, identities };
}

/** Stored secrets the index does not name. */
export function orphansOf(document: KeychainDocument): Orphan[] {
	const named = new Set([...document.index.keys.map(key => `keys/${key.id}`), ...document.index.identities.map(identity => `identities/${identity.id}`)]);
	const orphans: Orphan[] = [];
	for (const kind of ["keys", "identities"] as const) {
		for (const id of document[kind].keys()) if (!named.has(`${kind}/${id}`)) orphans.push({ kind, id });
	}
	return orphans.slice(0, LIMITS.keys + LIMITS.identities);
}

/**
 * `onto` with the changes `theirs` made to `base` carried over, entry by entry (by ID), where `onto` left the entry as
 * it was in `base`: what theirs added or changed is put, what it removed is removed, and its saves join the history,
 * so the device that made them finds them kept. An entry `onto` changed or removed since `base` keeps what `onto` has:
 * `onto` was saved after theirs, so it wins, as it would have, had it been built on theirs. An entry theirs removed
 * goes, summary and secret, each as far as base had it (removals), unless `onto` changed its secret: a summary alone
 * (a rename) never keeps a removed entry listed, nor a secret alone one unlisted. `onto` itself when theirs changed
 * nothing it can carry. Used when another device's save was built on `base` but a later version (`onto`) was built
 * without it. Null when the two together make an index the page could not have saved (pageMade): the carry is then
 * refused, never cut down to fit, and the other device is told its save was replaced, as when nothing is carried.
 */
export function withChangesOf(onto: KeychainDocument, base: KeychainDocument, theirs: KeychainDocument): KeychainDocument | null {
	const fates = { keys: removals(onto, base, theirs, "keys"), identities: removals(onto, base, theirs, "identities") };
	const { put, remove } = secretsCarried(onto, base, theirs, fates);
	const index: KeychainIndex = { keys: carried(onto.index.keys, base.index.keys, theirs.index.keys, fates.keys), identities: carried(onto.index.identities, base.index.identities, theirs.index.identities, fates.identities) };
	const history = [...onto.history, ...theirs.history.filter(([seq, id]) => !onto.history.some(([ownSeq, ownId]) => ownSeq === seq && ownId === id))];
	if (put.length === 0 && remove.length === 0 && sameJson(index, onto.index) && history.length === onto.history.length) return onto;
	if (!pageMade(index)) return null;
	history.sort((a, b) => a[0] - b[0]);
	return { ...changed(onto, index, put, remove), history: history.slice(-HISTORY) };
}

/** The secrets withChangesOf puts and removes, by what `fates` says of each entry theirs or base had. */
function secretsCarried(onto: KeychainDocument, base: KeychainDocument, theirs: KeychainDocument, fates: Record<EntryKind, Removals>) {
	const put: [EntryKind, string, Record<string, unknown>][] = [];
	const remove: [EntryKind, string][] = [];
	for (const kind of ["keys", "identities"] as const) {
		const fate = fates[kind];
		for (const id of new Set([...base[kind].keys(), ...theirs[kind].keys()])) {
			if (fate.secrets.has(id) && onto[kind].has(id)) remove.push([kind, id]);
			const their = fate.secrets.has(id) || fate.kept.has(id) ? undefined : carriedSecret(onto[kind].get(id), base[kind].get(id), theirs[kind].get(id));
			if (their) put.push([kind, id, their]);
		}
	}
	return { put, remove };
}

/**
 * Whether the page itself could have saved this index (withKey, withIdentity, renamedIn): within the limits, no label
 * twice in a list (in any case), and nothing that storing would drop or change. Two saves that each stayed within
 * these can break them together (both add the last key the limit allows, or an entry under the same label).
 */
export function pageMade(index: KeychainIndex): boolean {
	const unique = (list: readonly { id: string; label: string }[]) => list.every(entry => !labelTaken(list, entry.label, entry.id));
	return index.keys.length <= LIMITS.keys && index.identities.length <= LIMITS.identities && unique(index.keys) && unique(index.identities) && sameJson(sanitizeIndex(storedIndex(index)), index);
}

/** Theirs' secret of an entry, when it changed it and the later versions did not (withChangesOf); else undefined. */
function carriedSecret(onto: unknown, base: unknown, their: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
	return sameJson(onto, base) && !sameJson(their, base) ? their : undefined;
}

/**
 * What theirs removed of a kind since base, by ID: the summaries and the secrets that go, each only where base had
 * it and theirs has it no more (an identity that logs in with a key has no secret; an orphan secret no summary); and
 * the entries that stay as `onto` has them, because `onto` changed the secret of one theirs removed.
 */
interface Removals {
	summaries: ReadonlySet<string>;
	secrets: ReadonlySet<string>;
	kept: ReadonlySet<string>;
}

function removals(onto: KeychainDocument, base: KeychainDocument, theirs: KeychainDocument, kind: EntryKind): Removals {
	const summaries = new Set<string>();
	const secrets = new Set<string>();
	const kept = new Set<string>();
	const listedBefore = new Set(base.index[kind].map(summary => summary.id));
	const listedNow = new Set(theirs.index[kind].map(summary => summary.id));
	const changedSince = (id: string) => onto[kind].has(id) && !sameJson(onto[kind].get(id), base[kind].get(id));
	for (const id of new Set([...base[kind].keys(), ...listedBefore])) {
		const summaryGone = listedBefore.has(id) && !listedNow.has(id);
		const secretGone = base[kind].has(id) && !theirs[kind].has(id);
		if ((summaryGone || secretGone) && changedSince(id)) kept.add(id);
		else {
			if (summaryGone) summaries.add(id);
			if (secretGone) secrets.add(id);
		}
	}
	return { summaries, secrets, kept };
}

/**
 * A list of summaries (by ID) with the changes `theirs` made to `base` carried onto `onto` where `onto` left the
 * summary as it was in `base`, and the removed ones as `fates` says (withChangesOf); new ones go last.
 */
function carried<T extends { id: string }>(onto: readonly T[], base: readonly T[], theirs: readonly T[], fates: Removals): T[] {
	const before = new Map(base.map(summary => [summary.id, summary]));
	const now = new Map(theirs.map(summary => [summary.id, summary]));
	const result: T[] = [];
	for (const summary of onto) {
		if (fates.summaries.has(summary.id)) continue;
		const was = before.get(summary.id);
		const their = !fates.kept.has(summary.id) && was !== undefined && sameJson(summary, was) ? now.get(summary.id) : summary;
		if (their) result.push(their);
	}
	for (const summary of theirs) if (!before.has(summary.id) && !result.some(entry => entry.id === summary.id)) result.push(summary);
	return result;
}

function sameJson(a: unknown, b: unknown): boolean {
	return JSON.stringify(a) === JSON.stringify(b);
}
