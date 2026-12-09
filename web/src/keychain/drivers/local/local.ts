/**
 * The browser keychain: the same index and entries as a Vault keychain (model.ts, entries.ts), each record encrypted
 * with the keychain's data key (crypto.ts) and stored in IndexedDB (idb.ts) under the person's scope. While it is
 * unlocked the data key, not extractable, is held by this object and nowhere else; `lock` drops it, and an operation
 * that was under way when it was locked fails instead of returning what it read.
 */
import { KEYCHAIN_ID } from "../../../lib/identityRef";
import type { DriverCapabilities, ImportResult, LockableDriver } from "../../driver";
import { credentialFrom, invalid, prepared, prepareIdentity, prepareKey, renamedIn, withIdentity, withKey, withoutEntry, type NewIdentity, type NewKey, type Orphan } from "../../entries";
import { KeychainError } from "../../errors";
import { EMPTY_INDEX, FORMAT, labelTaken, LIMITS, newId, sanitizeIndex, sanitizeKeySecret, sanitizePassword, storedIndex, type EntryKind, type IdentitySummary, type KeychainIndex, type KeySecret, type KeySummary } from "../../model";
import type { Change, LocalBackend } from "./backend";
import { BackupError, backupText, INDEX_RECORD, parseBackup, type Backup } from "./backup";
import { KDF_DEFAULT, newHeader, openHeader, passphraseProblem, recordAad, sameHeader, sanitizeHeader, sanitizeSealed, seal, unseal, type Header, type Kdf, type KdfParams, type Sealed } from "./crypto";

export const LOCAL_CAPABILITIES: DriverCapabilities = { lock: true, passkey: false, backup: true, hostsDocument: false, syncsDevices: false, operatorReadable: false };

export interface LocalOptions {
	/** Whose keychain: "local" without sign-in, else a SHA-256 of the signed-in person (store.ts). */
	scope: string;
	backend: LocalBackend;
	kdf: Kdf;
	/** What a new keychain is made with (the default outside tests). */
	params?: KdfParams;
	/** Called at every read and write the person asked for while unlocked: the auto-lock counts from the last one. */
	onUse?(): void;
	/**
	 * Called instead of onUse for a read nobody asked for just now (an automatic reconnect, another tab's change): it
	 * may only find that the auto-lock is due, never put it off.
	 */
	onBackgroundRead?(): void;
	/** Called after every write: other tabs are told to read again. */
	onWrite?(): void;
}

/** How a read is done: `background` for one nobody asked for just now, which does not keep the keychain unlocked. */
export interface ReadOptions {
	background?: boolean;
}

/** How often a write is tried again after another tab wrote first. */
const WRITE_ATTEMPTS = 5;
const ENTRY_NAME = new RegExp(`^(keys|identities)/(${KEYCHAIN_ID.source.slice(1, -1)})$`);

function locked(): KeychainError {
	return new KeychainError("locked", "Your keychain is locked. Unlock it with its passphrase.");
}

/** The keychain this tab unlocked is not the one stored any more: deleted, set up again, or its header replaced. */
function replaced(): KeychainError {
	return new KeychainError("locked", "Your keychain in this browser was deleted or replaced, in another tab or outside this page, so nothing was read or saved. It is locked in this tab now.");
}

/** What a write changes besides the index: secrets to store (by name) and names to remove. */
interface Write {
	index: KeychainIndex;
	put?: ReadonlyMap<string, Record<string, unknown>>;
	remove?: readonly string[];
}

/** What a backup held that can be added: keys and identities with their secrets, sanitized. */
interface Imported {
	keys: { summary: KeySummary; secret: KeySecret }[];
	identities: { summary: IdentitySummary; secret: Record<string, unknown> | null }[];
	skipped: number;
}

/** `label`, or `label (2)`, `label (3)`… where it is taken; at most 64 characters. */
function freeLabel(list: readonly { id: string; label: string }[], label: string): string {
	let free = label;
	let n = 2;
	while (labelTaken(list, free)) {
		const suffix = ` (${n})`;
		free = `${label.slice(0, 64 - suffix.length).trimEnd()}${suffix}`;
		n++;
	}
	return free;
}

/** The names of the records an index names: one per key and one per identity. */
function recordNames(index: KeychainIndex): string[] {
	return [...index.keys.map(key => `keys/${key.id}`), ...index.identities.map(identity => `identities/${identity.id}`)];
}

export class LocalDriver implements LockableDriver {
	readonly id = "local";
	readonly capabilities = LOCAL_CAPABILITIES;
	private dek: CryptoKey | null = null;
	/**
	 * The header the DEK was opened with (or made with). Every read and write checks that the stored header is still
	 * this one, and an export writes this one: never a header someone put there since.
	 */
	private header: Header | null = null;
	/** Raised by every lock: an operation that started before it does not finish. */
	private epoch = 0;

	constructor(private readonly options: LocalOptions) {}

	get scope(): string {
		return this.options.scope;
	}

	get unlocked(): boolean {
		return this.dek !== null;
	}

	private aad(name: string, scope: string = this.scope): Uint8Array<ArrayBuffer> {
		const [kind, id] = name === INDEX_RECORD ? [INDEX_RECORD, INDEX_RECORD] : name.split("/");
		return recordAad(scope, kind, id);
	}

	/** Who a read is for: the person, or nobody just now (background). */
	private useBy(how: { background?: boolean }): (() => void) | undefined {
		return how.background ? this.options.onBackgroundRead : this.options.onUse;
	}

	/** The open keychain, after telling noteUse (by default: the person used it) about this read or write. */
	private opened(noteUse = this.options.onUse): { dek: CryptoKey; epoch: number } {
		if (!this.dek) throw locked();
		noteUse?.();
		// The use came after the auto-lock was due (the callback locked it): nothing is done.
		if (!this.dek) throw locked();
		return { dek: this.dek, epoch: this.epoch };
	}

	private still(epoch: number): void {
		if (epoch !== this.epoch || !this.dek) throw locked();
	}

	/** True when `raw`, a stored header, is the one this tab unlocked. */
	private isUnlocked(raw: unknown): boolean {
		const stored = sanitizeHeader(raw);
		return stored !== null && this.header !== null && sameHeader(stored, this.header);
	}

	/**
	 * The revision, once the stored keychain is checked to be still the one that was unlocked; otherwise this tab
	 * locks (the DEK belongs to a keychain that is gone) and the operation fails.
	 */
	private async sameKeychain(epoch: number): Promise<number> {
		const { header, rev } = await this.options.backend.head();
		this.still(epoch);
		if (!this.isUnlocked(header)) {
			this.lock();
			throw replaced();
		}
		return rev;
	}

	/** A record decrypted; undefined when there is none. */
	private async record(dek: CryptoKey, name: string): Promise<unknown> {
		const raw = await this.options.backend.read(name);
		if (raw === undefined) return undefined;
		const sealed = sanitizeSealed(raw);
		if (!sealed) throw new KeychainError("refused", "Part of your keychain is damaged.");
		return unseal(dek, this.aad(name), sealed);
	}

	private async index(dek: CryptoKey): Promise<KeychainIndex> {
		const stored = await this.record(dek, INDEX_RECORD);
		return stored === undefined ? EMPTY_INDEX : sanitizeIndex(stored);
	}

	/**
	 * Commits a change at revision `rev`. The header is checked again in the commit itself, so a deletion between the
	 * check before and the commit cannot slip through: "replaced" when the stored keychain is not this tab's any more,
	 * "conflict" when another tab wrote first (or this tab locked meanwhile: the next attempt says "locked").
	 */
	private async commit(rev: number, change: Change): Promise<"written" | "conflict" | "replaced"> {
		let swapped = false;
		const written = await this.options.backend.commit(rev, change, stored => {
			const same = this.isUnlocked(stored);
			swapped = !same && this.header !== null;
			return same;
		});
		if (written) return "written";
		return swapped ? "replaced" : "conflict";
	}

	/** Reads the index, applies `change`, and writes it with its secrets at once; again when another tab wrote first. */
	private async write(change: (index: KeychainIndex) => Write): Promise<KeychainIndex> {
		const { dek, epoch } = this.opened();
		for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt++) {
			const rev = await this.sameKeychain(epoch);
			const next = change(await this.index(dek));
			const put = new Map<string, Sealed>([[INDEX_RECORD, await seal(dek, this.aad(INDEX_RECORD), storedIndex(next.index))]]);
			for (const [name, secret] of next.put ?? []) put.set(name, await seal(dek, this.aad(name), { v: FORMAT, ...secret })); // NOSONAR: a few records, sealed in order inside one write attempt
			this.still(epoch);
			const outcome = await this.commit(rev, { put, remove: next.remove });
			if (outcome === "written") {
				this.options.onWrite?.();
				return next.index;
			}
			if (outcome === "replaced") {
				this.lock();
				throw replaced();
			}
		}
		throw new KeychainError("conflict", "Your keychain was changed in another tab at the same moment. Try again.");
	}

	async probe() {
		let header: unknown;
		try {
			header = (await this.options.backend.head()).header;
		} catch {
			// No IndexedDB here (a browser that refuses it): no keychain rather than a broken one.
			return { status: "absent" as const };
		}
		// Deleted or replaced since this tab unlocked it: the DEK it holds opens nothing that is stored, so it goes.
		if (this.dek && !this.isUnlocked(header)) this.lock();
		if (header === null || header === undefined) return { status: "uninitialized" as const };
		return { status: this.dek ? ("unlocked" as const) : ("locked" as const) };
	}

	async setup(passphrase: string): Promise<void> {
		const problem = passphraseProblem(passphrase);
		if (problem) throw invalid(problem);
		const { header, rev } = await this.options.backend.head();
		if (header !== null && header !== undefined) throw invalid("A keychain is already set up in this browser.");
		const made = await newHeader(this.options.kdf, passphrase, this.scope, this.options.params ?? KDF_DEFAULT);
		const index = await seal(made.dek, this.aad(INDEX_RECORD), storedIndex(EMPTY_INDEX));
		if (!(await this.options.backend.commit(rev, { header: made.header, put: new Map([[INDEX_RECORD, index]]) }, stored => stored === null || stored === undefined))) throw new KeychainError("conflict", "A keychain was set up in another tab at the same moment.");
		this.dek = made.dek;
		this.header = made.header;
		this.options.onWrite?.();
		this.options.onUse?.();
	}

	async unlock(how: { passphrase: string }): Promise<void> {
		const epoch = this.epoch;
		const { header: raw } = await this.options.backend.head();
		if (raw === null || raw === undefined) throw new KeychainError("missing", "There is no keychain in this browser to unlock.");
		const header = sanitizeHeader(raw);
		if (!header) throw new KeychainError("refused", "The keychain stored in this browser is damaged or was changed outside this page. Import a backup into a new one.");
		const dek = await openHeader(this.options.kdf, how.passphrase, this.scope, header);
		// The index must open too: a header that opens but belongs to other records is no keychain of this person's.
		await this.index(dek);
		if (epoch !== this.epoch) throw locked();
		this.dek = dek;
		this.header = header;
		this.options.onUse?.();
	}

	lock(): void {
		this.dek = null;
		this.header = null;
		this.epoch++;
	}

	async list(how: ReadOptions = {}): Promise<{ index: KeychainIndex; orphans: Orphan[] }> {
		const { dek, epoch } = this.opened(this.useBy(how));
		await this.sameKeychain(epoch);
		const index = await this.index(dek);
		const known = new Set(recordNames(index));
		const orphans: Orphan[] = [];
		for (const name of await this.options.backend.names()) {
			const match = ENTRY_NAME.exec(name);
			if (match && !known.has(name)) orphans.push({ kind: match[1] as EntryKind, id: match[2] });
		}
		this.still(epoch);
		return { index, orphans: orphans.slice(0, LIMITS.keys + LIMITS.identities) };
	}

	async get(identityId: string, how: ReadOptions = {}) {
		const { dek, epoch } = this.opened(this.useBy(how));
		await this.sameKeychain(epoch);
		const credential = await credentialFrom(await this.index(dek), identityId, path => this.record(dek, path));
		this.still(epoch);
		return credential;
	}

	async putKey(key: NewKey) {
		const { summary, secret } = await prepared(() => prepareKey(key));
		const index = await this.write(current => ({ index: withKey(current, summary), put: new Map([[`keys/${summary.id}`, { ...secret }]]) }));
		return { key: summary, index };
	}

	async putIdentity(identity: NewIdentity) {
		const { summary, secret } = await prepared(() => prepareIdentity(identity));
		const put = new Map(secret ? [[`identities/${summary.id}`, secret]] : []);
		const index = await this.write(current => ({ index: withIdentity(current, summary), put }));
		return { identity: summary, index };
	}

	rename(kind: EntryKind, id: string, label: string): Promise<KeychainIndex> {
		return this.write(current => ({ index: renamedIn(current, kind, id, label) }));
	}

	remove(kind: EntryKind, id: string): Promise<KeychainIndex> {
		return this.write(current => ({ index: withoutEntry(current, kind, id), remove: [`${kind}/${id}`] }));
	}

	async removeOrphans(orphans: readonly Orphan[]): Promise<void> {
		await this.write(current => {
			const named = new Set(recordNames(current));
			const names = orphans.map(orphan => `${orphan.kind}/${orphan.id}`).filter(name => ENTRY_NAME.test(name) && !named.has(name));
			return { index: current, remove: names };
		});
	}

	/**
	 * The backup: the header this tab unlocked (which the passphrase opens), the index and the records it names. Refused
	 * when the stored keychain is not that one any more, before and after the records are read.
	 */
	async exportBackup(): Promise<string> {
		const { dek, epoch } = this.opened();
		await this.sameKeychain(epoch);
		const header = this.header;
		if (!header) throw locked();
		const index = await this.index(dek);
		const named = [INDEX_RECORD, ...recordNames(index)];
		const records = new Map<string, Sealed>();
		for (const name of named) {
			const sealed = sanitizeSealed(await this.options.backend.read(name)); // NOSONAR: records read in order from the browser's store
			if (sealed) records.set(name, sealed);
		}
		await this.sameKeychain(epoch);
		return backupText({ scope: this.scope, header, records });
	}

	async importBackup(text: string, passphrase: string): Promise<{ result: ImportResult; index: KeychainIndex }> {
		const { epoch } = this.opened();
		let backup: Backup;
		try {
			backup = parseBackup(text);
		} catch (error) {
			throw invalid(error instanceof BackupError ? error.message : "This file is not a keychain backup.");
		}
		const imported = await this.decryptBackup(backup, passphrase);
		this.still(epoch);
		let result: ImportResult = { keys: 0, identities: 0, skipped: imported.skipped };
		const index = await this.write(current => {
			const merged = merge(current, imported);
			result = merged.result;
			return merged.write;
		});
		return { result, index };
	}

	/** Opens a backup with its own passphrase and scope, and keeps only what the keychain would keep. */
	private async decryptBackup(backup: Backup, passphrase: string): Promise<Imported> {
		let dek: CryptoKey;
		try {
			dek = await openHeader(this.options.kdf, passphrase, backup.scope, backup.header);
		} catch (error) {
			if (error instanceof KeychainError && error.reason === "locked") throw new KeychainError("locked", "That passphrase does not open this backup.");
			throw error;
		}
		const open = async (name: string): Promise<unknown> => {
			const sealed = backup.records.get(name);
			return sealed ? unseal(dek, this.aad(name, backup.scope), sealed).catch(() => undefined) : undefined;
		};
		const index = sanitizeIndex(await open(INDEX_RECORD));
		const imported: Imported = { keys: [], identities: [], skipped: 0 };
		for (const summary of index.keys) {
			const secret = sanitizeKeySecret(await open(`keys/${summary.id}`)); // NOSONAR: entries imported one at a time from the person's Vault, in index order
			if (secret) imported.keys.push({ summary, secret });
			else imported.skipped++;
		}
		const keyIds = new Set(imported.keys.map(key => key.summary.id));
		for (const summary of index.identities) {
			const identity = await importedIdentity(summary, keyIds, open); // NOSONAR: entries imported one at a time from the person's Vault, in index order
			if (identity) imported.identities.push(identity);
			else imported.skipped++;
		}
		return imported;
	}

	async destroy(): Promise<void> {
		this.lock();
		await this.options.backend.destroy();
		this.options.onWrite?.();
	}
}

/** A backup's identity as it would be kept: a password one with its password, a key one with its key; else null. */
async function importedIdentity(summary: IdentitySummary, keyIds: ReadonlySet<string>, open: (name: string) => Promise<unknown>): Promise<Imported["identities"][number] | null> {
	if (summary.kind !== "password") return keyIds.has(summary.key) ? { summary, secret: null } : null;
	const password = sanitizePassword(await open(`identities/${summary.id}`));
	return password === null ? null : { summary, secret: { password } };
}

/**
 * Adds what a backup held to the keychain: under fresh IDs where an ID is taken (an identity follows its key to the
 * new one), with " (2)" added to a label that is taken. Throws when it would not fit.
 */
function merge(current: KeychainIndex, imported: Imported): { write: Write; result: ImportResult } {
	if (current.keys.length + imported.keys.length > LIMITS.keys || current.identities.length + imported.identities.length > LIMITS.identities) {
		throw invalid(`This backup does not fit: a keychain holds ${LIMITS.keys} keys and ${LIMITS.identities} identities at most.`);
	}
	const taken = new Set([...current.keys.map(key => key.id), ...current.identities.map(identity => identity.id)]);
	const fresh = (id: string) => (taken.has(id) ? newId() : id);
	const keys = [...current.keys];
	const identities = [...current.identities];
	const put = new Map<string, Record<string, unknown>>();
	const keyIds = new Map<string, string>();
	for (const { summary, secret } of imported.keys) {
		const id = fresh(summary.id);
		keyIds.set(summary.id, id);
		taken.add(id);
		keys.push({ ...summary, id, label: freeLabel(keys, summary.label) });
		put.set(`keys/${id}`, { ...secret });
	}
	for (const { summary, secret } of imported.identities) {
		const id = fresh(summary.id);
		taken.add(id);
		const label = freeLabel(identities, summary.label);
		identities.push(summary.kind === "key" ? { ...summary, id, label, key: keyIds.get(summary.key) ?? summary.key } : { ...summary, id, label });
		if (secret) put.set(`identities/${id}`, secret);
	}
	return { write: { index: { keys, identities }, put }, result: { keys: imported.keys.length, identities: imported.identities.length, skipped: imported.skipped } };
}
