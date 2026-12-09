/**
 * What the cloud keychains (drivers/aws, drivers/gcp) share: one secret per person holding the whole keychain
 * (document.ts), reached from the page with the person's ID token exchanged for the store's own short-lived
 * credentials, which live in the driver's memory only.
 *
 * - People: an operation is for the person signed in when it started ({sub, epoch}, fixed by `begin`). Every request
 *   it sends asks `tokenFor` first, which refuses once the ID token is someone else's or the keychain was closed (sign-
 *   out, another person, leaving the page) after it started; the write itself is checked again just before it is
 *   sent. So one person's keychain never goes to another person's secret, nor credentials to another person.
 * - Writes: one at a time across this browser's tabs (lock.ts), each read, changed and written whole, with `seq` and
 *   `history` (document.ts); the last one is remembered (written.ts) so that a later read can tell whether the store
 *   shows it and whether another device's save replaced it (standing.ts). How a driver gets a current read and writes
 *   is its own: AWS waits for its eventually consistent reads; GCP reads versions by number, which is consistent.
 * - Errors: each driver turns what its store answered into KeychainErrors with sentences of the page's own.
 */
import { randomFraction } from "../../../lib/random";
import type { DriverCapabilities, DriverId, KeychainDriver } from "../../driver";
import { credentialFrom, prepared, prepareIdentity, prepareKey, renamedIn, withIdentity, withKey, withoutEntry, type NewIdentity, type NewKey, type Orphan } from "../../entries";
import { KeychainError } from "../../errors";
import type { EntryKind, KeychainIndex } from "../../model";
import { changed, entryOf, orphansOf, type KeychainDocument } from "./document";
import { writeLock, type Exclusive } from "./lock";
import { pause, type Fetch } from "./request";
import { savedVersionOf, standingOf, type Read, type Standing } from "./standing";
import { tabMemory, type WrittenMemory, type WrittenWhere } from "./written";

export interface CloudOptions {
	/** The person's ID token, renewed when it is about to expire (auth/signIn.ts bearerToken); null without sign-in. */
	idToken(): Promise<string | null>;
	fetcher?: Fetch;
	/** Serializes writes across tabs (writeLock); this tab only when left out. */
	exclusive?: Exclusive;
	/** Where the last write is remembered across tabs (store.ts); this driver only when left out. */
	written?: WrittenMemory;
	/** Called after every write: other tabs are told to read again. */
	onWrite?(): void;
	now?(): number;
	sleep?(ms: number): Promise<void>;
}

/**
 * One operation's person and moment, fixed when it starts: every request it sends is for that subject, and none is
 * sent once the keychain was closed (sign-out, another person) after it started.
 */
export interface Operation {
	sub: string;
	epoch: number;
}

/** A change to the keychain: the document it is applied to → the document to write (the same one: nothing to write). */
export type Change = (document: KeychainDocument) => KeychainDocument;

/** Busy or failing store: tried this many more times, waiting about 200 ms, 400 ms, 800 ms. */
const RETRIES = 3;
const BACKOFF_MS = 200;

export const CLOSED = "Your keychain was closed meanwhile (sign-out, or another person signed in). Try again.";

/** What a cloud keychain held for one person: their subject, and the store's credentials (only the driver reads them). */
export interface Held {
	sub: string;
}

export abstract class CloudDriver<H extends Held> implements KeychainDriver {
	abstract readonly id: DriverId;
	abstract readonly capabilities: DriverCapabilities;
	/** The store's credentials for one person, in memory only; dropped by `lock` and `forgetCredentials`. */
	protected held: H | null = null;
	/** Raised by every lock: credentials an exchange brings after it are not kept, and an operation under way fails. */
	private epoch = 0;
	protected readonly exclusive: Exclusive;
	protected readonly written: WrittenMemory;

	protected constructor(
		private readonly cloud: CloudOptions,
		lockName: string,
	) {
		this.exclusive = cloud.exclusive ?? writeLock(lockName);
		this.written = cloud.written ?? tabMemory();
	}

	/** The ID token's subject, checked: it names the person's secret. Throws a KeychainError when it cannot. */
	protected abstract subjectOf(idToken: string): string;
	/** Whether a failure is worth trying again in a moment (the store is busy or failed). */
	protected abstract retryable(error: unknown): boolean;
	/** Any failure as the KeychainError the page shows. */
	protected abstract failure(error: unknown): KeychainError;
	/** The keychain as the store has it now, for list, get and probe. */
	protected abstract readCurrent(operation: Operation): Promise<Read>;
	/** Reads, applies `change` and writes, under the write lock; resolves with the index written. */
	protected abstract writeUnderLock(operation: Operation, change: Change): Promise<KeychainIndex>;
	/** What the person is told when another save replaced their last one. */
	protected abstract readonly replacedMessage: string;

	protected now(): number {
		return this.cloud.now?.() ?? Date.now();
	}

	protected get fetcher(): Fetch {
		return this.cloud.fetcher ?? ((input, init) => fetch(input, init));
	}

	/** True while credentials are held (tests, and the page's idle handling). */
	get holdsCredentials(): boolean {
		return this.held !== null;
	}

	protected sleep(ms: number): Promise<void> {
		return (this.cloud.sleep ?? pause)(ms);
	}

	/** Runs `attempt`, and again while it fails with what `worthRetrying` (by default `retryable`) accepts, up to RETRIES more times. */
	protected async retrying<T>(attempt: () => Promise<T>, worthRetrying: (error: unknown) => boolean = error => this.retryable(error)): Promise<T> {
		for (let n = 0; ; n++) {
			try {
				return await attempt(); // NOSONAR: retrying: each attempt waits for the previous one and its backoff
			} catch (error) {
				if (!worthRetrying(error) || n >= RETRIES) throw error;
				await this.sleep(BACKOFF_MS * 2 ** n * (0.5 + randomFraction())); // NOSONAR: retrying: the backoff between attempts
			}
		}
	}

	/** The ID token of the person signed in now, and its checked subject. */
	private async signedIn(): Promise<{ token: string; sub: string }> {
		const token = await this.cloud.idToken();
		if (!token) throw new KeychainError("sign_in", "Sign in to use your keychain.");
		return { token, sub: this.subjectOf(token) };
	}

	/** Starts an operation for whoever is signed in now. */
	private async begin(): Promise<Operation> {
		const epoch = this.epoch;
		const { sub } = await this.signedIn();
		return { sub, epoch };
	}

	/** Refuses to go on when the keychain was closed since the operation started. */
	protected stillOpen(operation: Operation): void {
		if (operation.epoch !== this.epoch) throw new KeychainError("sign_in", CLOSED);
	}

	/**
	 * The ID token for the operation's own person, asked before anything is sent: refused when the keychain was closed
	 * since the operation started, or the ID token is now someone else's.
	 */
	protected async tokenFor(operation: Operation): Promise<string> {
		const { token, sub } = await this.signedIn();
		this.stillOpen(operation);
		if (sub !== operation.sub) throw new KeychainError("sign_in", CLOSED);
		return token;
	}

	/** Keeps credentials an exchange brought, unless the keychain was closed while it ran (which then fails). */
	protected keep(operation: Operation, held: H): void {
		this.stillOpen(operation);
		this.held = held;
	}

	/** The credentials held for the operation's person, or null. */
	protected heldFor(operation: Operation): H | null {
		return this.held?.sub === operation.sub ? this.held : null;
	}

	/** Runs an operation, turning whatever it fails with into a KeychainError, and fails it if the keychain was closed meanwhile. */
	protected async guarded<T>(run: (operation: Operation) => Promise<T>): Promise<T> {
		let result: T;
		let operation: Operation;
		try {
			operation = await this.begin();
			result = await run(operation);
		} catch (error) {
			throw this.failure(error);
		}
		this.stillOpen(operation);
		return result;
	}

	/** Where a read stands against the last write this browser made (standing.ts). */
	protected standing(read: Read, mustExist: boolean, waitMs: number): Standing {
		return standingOf(read, this.written.get(), this.now(), { mustExist, waitMs });
	}

	/**
	 * Another save replaced this browser's last one: said once, since the version the store has now is the one the
	 * next save starts from, as its own history names it (a version put back by an administrator has a version ID of
	 * its own, which no later history lists), marked as told. `where` is the store's number for that version and the
	 * secret's name, where the driver keeps them.
	 */
	protected replaced(read: Read, where: Partial<WrittenWhere> = {}): never {
		this.written.set({ seq: read.document.seq, versionId: savedVersionOf(read), at: this.now(), ...where, told: true });
		throw new KeychainError("conflict", this.replacedMessage);
	}

	/**
	 * A write is done: remembered for the next read to wait for, and the other tabs are told. `where` is the number of
	 * a version that holds the save (Written.version) and the secret's name, where the driver keeps them.
	 */
	protected wrote(document: KeychainDocument, versionId: string, where: Partial<WrittenWhere> = {}): KeychainIndex {
		this.written.set({ seq: document.seq, versionId, at: this.now(), ...where });
		this.cloud.onWrite?.();
		return document.index;
	}

	/**
	 * Reads the keychain, applies `change` and writes the result, under the write lock (writeUnderLock says how the
	 * read is made current and what a write meets). A change that returns the same document writes nothing.
	 */
	private write(change: Change): Promise<KeychainIndex> {
		return this.guarded(operation => this.exclusive(() => this.writeUnderLock(operation, change)));
	}

	async probe() {
		try {
			const { document } = await this.guarded(operation => this.readCurrent(operation));
			return { status: "unlocked" as const, index: document.index };
		} catch {
			// No grant, no network: no keychain shown, as with Vault.
			return { status: "absent" as const };
		}
	}

	list(): Promise<{ index: KeychainIndex; orphans: Orphan[] }> {
		return this.guarded(async operation => {
			const { document } = await this.readCurrent(operation);
			return { index: document.index, orphans: orphansOf(document) };
		});
	}

	get(identityId: string) {
		return this.guarded(async operation => {
			const { document } = await this.readCurrent(operation);
			return credentialFrom(document.index, identityId, path => {
				const [kind, id] = path.split("/") as [EntryKind, string];
				return Promise.resolve(entryOf(document, kind, id));
			});
		});
	}

	async putKey(key: NewKey) {
		const { summary, secret } = await prepared(() => prepareKey(key));
		const index = await this.write(document => changed(document, withKey(document.index, summary), [["keys", summary.id, { ...secret }]]));
		return { key: summary, index };
	}

	async putIdentity(identity: NewIdentity) {
		const { summary, secret } = await prepared(() => prepareIdentity(identity));
		const index = await this.write(document => changed(document, withIdentity(document.index, summary), secret ? [["identities", summary.id, secret]] : []));
		return { identity: summary, index };
	}

	rename(kind: EntryKind, id: string, label: string): Promise<KeychainIndex> {
		return this.write(document => changed(document, renamedIn(document.index, kind, id, label)));
	}

	remove(kind: EntryKind, id: string): Promise<KeychainIndex> {
		return this.write(document => changed(document, withoutEntry(document.index, kind, id), [], [[kind, id]]));
	}

	async removeOrphans(orphans: readonly Orphan[]): Promise<void> {
		await this.write(document => {
			const stray = new Set(orphansOf(document).map(orphan => `${orphan.kind}/${orphan.id}`));
			const gone = orphans.filter(orphan => stray.has(`${orphan.kind}/${orphan.id}`)).map(orphan => [orphan.kind, orphan.id] as [EntryKind, string]);
			return gone.length === 0 ? document : changed(document, document.index, [], gone);
		});
	}

	/**
	 * Forgets the credentials without closing anything: an operation under way finishes, and the next one exchanges
	 * the ID token again (a read nobody asked for, after the auto-lock was due).
	 */
	forgetCredentials(): void {
		this.held = null;
	}

	/** Drops the credentials and closes the keychain: an operation under way fails; the next one exchanges again. */
	lock(): void {
		this.held = null;
		this.epoch++;
	}
}

export type { Read, Standing } from "./standing";
