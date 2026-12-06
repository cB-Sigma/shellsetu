/**
 * Where a browser keychain's bytes are: its header and its records (each one AES-GCM ciphertext), and a revision that
 * every write raises. IndexedDB in the page (idb.ts), memory in the unit tests. Nothing here decrypts or checks
 * anything: what is read is raw, and the driver sanitizes it.
 */
import type { Header, Sealed } from "./crypto";

export interface Change {
	header?: Header;
	put?: ReadonlyMap<string, Sealed>;
	remove?: readonly string[];
}

export interface LocalBackend {
	/** The stored header (raw) and the revision; a keychain never set up has neither (null, 0). */
	head(): Promise<{ header: unknown; rev: number }>;
	/** One record, raw; undefined when there is none. */
	read(name: string): Promise<unknown>;
	/** The names of every record. */
	names(): Promise<string[]>;
	/**
	 * Applies `change` and raises the revision, all at once and only if the revision is still `expected` and, when
	 * `keychain` is given, it accepts the stored header (raw) as the one this tab unlocked: false (nothing written)
	 * when another tab wrote in between, or deleted or replaced the keychain. Both are checked in the same
	 * transaction as the write: a keychain deleted and set up again, whose revision counts from 0 again, is not
	 * mistaken for the one that was unlocked.
	 */
	commit(expected: number, change: Change, keychain?: (header: unknown) => boolean): Promise<boolean>;
	/** Deletes everything. */
	destroy(): Promise<void>;
}

/** A backend in memory, for the tests; its fields are open so a test can change what is "stored". */
export class MemoryBackend implements LocalBackend {
	header: unknown = null;
	rev = 0;
	readonly records = new Map<string, unknown>();
	/** Called before a commit is applied: a test writes "from another tab" in it. */
	beforeCommit: () => void = () => undefined;

	head() {
		return Promise.resolve({ header: this.header, rev: this.rev });
	}

	read(name: string) {
		return Promise.resolve(this.records.get(name));
	}

	names() {
		return Promise.resolve([...this.records.keys()]);
	}

	commit(expected: number, change: Change, keychain?: (header: unknown) => boolean) {
		this.beforeCommit();
		if (this.rev !== expected || (keychain && !keychain(this.header))) return Promise.resolve(false);
		if (change.header) this.header = change.header;
		for (const [name, sealed] of change.put ?? []) this.records.set(name, sealed);
		for (const name of change.remove ?? []) this.records.delete(name);
		this.rev++;
		return Promise.resolve(true);
	}

	destroy() {
		this.header = null;
		this.records.clear();
		this.rev = 0;
		return Promise.resolve();
	}
}
