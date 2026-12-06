/**
 * The browser keychain in IndexedDB: one database per person ("shellsetu-keychain-<scope>"), with a "meta" store (the
 * header and the revision) and a "records" store (name → {iv, ct}). A commit is one readwrite transaction that checks
 * the revision before it writes, so two tabs never overwrite each other's changes. Only ciphertext and the header
 * (KDF parameters, salt, wrapped data key) are ever stored.
 */
import type { Change, LocalBackend } from "./backend";

const META = "meta";
const RECORDS = "records";
const HEADER = "header";
const REV = "rev";

export function databaseName(scope: string): string {
	return `shellsetu-keychain-${scope}`;
}

function done<T>(request: IDBRequest<T>): Promise<T> {
	return new Promise((resolve, reject) => {
		request.onsuccess = () => resolve(request.result);
		request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed"));
	});
}

function finished(transaction: IDBTransaction): Promise<void> {
	return new Promise((resolve, reject) => {
		transaction.oncomplete = () => resolve();
		transaction.onerror = () => reject(transaction.error ?? new Error("IndexedDB transaction failed"));
		transaction.onabort = () => reject(transaction.error ?? new Error("IndexedDB transaction aborted"));
	});
}

export class IndexedDBBackend implements LocalBackend {
	private database: Promise<IDBDatabase> | null = null;

	constructor(private readonly scope: string) {}

	private open(): Promise<IDBDatabase> {
		this.database ??= new Promise((resolve, reject) => {
			const request = indexedDB.open(databaseName(this.scope), 1);
			request.onupgradeneeded = () => {
				request.result.createObjectStore(META);
				request.result.createObjectStore(RECORDS);
			};
			request.onsuccess = () => {
				const database = request.result;
				// Another tab deleting the keychain asks this one to let go.
				database.onversionchange = () => {
					database.close();
					this.database = null;
				};
				resolve(database);
			};
			request.onerror = () => {
				this.database = null;
				reject(request.error ?? new Error("IndexedDB could not be opened"));
			};
			request.onblocked = () => {
				// Not kept: the next operation tries to open it again rather than failing until a reload.
				this.database = null;
				reject(new Error("IndexedDB is blocked by another tab"));
			};
		});
		return this.database;
	}

	async head(): Promise<{ header: unknown; rev: number }> {
		const store = (await this.open()).transaction(META, "readonly").objectStore(META);
		const [header, rev] = await Promise.all([done(store.get(HEADER)), done(store.get(REV))]);
		return { header: header ?? null, rev: typeof rev === "number" ? rev : 0 };
	}

	async read(name: string): Promise<unknown> {
		return done((await this.open()).transaction(RECORDS, "readonly").objectStore(RECORDS).get(name));
	}

	async names(): Promise<string[]> {
		const keys = await done((await this.open()).transaction(RECORDS, "readonly").objectStore(RECORDS).getAllKeys());
		return keys.filter((key): key is string => typeof key === "string");
	}

	async commit(expected: number, change: Change, keychain?: (header: unknown) => boolean): Promise<boolean> {
		const transaction = (await this.open()).transaction([META, RECORDS], "readwrite");
		const meta = transaction.objectStore(META);
		const records = transaction.objectStore(RECORDS);
		let written = false;
		// Everything below runs from the transaction's own callbacks: nothing else is awaited while it is open. The
		// two reads complete in order, so the revision is there once the header is.
		const revision = meta.get(REV);
		const header = meta.get(HEADER);
		header.onsuccess = () => {
			const rev = typeof revision.result === "number" ? revision.result : 0;
			if (rev !== expected || (keychain && !keychain(header.result ?? null))) return;
			if (change.header) meta.put(change.header, HEADER);
			for (const [name, sealed] of change.put ?? []) records.put(sealed, name);
			for (const name of change.remove ?? []) records.delete(name);
			meta.put(rev + 1, REV);
			written = true;
		};
		await finished(transaction);
		return written;
	}

	async destroy(): Promise<void> {
		const database = await this.database?.catch(() => null);
		database?.close();
		this.database = null;
		await done(indexedDB.deleteDatabase(databaseName(this.scope)) as IDBRequest<unknown>);
	}
}
