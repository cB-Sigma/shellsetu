/**
 * The last save this browser made to a person's cloud keychain (AWS, GCP), remembered so that the next read can tell
 * whether the store shows it yet, and whether another save replaced it (standing.ts). Not secret: a number, a version
 * ID and a time.
 */
import { VERSION_ID } from "./document";

/**
 * The last write this browser made to the person's keychain: the document's `seq` and the version ID its history gives
 * it (AWS: the ClientRequestToken; GCP: the page's save ID). Not secret.
 */
export interface Written {
	seq: number;
	versionId: string;
	/** When it was made, by this device's clock (epoch ms). */
	at: number;
	/**
	 * The store's number for a version that holds that save, where it numbers them (GCP); left out otherwise. It is the
	 * save's own version, or, when the store's answer to the save was lost, a later version whose history lists it.
	 */
	version?: number;
	/** The store's name of the secret it was made in, where the driver keeps it (GCP): memory of another secret is not this one's. */
	secret?: string;
	/** True when this is not a save of this browser's but the save that replaced it, which the person was told about. */
	told?: boolean;
}

/** The parts of a Written a driver adds of its own. */
export type WrittenWhere = Pick<Written, "version" | "secret">;

/** Where the last write is remembered, so that every tab of the person's in this browser waits for it (store.ts). */
export interface WrittenMemory {
	get(): Written | null;
	set(written: Written): void;
}

/** A WrittenMemory of this driver's own: the last write of this tab only. */
export function tabMemory(): WrittenMemory {
	let held: Written | null = null;
	return {
		get: () => held,
		set: written => {
			held = written;
		},
	};
}

const positive = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;

/** A secret's resource name, as the GCP driver remembers it. */
const SECRET_NAME = /^projects\/[\w./-]{1,400}$/;

/** The optional parts of a stored Written, checked; null when one is there and invalid. */
function extrasFrom(version: unknown, secret: unknown, told: unknown): Partial<Written> | null {
	if (version !== undefined && !positive(version)) return null;
	if (secret !== undefined && (typeof secret !== "string" || !SECRET_NAME.test(secret))) return null;
	if (told !== undefined && told !== true) return null;
	return { ...(version === undefined ? {} : { version }), ...(secret === undefined ? {} : { secret }), ...(told ? { told } : {}) };
}

/** A Written as stored, checked; null for anything else. */
function writtenFrom(raw: unknown): Written | null {
	if (!raw || typeof raw !== "object") return null;
	const { seq, versionId, at, version, secret, told } = raw as Record<string, unknown>;
	const valid = positive(seq) && typeof versionId === "string" && VERSION_ID.test(versionId) && typeof at === "number" && Number.isFinite(at);
	const extras = valid ? extrasFrom(version, secret, told) : null;
	return valid && extras ? { seq, versionId, at, ...extras } : null;
}

/**
 * A WrittenMemory that every tab of this browser reads (localStorage under `key`), so that a tab opened or reloaded
 * after another one wrote waits for that write too. Storage that is blocked or full leaves this tab's own memory.
 */
export function storedMemory(key: string, storage: Pick<Storage, "getItem" | "setItem"> | undefined = globalThis.localStorage): WrittenMemory {
	const own = tabMemory();
	return {
		get() {
			let stored: Written | null = null;
			try {
				stored = writtenFrom(JSON.parse(storage?.getItem(key) ?? "null"));
			} catch {
				// Unreadable: this tab's own memory.
			}
			// The later of the two: another tab may have written since this one did.
			const held = own.get();
			return held && (!stored || held.at > stored.at) ? held : stored;
		},
		set(written) {
			own.set(written);
			try {
				storage?.setItem(key, JSON.stringify(written));
			} catch {
				// Blocked or full: this tab still waits for its own writes.
			}
		},
	};
}
