/**
 * Where a keychain is kept: a driver. The page talks to one driver at a time, chosen by the relay's KEYCHAIN_DRIVER
 * (store.ts): Vault or OpenBao (drivers/vault.ts, the person's own folder, reached from the browser) or the browser
 * itself (drivers/local, encrypted under a passphrase). Every driver keeps the same things (model.ts) and checks them
 * the same way (entries.ts); what differs is said by its capabilities.
 *
 * A driver for a cloud secret store fits the same shape: it keeps the whole keychain as one secret per person (the
 * index and every entry, encrypted or not as the store requires), reads it for `list` and `get`, and writes it back
 * whole for every change (last write wins, so the store serializes the writes of one tab and re-reads after another
 * tab said it wrote). Such a driver talks to its store from the page only; the relay never carries it.
 */
import type { Credential, NewIdentity, NewKey, Orphan } from "./entries";
import type { EntryKind, IdentitySummary, KeychainIndex, KeySummary } from "./model";

export type DriverId = "vault" | "local" | "aws" | "gcp";

export interface DriverCapabilities {
	/** It can be locked and unlocked: the key that opens it lives in the tab only while unlocked. */
	lock: boolean;
	/** It can be unlocked with a passkey (WebAuthn PRF). */
	passkey: boolean;
	/** It can be exported to a file and imported from one. */
	backup: boolean;
	/** It also keeps the person's own connections (personal/storage.ts). */
	hostsDocument: boolean;
	/** The same keychain is there on every device the person signs in on. */
	syncsDevices: boolean;
	/** Whoever runs the store can read what is in it. */
	operatorReadable: boolean;
}

/**
 * absent: there is no keychain to be had here (no policy, no person). uninitialized: one can be made (a browser
 * keychain not set up yet). locked: it is there and has to be unlocked. unlocked: it can be used.
 */
export type DriverStatus = "absent" | "uninitialized" | "locked" | "unlocked";

export interface KeychainDriver {
	readonly id: DriverId;
	readonly capabilities: DriverCapabilities;
	/** Never throws; with "unlocked" it brings the index when that came for free. */
	probe(): Promise<{ status: DriverStatus; index?: KeychainIndex }>;
	/** The keychain's contents (never a secret), and the secrets the index does not name. */
	list(): Promise<{ index: KeychainIndex; orphans: Orphan[] }>;
	/** What an identity logs in with, for one connection attempt. */
	get(identityId: string): Promise<Credential>;
	putKey(key: NewKey): Promise<{ key: KeySummary; index: KeychainIndex }>;
	putIdentity(identity: NewIdentity): Promise<{ identity: IdentitySummary; index: KeychainIndex }>;
	rename(kind: EntryKind, id: string, label: string): Promise<KeychainIndex>;
	remove(kind: EntryKind, id: string): Promise<KeychainIndex>;
	removeOrphans(orphans: readonly Orphan[]): Promise<void>;
	/** Drops whatever opens the keychain in this tab; nothing to do for a driver that does not lock. */
	lock(): void;
}

/** What an import added, and what it left out because it was not valid or did not fit. */
export interface ImportResult {
	keys: number;
	identities: number;
	skipped: number;
}

/** A driver that locks: the browser keychain. */
export interface LockableDriver extends KeychainDriver {
	/** Makes a new keychain opened by `passphrase`, and leaves it unlocked. */
	setup(passphrase: string): Promise<void>;
	/** Rejects with a KeychainError "locked" when the passphrase does not open it. */
	unlock(how: { passphrase: string }): Promise<void>;
	/** The keychain as a backup file's text: encrypted, opened by the same passphrase. Only while unlocked. */
	exportBackup(): Promise<string>;
	/** Adds what a backup file holds, opened by that file's passphrase. Only while unlocked. */
	importBackup(text: string, passphrase: string): Promise<{ result: ImportResult; index: KeychainIndex }>;
	/** Deletes the keychain from this browser for good. */
	destroy(): Promise<void>;
}

export function isLockable(driver: KeychainDriver): driver is LockableDriver {
	return driver.capabilities.lock;
}
