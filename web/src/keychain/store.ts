/**
 * The page's own keychain: whether the person has one and where (the driver), what is in it (labels, user names, key
 * types and fingerprints; never a secret), and the actions the interface uses.
 *
 * Where it is kept is the relay's choice (KEYCHAIN_DRIVER, told in /api/v1/config), never the person's and never
 * something read from storage:
 * - "vault": the person's own folder in Vault, found out by asking Vault after sign-in (keychain.ts probe); until the
 *   answer is yes nothing of the keychain is shown. Every action is one visit with a login of its own.
 * - "local": the browser's own encrypted keychain (drivers/local), per person, locked until its passphrase is given;
 *   it locks again after KEYCHAIN_AUTOLOCK_MIN minutes without use, when the page is left, at sign-out, and when
 *   another tab of the same person locks.
 * - "auto" (the default): decided by the relay before the page is told: Vault wherever Vault is configured, exactly
 *   as "vault" (someone Vault says no to, or a Vault whose keychain settings are invalid, gives no keychain), the
 *   browser only where Vault is not configured at all. The page checks the same again (vaultConfigured).
 * - "aws", "gcp": the person's one secret in AWS Secrets Manager (drivers/aws) or GCP Secret Manager (drivers/gcp),
 *   reached with their ID token, found out by reading it after sign-in; someone the cloud says no to has no keychain.
 *   Never chosen by "auto", and never turned into another driver by the page: either without its settings is no
 *   keychain.
 *
 * Nothing of a keychain is written to localStorage or sessionStorage; the browser keychain holds only ciphertext. A
 * cloud keychain keeps one thing there: the number and version ID of the person's last write (not secret), so that
 * every tab knows it before writing again (drivers/cloud/written.ts).
 */
import { authStore, bearerToken, certificatesFrom, keychainConfig } from "../auth/signIn";
import type { CertificateSettings } from "../config";
import { ownerOf } from "../lib/connections";
import type { IdentityRef } from "../lib/identityRef";
import { createStore } from "../lib/store";
import { loadWebSSH } from "../ssh/loader";
import { isLockable, type DriverCapabilities, type DriverId, type DriverStatus, type ImportResult, type KeychainDriver, type LockableDriver } from "./driver";
import { AWS_CAPABILITIES, AwsDriver } from "./drivers/aws/aws";
import type { CloudDriver, Held } from "./drivers/cloud/driver";
import { writeLock } from "./drivers/cloud/lock";
import { storedMemory } from "./drivers/cloud/written";
import { GCP_CAPABILITIES, GcpDriver } from "./drivers/gcp/gcp";
import { channelName, IdleLock, TabChannel } from "./drivers/local/autolock";
import type { LocalBackend } from "./drivers/local/backend";
import type { Kdf } from "./drivers/local/crypto";
import { IndexedDBBackend } from "./drivers/local/idb";
import { LOCAL_CAPABILITIES, LocalDriver } from "./drivers/local/local";
import { VAULT_CAPABILITIES, vaultDriver } from "./drivers/vault";
import type { Credential, KeychainEnv, NewIdentity, NewKey, Orphan } from "./keychain";
import { EMPTY_INDEX, type EntryKind, type IdentitySummary, type KeychainIndex, type KeySummary } from "./model";
import { KeychainError, type KeychainSettings } from "./vault";

export interface KeychainState {
	/**
	 * off: no keychain here (none configured, nobody signed in, or Vault said no). checking: being found out.
	 * setup: a browser keychain can be made (none yet). locked: a browser keychain waits for its passphrase.
	 * available: the person's keychain can be used. unsupported: the relay chose the browser keychain but this
	 * browser cannot keep one (`problem` says why: no HTTPS, no IndexedDB).
	 */
	status: "off" | "checking" | "setup" | "locked" | "available" | "unsupported";
	/** With "unsupported": why, as a sentence for the person. */
	problem?: string;
	index: KeychainIndex;
	/** Secrets the list does not name; found when the panel reads the keychain. */
	orphans: readonly Orphan[];
	/** Where it is kept; null (or left out) while there is none. */
	driver?: DriverId | null;
	capabilities?: DriverCapabilities | null;
}

/** What an action says on a service whose keychain is off. */
const NO_KEYCHAIN = "This service has no keychain.";

const OFF: KeychainState = { status: "off", index: EMPTY_INDEX, orphans: [], driver: null, capabilities: null };

export const keychainStore = createStore<KeychainState>(OFF);

const PATH = /^[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)*$/;

/** A mount or folder as the server validated it; checked again here because it becomes part of an address. */
function plainPath(value: unknown): value is string {
	return typeof value === "string" && value.length <= 128 && PATH.test(value) && !value.includes("..");
}

/** Where the keychain would be in Vault, from the server's settings; null when the service has none there. */
export function keychainSettingsFrom(certificates: CertificateSettings | null): KeychainSettings | null {
	if (!certificates) return null;
	const { vaultAddr, jwtMount, jwtRole, keychainMount, keychainPrefix } = certificates;
	if (!vaultAddr || !jwtMount || !jwtRole || !plainPath(keychainMount) || !plainPath(keychainPrefix)) return null;
	return { vaultAddr, jwtMount, jwtRole, mount: keychainMount, prefix: keychainPrefix };
}

/** What a visit to the person's Vault keychain needs; throws a KeychainError where the service has none. */
export function keychainEnv(): KeychainEnv {
	return env();
}

function env(): KeychainEnv {
	const settings = keychainSettingsFrom(certificatesFrom());
	if (!settings) throw new KeychainError("refused", NO_KEYCHAIN);
	return { settings, fetcher: (input, init) => fetch(input, init), token: () => bearerToken() };
}

/**
 * True when the server says anything of a Vault: its address or login, a keychain path, or a certificate issuer other
 * than step-ca (a certificates section without an issuer is Vault's). Whether the keychain paths are valid does not
 * matter: a Vault deployment whose keychain settings are broken has no keychain, never the browser's.
 */
export function vaultConfigured(certificates: CertificateSettings | null): boolean {
	if (!certificates) return false;
	const { issuer, vaultAddr, jwtMount, jwtRole, keychainMount, keychainPrefix } = certificates;
	return issuer !== "step-ca" || [vaultAddr, jwtMount, jwtRole, keychainMount, keychainPrefix].some(value => typeof value === "string" && value !== "");
}

/**
 * Which driver the relay's setting chooses; "off" for none. The relay decides "auto" itself and tells the page the
 * result; an "auto" that reaches the page anyway is the browser's keychain only where nothing of Vault is configured.
 */
function chosenDriver(): DriverId | "off" {
	const { driver, aws, gcp } = keychainConfig();
	if (driver === "off") return "off";
	if (driver === "aws") return aws ? "aws" : "off";
	if (driver === "gcp") return gcp ? "gcp" : "off";
	if (driver === "vault" || (driver === "auto" && vaultConfigured(certificatesFrom()))) return "vault";
	return "local";
}

/** The browser keychain of the person using the page, with what locks it; null where there is none. */
interface LocalSession {
	driver: LocalDriver;
	idle: IdleLock;
	channel: TabChannel;
}
let local: LocalSession | null = null;

/** The cloud keychains: one secret per person, reached from the page with their ID token. */
type CloudId = "aws" | "gcp";

const CLOUD_CAPABILITIES: Record<CloudId, DriverCapabilities> = { aws: AWS_CAPABILITIES, gcp: GCP_CAPABILITIES };

/**
 * The cloud keychain (AWS or GCP) of the person using the page (it holds their cloud credentials while it lives); null
 * where there is none. It has no passphrase to lock, but its credentials follow the browser keychain's locks in this
 * tab: dropped after KEYCHAIN_AUTOLOCK_MIN minutes without use (by the wall clock too), when the page is left and at
 * sign-out.
 */
interface CloudSession {
	id: CloudId;
	driver: CloudDriver<Held>;
	idle: IdleLock;
	channel: TabChannel;
}
let cloud: CloudSession | null = null;

/** Counts sign-ins and driver changes: an answer that arrives after a sign-out, or for another person, is dropped. */
let generation = 0;

/** The driver every action goes to now. Vault's is made afresh each time (it keeps nothing). */
function driver(): KeychainDriver {
	const chosen = chosenDriver();
	if (chosen === "vault") return vaultDriver(env);
	if (cloud?.id === chosen) return cloud.driver;
	if (local) return local.driver;
	throw new KeychainError("refused", NO_KEYCHAIN);
}

function lockable(): LockableDriver {
	const active = driver();
	if (!isLockable(active)) throw new KeychainError("refused", "This keychain does not lock.");
	return active;
}

function current(started: number): boolean {
	return started === generation && keychainStore.get().status === "available";
}

function setIndex(started: number, index: KeychainIndex): void {
	if (current(started)) keychainStore.patch({ index });
}

const LOCAL_STATUS: Record<Exclude<DriverStatus, "absent">, KeychainState["status"]> = { uninitialized: "setup", locked: "locked", unlocked: "available" };

function localState(status: DriverStatus, index: KeychainIndex = EMPTY_INDEX, orphans: readonly Orphan[] = []): KeychainState {
	// The relay chose the browser keychain, and this browser stores nothing: said, not hidden.
	if (status === "absent") return unsupported(NO_STORAGE);
	return { status: LOCAL_STATUS[status], index: status === "unlocked" ? index : EMPTY_INDEX, orphans: status === "unlocked" ? orphans : [], driver: "local", capabilities: LOCAL_CAPABILITIES };
}

/** Whose browser keychain: "local" without sign-in, else a SHA-256 of the signed-in person (no address in a name). */
export async function scopeOf(owner: string): Promise<string> {
	if (!owner) return "local";
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(owner)));
	return [...digest].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

/** Argon2id, in the SSH client's WebAssembly. */
const argon2id: Kdf = async (passphrase, salt, memoryKiB, passes) => (await loadWebSSH()).argon2id(passphrase, salt, memoryKiB, passes);

/** What a browser keychain is made of: IndexedDB and Argon2id. Tests replace both (memory, a fast stand-in). */
export const localParts: { backend(scope: string): LocalBackend; kdf: Kdf } = { backend: scope => new IndexedDBBackend(scope), kdf: argon2id };

/** Why a browser keychain cannot work here, before anything is tried; null when it can. */
export function localProblem(): string | null {
	// Without a secure context there is no WebCrypto (crypto.subtle): plain http to anything but localhost.
	if (globalThis.isSecureContext === false || !globalThis.crypto?.subtle) return INSECURE;
	return null;
}

const INSECURE = "The browser keychain needs this page to be opened over HTTPS (or on localhost): this browser offers no encryption to a page on plain http.";
const NO_STORAGE = "This browser does not let this page store data (IndexedDB is off or blocked, as in some private windows), so there can be no browser keychain here.";
const BROKEN = "The browser keychain could not be opened in this browser.";

function unsupported(problem: string): KeychainState {
	return { ...OFF, status: "unsupported", problem, driver: "local", capabilities: LOCAL_CAPABILITIES };
}

/** Locks this tab's browser keychain: the key is dropped and what was read of it is cleared from the page. */
function lockHere(): void {
	dropCloudCredentials();
	if (!local) return;
	local.driver.lock();
	local.idle.stop();
	const state = keychainStore.get();
	if (state.driver === "local" && state.status === "available") keychainStore.set(localState("locked"));
}

function openLocal(scope: string): LocalSession {
	// Idle is this tab's own business: it locks this tab only. Only "Lock now" (lockKeychain) locks the others too.
	// Only what the person does counts as use: a read nobody asked for just now (an automatic reconnect, another tab's
	// change read again) may find the auto-lock due, never put it off.
	const idle = new IdleLock(keychainConfig().autoLockMinutes, lockHere);
	const channel = new TabChannel(channelName(scope), message => (message.type === "lock" ? lockHere() : void reread()));
	const opened: LocalSession = {
		driver: new LocalDriver({ scope, backend: localParts.backend(scope), kdf: localParts.kdf, onUse: () => idle.touch(), onBackgroundRead: () => idle.check(), onWrite: () => channel.post({ type: "changed" }) }),
		idle,
		channel,
	};
	local = opened;
	return opened;
}

function closeLocal(): void {
	if (!local) return;
	lockHere();
	local.channel.close();
	local = null;
}

/** Another tab wrote (set up, saved, deleted): this one reads where it stands again. */
async function reread(): Promise<void> {
	const started = generation;
	const session = local;
	if (!session) return;
	// The driver locks itself when the keychain was deleted or replaced meanwhile: this tab then follows.
	const { status } = await session.driver.probe();
	if (started !== generation) return;
	if (status !== "unlocked") {
		session.idle.stop();
		return keychainStore.set(localState(status));
	}
	try {
		const { index, orphans } = await session.driver.list({ background: true });
		if (started === generation) keychainStore.set(localState(status, index, orphans));
	} catch {
		// Unreadable now: the next action says so. Locked meanwhile: shown as locked.
		if (started === generation && !session.driver.unlocked) {
			session.idle.stop();
			keychainStore.set(localState("locked"));
		}
	}
}

/** The cloud driver `id` for the person whose scope this is, with what its tabs share under `name`. */
function cloudDriver(id: CloudId, name: string, onWrite: () => void): CloudDriver<Held> {
	const { aws, gcp } = keychainConfig();
	const shared = { idToken: () => bearerToken(), exclusive: writeLock(name), written: storedMemory(`${name}-written`), onWrite };
	if (id === "aws" && aws) return new AwsDriver({ settings: aws, ...shared });
	if (id === "gcp" && gcp) return new GcpDriver({ settings: gcp, ...shared });
	throw new KeychainError("refused", NO_KEYCHAIN);
}

function openCloud(id: CloudId, scope: string): CloudSession {
	const name = `shellsetu-keychain-${id}-${scope}`;
	// Made first: settings that are missing open nothing.
	const driver = cloudDriver(id, name, () => {
		channel.post({ type: "changed" });
	});
	const channel = new TabChannel(name, message => {
		if (message.type === "changed") rereadCloud().catch(() => undefined);
	});
	const idle = new IdleLock(keychainConfig().autoLockMinutes, dropCloudCredentials);
	const opened: CloudSession = { id, driver, idle, channel };
	cloud = opened;
	return opened;
}

/**
 * A cloud keychain does not lock, but this tab's cloud credentials go (idle, the page left): the next action exchanges
 * the ID token again. The keychain stays shown; nothing of its secrets is kept between actions anyway.
 */
function dropCloudCredentials(): void {
	if (!cloud) return;
	cloud.idle.stop();
	cloud.driver.lock();
}

/** Drops the cloud keychain and its credentials (sign-out, another person, another driver). */
function closeCloud(): void {
	if (!cloud) return;
	dropCloudCredentials();
	cloud.channel.close();
	cloud = null;
}

/** Another tab wrote to the cloud keychain: this one reads it again, which is not use (cloudBackground). */
async function rereadCloud(): Promise<void> {
	const started = generation;
	const session = cloud;
	if (!session || !current(started)) return;
	try {
		const { index, orphans } = await cloudBackground(session, () => session.driver.list());
		if (current(started)) keychainStore.patch({ index, orphans });
	} catch {
		// The next action says what is wrong.
	}
}

/**
 * A read of the cloud keychain nobody asked for just now (an automatic reconnect, another tab's change read again). As
 * with the browser keychain, it may find the auto-lock due, never put it off: past the deadline the credentials were
 * dropped, the read exchanges the ID token again, and what that brought is forgotten once it is done.
 */
async function cloudBackground<T>(session: CloudSession, read: () => Promise<T>): Promise<T> {
	session.idle.check();
	try {
		return await read();
	} finally {
		if (!session.idle.armed) session.driver.forgetCredentials();
	}
}

function cloudState(id: CloudId, index: KeychainIndex): KeychainState {
	return { status: "available", index, orphans: [], driver: id, capabilities: CLOUD_CAPABILITIES[id] };
}

async function checkCloud(id: CloudId, started: number): Promise<void> {
	const owner = ownerOf(authStore.get());
	if (authStore.get().status !== "signed_in" || owner === null) return keychainStore.set(OFF);
	keychainStore.set({ ...OFF, status: "checking", driver: id, capabilities: CLOUD_CAPABILITIES[id] });
	const scope = await scopeOf(owner);
	if (started !== generation) return;
	const session = openCloud(id, scope);
	const answer = await session.driver.probe();
	if (started !== generation) return;
	if (answer.status !== "unlocked") return keychainStore.set(OFF);
	// The probe exchanged the ID token: those credentials go after the auto-lock's minutes without use.
	session.idle.touch();
	keychainStore.set(cloudState(id, answer.index));
}

async function checkVault(started: number): Promise<void> {
	if (authStore.get().status !== "signed_in" || !keychainSettingsFrom(certificatesFrom())) return keychainStore.set(OFF);
	keychainStore.set({ ...OFF, status: "checking", driver: "vault", capabilities: VAULT_CAPABILITIES });
	const answer = await vaultDriver(env).probe();
	if (started !== generation) return;
	keychainStore.set(answer.status === "unlocked" ? { status: "available", index: answer.index ?? EMPTY_INDEX, orphans: [], driver: "vault", capabilities: VAULT_CAPABILITIES } : OFF);
}

async function checkLocal(started: number): Promise<void> {
	const owner = ownerOf(authStore.get());
	if (owner === null) return keychainStore.set(OFF);
	const problem = localProblem();
	if (problem) return keychainStore.set(unsupported(problem));
	keychainStore.set({ ...OFF, status: "checking", driver: "local", capabilities: LOCAL_CAPABILITIES });
	try {
		const scope = await scopeOf(owner);
		if (started !== generation) return;
		const { status } = await openLocal(scope).driver.probe();
		if (started === generation) keychainStore.set(localState(status));
	} catch {
		// Never left at "checking": whatever failed, the panel says there is no browser keychain here.
		if (started === generation) keychainStore.set(unsupported(BROKEN));
	}
}

/** Finds out whether the person using the page has a keychain, and where. */
async function check(): Promise<void> {
	const started = ++generation;
	closeLocal();
	closeCloud();
	const chosen = chosenDriver();
	if (chosen === "vault") return checkVault(started);
	if (chosen === "aws" || chosen === "gcp") return checkCloud(chosen, started);
	if (chosen === "local") return checkLocal(started);
	keychainStore.set(OFF);
}

/**
 * Follows the sign-in: the keychain is looked for once it is known who uses the page, and forgotten (a browser
 * keychain locked) when that changes. Leaving the page locks a browser keychain too.
 */
export function followKeychain(): void {
	let was = `${authStore.get().status} ${authStore.get().user}`;
	authStore.subscribe(() => {
		const { status, user } = authStore.get();
		if (`${status} ${user}` === was) return;
		was = `${status} ${user}`;
		void check();
	});
	if (typeof addEventListener === "function") {
		addEventListener("pagehide", lockHere);
		// Coming back to the page (after sleep, or from a throttled background tab): the auto-lock is due by the clock.
		for (const type of ["visibilitychange", "focus", "pageshow"]) addEventListener(type, checkIdle);
	}
	void check();
}

/** Locks this tab's browser keychain if it has been unused for longer than the auto-lock allows, by the wall clock. */
export function checkIdle(): void {
	local?.idle.check();
	cloud?.idle.check();
}

/** Typing in a keychain form counts as use: the auto-lock counts from now (only while unlocked). */
export function touchKeychain(): void {
	if (local?.driver.unlocked) local.idle.touch();
	if (cloud?.driver.holdsCredentials) cloud.idle.touch();
}

/** True when the person's keychain can be used now (a browser keychain: unlocked). */
export function keychainAvailable(): boolean {
	return keychainStore.get().status === "available";
}

/** True when the person has a keychain that holds something or could after an unlock: unlocked or locked. */
export function keychainUsable(): boolean {
	const { status } = keychainStore.get();
	return status === "available" || status === "locked";
}

/**
 * True when the keychain has a panel to show: one that is usable, a browser keychain that can be set up, or one this
 * browser cannot keep (the panel says why).
 */
export function keychainShown(state: Pick<KeychainState, "status">): boolean {
	const { status } = state;
	return status === "available" || status === "locked" || status === "setup" || status === "unsupported";
}

export function keychainPresent(): boolean {
	return keychainShown(keychainStore.get());
}

/**
 * True where the service has a keychain for the terminal's shortcut: Vault settings (whether or not this person may
 * use them yet), or a browser keychain that has been set up.
 */
export function keychainService(): boolean {
	const chosen = chosenDriver();
	if (chosen === "vault") return keychainSettingsFrom(certificatesFrom()) !== null;
	return (chosen === "local" || chosen === "aws" || chosen === "gcp") && keychainUsable();
}

/**
 * Runs an action the person asked for on the driver. When a browser keychain's action fails because the driver locked
 * itself (the auto-lock was due, or the keychain was deleted or replaced in another tab), the page follows: it reads
 * where the keychain stands, so nothing still shows as unlocked.
 */
async function withDriver<T>(action: (active: KeychainDriver) => Promise<T>): Promise<T> {
	// A cloud keychain's credentials are dropped after the auto-lock's minutes without use. What the person does counts
	// from now: a use after the deadline drops what was held first, then counts again.
	const session = cloudSession();
	if (session) {
		session.idle.check();
		session.idle.touch();
	}
	return followingLocks(action);
}

/** As withDriver, for a read nobody asked for just now: it does not count as use of a cloud keychain (cloudBackground). */
async function withDriverInBackground<T>(action: (active: KeychainDriver) => Promise<T>): Promise<T> {
	const session = cloudSession();
	if (session) return cloudBackground(session, () => action(session.driver));
	return followingLocks(action);
}

function cloudSession(): CloudSession | null {
	return cloud?.id === chosenDriver() ? cloud : null;
}

async function followingLocks<T>(action: (active: KeychainDriver) => Promise<T>): Promise<T> {
	try {
		return await action(driver());
	} catch (error) {
		if (local && !local.driver.unlocked && keychainStore.get().status === "available") void reread();
		throw error;
	}
}

/** Reads the keychain again, with what an interrupted save left behind. Rejects with a KeychainError. */
export async function refreshKeychain(): Promise<void> {
	const started = generation;
	const { index, orphans } = await withDriver(active => active.list());
	if (current(started)) keychainStore.patch({ index, orphans });
}

export async function saveKey(key: NewKey): Promise<KeySummary> {
	const started = generation;
	const saved = await withDriver(active => active.putKey(key));
	setIndex(started, saved.index);
	return saved.key;
}

export async function saveIdentity(identity: NewIdentity): Promise<IdentitySummary> {
	const started = generation;
	const saved = await withDriver(active => active.putIdentity(identity));
	setIndex(started, saved.index);
	return saved.identity;
}

export async function renameEntry(kind: EntryKind, id: string, label: string): Promise<void> {
	const started = generation;
	setIndex(started, await withDriver(active => active.rename(kind, id, label)));
}

export async function deleteEntry(kind: EntryKind, id: string): Promise<void> {
	const started = generation;
	setIndex(started, await withDriver(active => active.remove(kind, id)));
}

export async function deleteOrphans(): Promise<void> {
	const started = generation;
	await withDriver(active => active.removeOrphans(keychainStore.get().orphans));
	if (current(started)) keychainStore.patch({ orphans: [] });
}

/**
 * What an identity logs in with, fetched for one connection attempt. The caller uses it and lets it go; nothing here
 * keeps it. A locked browser keychain rejects with a KeychainError "locked". `automatic` for an attempt nobody started
 * just now (a reconnect): it does not count as use of a browser keychain, so it never keeps one unlocked.
 */
export async function credentialFor(identity: IdentityRef, how: { automatic?: boolean } = {}): Promise<Credential> {
	try {
		const read = (active: KeychainDriver) => (active instanceof LocalDriver ? active.get(identity.id, { background: how.automatic }) : active.get(identity.id));
		return await (how.automatic ? withDriverInBackground(read) : withDriver(read));
	} catch (error) {
		throw error instanceof Error ? error : new KeychainError("unreachable", "Your keychain could not be read.");
	}
}

/** Makes the browser keychain, opened by `passphrase`, and leaves it unlocked. */
export async function setupKeychain(passphrase: string): Promise<void> {
	const started = generation;
	await lockable().setup(passphrase);
	// Asked once: a browser that grants it does not evict the keychain under storage pressure.
	await navigator.storage?.persist?.().catch(() => false);
	if (started === generation) keychainStore.set(localState("unlocked"));
}

/** Unlocks the browser keychain in this tab; a KeychainError "locked" when the passphrase does not open it. */
export async function unlockKeychain(passphrase: string): Promise<void> {
	const started = generation;
	const active = lockable();
	await active.unlock({ passphrase });
	const { index, orphans } = await active.list();
	if (started === generation) keychainStore.set(localState("unlocked", index, orphans));
}

/** Locks the browser keychain in this tab and in the person's other tabs. */
export function lockKeychain(): void {
	lockHere();
	local?.channel.post({ type: "lock" });
}

/** The browser keychain as a backup file's text (encrypted; opens with its passphrase). */
export function exportKeychain(): Promise<string> {
	return withDriver(() => lockable().exportBackup());
}

/** Adds a backup's keys and identities to the unlocked browser keychain. */
export async function importKeychain(text: string, passphrase: string): Promise<ImportResult> {
	const started = generation;
	const { result, index } = await withDriver(() => lockable().importBackup(text, passphrase));
	setIndex(started, index);
	return result;
}

/** Deletes the browser keychain for good (a forgotten passphrase): the page offers to set up a new one. */
export async function deleteLocalKeychain(): Promise<void> {
	const started = generation;
	await lockable().destroy();
	if (started === generation) keychainStore.set(localState("uninitialized"));
}

/** An identity's label as the keychain has it now, else as it was when the reference was saved. */
export function currentLabel(identity: IdentityRef, index: KeychainIndex = keychainStore.get().index): string {
	return index.identities.find(entry => entry.id === identity.id)?.label ?? identity.label;
}

/** The sentence for whatever a keychain action failed with. */
export function keychainErrorText(error: unknown): string {
	return error instanceof KeychainError ? error.message : "Your keychain could not be reached.";
}
