/**
 * The page's own list of personal connections: whether the service has them at all (the server's settings say), the
 * signed-in person's entries, and where they are kept. With a keychain that is the person's folder in Vault; without
 * one, this browser. When a person who has entries in the browser gets a keychain, moving them there is offered,
 * never done unasked.
 */
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import { keychainEnv, keychainErrorText, keychainStore } from "../keychain/store";
import { isPersonal, shownAddress } from "../lib/address";
import { ownerOf, setConnectionDefaults } from "../lib/connections";
import { createStore } from "../lib/store";
import { merged, PersonalError, renamed, withHost, without, type PersonalHost } from "./model";
import { browserStorage, keychainStorage, type PersonalStorage } from "./storage";

export interface PersonalState {
	/**
	 * off: the service has no personal connections, or nobody can use the relay yet. loading: the list is being
	 * read. ready: `hosts` is the list. error: it could not be read (`error` says why); nothing can be saved.
	 */
	status: "off" | "loading" | "ready" | "error";
	where: PersonalStorage["where"] | null;
	hosts: readonly PersonalHost[];
	error: string;
	/** With the list in the keychain: the entries this browser still holds that the keychain does not. */
	local: readonly PersonalHost[];
	/** True until the person has answered, once, whether to move `local` to the keychain. */
	offer: boolean;
}

const OFF: PersonalState = { status: "off", where: null, hosts: [], error: "", local: [], offer: false };

export const personalStore = createStore<PersonalState>(OFF);

let storage: PersonalStorage | null = null;
/** Counts reloads: an answer for an earlier person or place is dropped. */
let generation = 0;

const DECLINED = "shellsetu.personal.move-declined.v1";

function declinedKey(owner: string): string {
	return owner ? `${DECLINED}:${owner}` : DECLINED;
}

function declined(owner: string): boolean {
	try {
		return globalThis.localStorage?.getItem(declinedKey(owner)) === "1";
	} catch {
		return false;
	}
}

function failureText(error: unknown): string {
	return error instanceof PersonalError ? error.message : keychainErrorText(error);
}

/** Who the list belongs to; null while nobody can use the relay. */
function owner(): string | null {
	const auth = authStore.get();
	return auth.personal ? ownerOf(auth) : null;
}

/** Reads the list from where it is kept for the person using the page now. */
async function reload(): Promise<void> {
	const started = ++generation;
	const who = owner();
	const place = listPlace();
	storage = null;
	if (who === null) return personalStore.set(OFF);
	// Whether there is a keychain is not known yet: nothing is shown from the browser that may belong in Vault.
	if (place === "checking") return personalStore.set({ ...OFF, status: "loading" });
	const browser = browserStorage(who);
	const chosen = place === "keychain" ? keychainStorage(keychainEnv) : browser;
	personalStore.set({ ...OFF, status: "loading", where: chosen.where });
	try {
		const hosts = await chosen.load();
		if (started !== generation) return;
		storage = chosen;
		const have = new Set(hosts.map(host => host.address));
		const local = chosen.where === "keychain" ? (await browser.load()).filter(host => !have.has(host.address)) : [];
		personalStore.set({ status: "ready", where: chosen.where, hosts, error: "", local, offer: local.length > 0 && !declined(who) });
	} catch (error) {
		if (started === generation) personalStore.set({ ...OFF, status: "error", where: chosen.where, error: failureText(error) });
	}
}

/**
 * Where the list lives now: in the keychain only when it is one that keeps the hosts list (Vault's) and is available;
 * "checking" while that is not known yet; else this browser. A browser keychain being locked or unlocked does not move
 * it. The saved connections follow the same rule (connectionsSync.ts).
 */
export function listPlace(): "checking" | "keychain" | "browser" {
	const { status, capabilities } = keychainStore.get();
	if (status === "checking") return "checking";
	return status === "available" && capabilities?.hostsDocument !== false ? "keychain" : "browser";
}

/** Follows the sign-in and the keychain: the list is read again whenever who it belongs to, or where it is, changes. */
export function followPersonal(): void {
	const signature = () => `${owner() ?? "\0"} ${listPlace()}`;
	let was = signature();
	const changed = () => {
		const now = signature();
		if (now === was) return;
		was = now;
		void reload();
	};
	authStore.subscribe(changed);
	keychainStore.subscribe(changed);
	void reload();
}

/** Reads the list again (the sidebar's refresh, and "Try again" after a failure). */
export function refreshPersonal(): Promise<void> {
	return reload();
}

/** True where the person can add a connection of their own now. */
export function personalAvailable(): boolean {
	return personalStore.get().status === "ready";
}

/** Applies `change` where the list is kept and shows the result. Rejects with an Error whose message is a sentence. */
async function update(change: (hosts: PersonalHost[]) => PersonalHost[]): Promise<void> {
	const started = generation;
	const target = storage;
	if (!target) throw new PersonalError("Your connections cannot be saved right now.");
	let hosts: PersonalHost[];
	try {
		hosts = await target.update(change);
	} catch (error) {
		throw new PersonalError(failureText(error));
	}
	if (started === generation) personalStore.set(state => ({ ...state, hosts }));
}

/** Adds a connection, or replaces the one with the same address. */
export function savePersonal(host: PersonalHost): Promise<void> {
	return update(hosts => withHost(hosts, host));
}

export function renamePersonal(address: string, name: string): Promise<void> {
	return update(hosts => renamed(hosts, address, name));
}

export function removePersonal(address: string): Promise<void> {
	return update(hosts => without(hosts, address));
}

/** The person's answer to the offer: no. The entries stay in this browser, and the sidebar keeps a way to move them. */
export function declineMove(): void {
	const who = owner();
	try {
		if (who !== null) globalThis.localStorage?.setItem(declinedKey(who), "1");
	} catch {
		// Storage is blocked: the offer comes again after a reload.
	}
	personalStore.set(state => ({ ...state, offer: false }));
}

/**
 * Moves the entries this browser holds into the keychain, and takes out of the browser the ones that are there now.
 * Resolves with how many were moved.
 */
export async function moveToKeychain(): Promise<number> {
	const who = owner();
	const { local, where } = personalStore.get();
	if (who === null || where !== "keychain" || local.length === 0) return 0;
	const started = generation;
	const before = personalStore.get().hosts.length;
	await update(hosts => merged(hosts, local));
	if (started !== generation) return 0;
	const kept = new Set(personalStore.get().hosts.map(host => host.address));
	const left = await browserStorage(who).update(hosts => hosts.filter(host => !kept.has(host.address)));
	personalStore.set(state => ({ ...state, local: left, offer: false }));
	return personalStore.get().hosts.length - before;
}

/** The entry a target stands for, if it is one of the person's own. */
export function personalFor(target: Target): PersonalHost | null {
	if (!isPersonal(target)) return null;
	const endpoint = shownAddress(target);
	return personalStore.get().hosts.find(host => host.address === endpoint) ?? null;
}

// A connection of the person's own starts with what it was set up with, until this browser has seen it work.
setConnectionDefaults(target => {
	const host = personalFor(target);
	if (!host?.user) return null;
	return { user: host.user, login: host.login, identity: host.identity };
});
