/**
 * Personal connections: servers a person reaches by an address they typed, which are not in the host list
 * (docs/GUIDE.md, "Personal connections"). An entry is a name, the address and, optionally, what to log in as: a user
 * name, the NAME of a login method, a reference to an identity of the keychain. Never a secret: no password, key,
 * passphrase or token comes near these files, wherever the list is kept.
 *
 * Whatever storage holds is checked when it is read: entries of the wrong shape are left out and unknown fields are
 * dropped.
 */
import type { Target } from "../api";
import { canonicalEndpoint, personalId, splitEndpoint } from "../lib/address";
import { isLabel, sanitizeIdentityRef, type IdentityRef } from "../lib/identityRef";
import { isValidUser } from "../lib/prefs";
import type { SavedLogin } from "../lib/tabs";

export interface PersonalHost {
	/**
	 * The IP address, with ":port" ("[address]:port" for IPv6) when the port is not 22, in the relay's written form
	 * (lib/address.ts, endpointText): what an entry is found by. An entry saved before ports existed is an address
	 * alone, which is port 22.
	 */
	address: string;
	/** What the sidebar shows; the address itself when no name was given. Unique among a person's entries. */
	name: string;
	/** The user to log in as when this browser has no saved connection for it. */
	user?: string;
	/** How to log in then, by name; left out for the deployment's default. */
	login?: SavedLogin;
	/** The identity of the keychain to log in with then, by ID and label. */
	identity?: IdentityRef;
	/** When it was added (epoch ms). */
	at: number;
}

/** Entries kept per person. */
export const MAX_HOSTS = 200;
/** The version of the stored shape. */
export const HOSTS_FORMAT = 1;

const LOGINS: ReadonlySet<unknown> = new Set(["certificate", "key", "password"]);

/** One stored entry → a valid one with only the known fields, or null. */
export function sanitizeHost(raw: unknown): PersonalHost | null {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
	const { address, name, user, login, identity, at } = raw as Record<string, unknown>;
	const canonical = canonicalEndpoint(address);
	if (!canonical || !isLabel(name)) return null;
	const host: PersonalHost = { address: canonical, name, at: typeof at === "number" && Number.isFinite(at) && at >= 0 ? at : 0 };
	if (typeof user === "string" && isValidUser(user)) host.user = user;
	if (LOGINS.has(login)) host.login = login as SavedLogin;
	const ref = sanitizeIdentityRef(identity);
	if (ref) host.identity = ref;
	return host;
}

/** A stored list → valid entries in their order, each address and each name (letter case aside) once, at most MAX_HOSTS. */
export function sanitizeHosts(raw: unknown): PersonalHost[] {
	if (!Array.isArray(raw)) return [];
	const addresses = new Set<string>();
	const names = new Set<string>();
	const kept: PersonalHost[] = [];
	// Looked at before anything else, so an enormous array is never walked.
	for (const item of raw.slice(0, MAX_HOSTS * 4)) {
		const host = sanitizeHost(item);
		if (!host || kept.length >= MAX_HOSTS || addresses.has(host.address) || names.has(host.name.toLowerCase())) continue;
		addresses.add(host.address);
		names.add(host.name.toLowerCase());
		kept.push(host);
	}
	return kept;
}

/** The list as it is stored, in the keychain and in the browser alike. */
export function storedHosts(hosts: readonly PersonalHost[]): { v: number; hosts: PersonalHost[] } {
	return { v: HOSTS_FORMAT, hosts: sanitizeHosts(hosts) };
}

/** A stored document → its entries. Anything that is not such a document holds none. */
export function hostsFrom(raw: unknown): PersonalHost[] {
	return raw && typeof raw === "object" && !Array.isArray(raw) ? sanitizeHosts((raw as Record<string, unknown>).hosts) : [];
}

/** The entry as the rest of the page sees a server: what tabs, saved connections and the relay are given. */
export function targetOf(host: Pick<PersonalHost, "address" | "name">): Target {
	const { address, port } = splitEndpoint(host.address);
	return { name: host.name, host: address, id: personalId(host.address), ...(port === 22 ? {} : { port }) };
}

/** A change to a list that cannot be made, as a sentence for the person. */
export class PersonalError extends Error {}

/**
 * What is wrong with `name` for the entry at `address`, as a sentence; null when it can be used. A name is shown
 * beside the listed servers' and is what tabs are told apart by, so it must be nobody else's.
 */
export function nameProblem(name: string, address: string, hosts: readonly PersonalHost[], listedNames: readonly string[]): string | null {
	if (!isLabel(name)) return "A name is 1 to 64 characters, without line breaks.";
	const wanted = name.toLowerCase();
	if (listedNames.some(listed => listed.toLowerCase() === wanted)) return `“${name}” is the name of a server in your list. Choose another.`;
	if (hosts.some(host => host.address !== address && host.name.toLowerCase() === wanted)) return `Another of your connections is already called “${name}”.`;
	return null;
}

/** The list with `host` added, or put in place of the entry with its address. Throws a PersonalError when it is full. */
export function withHost(hosts: readonly PersonalHost[], host: PersonalHost): PersonalHost[] {
	const clean = sanitizeHost(host);
	if (!clean) throw new PersonalError("This connection cannot be saved: its name or address is not valid.");
	const index = hosts.findIndex(entry => entry.address === clean.address);
	if (index >= 0) return hosts.map((entry, at) => (at === index ? clean : entry));
	if (hosts.length >= MAX_HOSTS) throw new PersonalError(`${MAX_HOSTS} connections of your own are kept at most. Remove one first.`);
	if (hosts.some(entry => entry.name.toLowerCase() === clean.name.toLowerCase())) throw new PersonalError(`Another of your connections is already called “${clean.name}”.`);
	return [...hosts, clean];
}

/** The list with the entry at `address` called `name`. */
export function renamed(hosts: readonly PersonalHost[], address: string, name: string): PersonalHost[] {
	if (!hosts.some(host => host.address === address)) throw new PersonalError("This connection is not in your list any more.");
	const problem = nameProblem(name, address, hosts, []);
	if (problem) throw new PersonalError(problem);
	return hosts.map(host => (host.address === address ? { ...host, name } : host));
}

/** The list without the entry at `address`. */
export function without(hosts: readonly PersonalHost[], address: string): PersonalHost[] {
	return hosts.filter(host => host.address !== address);
}

/**
 * `hosts` with the entries of `more` whose address it does not have yet, as far as there is room. One whose name is
 * taken is called by its address instead.
 */
export function merged(hosts: readonly PersonalHost[], more: readonly PersonalHost[]): PersonalHost[] {
	const result = [...hosts];
	const addresses = new Set(result.map(host => host.address));
	const names = new Set(result.map(host => host.name.toLowerCase()));
	for (const host of sanitizeHosts(more)) {
		if (result.length >= MAX_HOSTS || addresses.has(host.address)) continue;
		const name = names.has(host.name.toLowerCase()) ? host.address : host.name;
		if (names.has(name.toLowerCase())) continue;
		addresses.add(host.address);
		names.add(name.toLowerCase());
		result.push({ ...host, name });
	}
	return result;
}
