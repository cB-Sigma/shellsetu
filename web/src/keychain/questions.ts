/** What the keychain asks before it deletes something: what goes, and what depends on it. */
import type { DriverId } from "./driver";
import type { IdentitySummary, KeySummary } from "./model";
import { keychainWords } from "./words";

export interface Question {
	title: string;
	body: string;
}

/** Before a key is deleted: the identities that log in with it are named, when there are any. */
export function keyDeleteQuestion(key: KeySummary, users: readonly IdentitySummary[], driver: DriverId = "vault"): Question {
	const gone = `The key ${keychainWords(driver).removed}; this cannot be undone.`;
	if (users.length === 0) return { title: `Delete the key “${key.label}”?`, body: `No identity uses it. ${gone}` };
	const names = users.map(identity => `“${identity.label}”`).join(", ");
	if (users.length === 1) return { title: `Delete the key “${key.label}”, which an identity uses?`, body: `The identity ${names} logs in with it and will stop working. ${gone}` };
	return { title: `Delete the key “${key.label}”, which ${users.length} identities use?`, body: `These identities log in with it and will stop working: ${names}. ${gone}` };
}

/** Before an identity is deleted: the servers whose saved connections (in this browser) log in with it are named. */
export function identityDeleteQuestion(identity: IdentitySummary, servers: readonly string[], driver: DriverId = "vault"): Question {
	const title = `Delete the identity “${identity.label}”?`;
	const what = identity.kind === "password" ? `Its password ${keychainWords(driver).removed}.` : "The key it uses stays in the keychain.";
	if (servers.length === 0) return { title, body: what };
	if (servers.length === 1) return { title, body: `${what} Your saved connection to ${servers[0]} logs in with it: the next click on that server will say that it is gone and offer another way to log in.` };
	return { title, body: `${what} Your saved connections to ${servers.join(", ")} log in with it: the next click on one of those servers will say that it is gone and offer another way to log in.` };
}
