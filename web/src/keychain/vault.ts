/**
 * The keychain's requests to Vault, made by the page itself (browser to Vault, the same origin the certificate comes
 * from): a login to the JWT auth method with the person's sign-in token, what the token may do
 * (sys/capabilities-self), the KV version 2 secrets engine, and the token's own revocation.
 *
 * A Vault token is never kept: withVault logs in, runs one operation and revokes the token (auth/token/revoke-self)
 * whether the operation succeeded or not. Nothing here logs, stores or puts into an address anything but paths.
 */
import { KeychainError } from "./errors";
import { LIMITS } from "./model";

// Now in errors.ts, shared by every driver; imports of them from here keep working.
export { KeychainError, type KeychainFailure } from "./errors";

/** Where the keychain is: Vault, how to log in to it, and the mount and folder. All of it is public. */
export interface KeychainSettings {
	vaultAddr: string;
	jwtMount: string;
	jwtRole: string;
	mount: string;
	prefix: string;
}

type Fetch = typeof fetch;

/** One login's worth of access: the token, whose folder it opens, and how to reach Vault. */
export interface VaultSession {
	settings: KeychainSettings;
	token: string;
	entityId: string;
	fetcher: Fetch;
}

interface Answer {
	status: number;
	body: Record<string, unknown> | null;
}

function field(container: unknown, name: string): unknown {
	return container && typeof container === "object" ? (container as Record<string, unknown>)[name] : undefined;
}

/** Vault's own first reason, shortened: one line, for a sentence. */
function reasonOf(answer: Answer): string {
	const errors = field(answer.body, "errors");
	const first = Array.isArray(errors) ? errors.find((item): item is string => typeof item === "string") : undefined;
	return (first?.split("\n").at(0) ?? `status ${answer.status}`).slice(0, 200);
}

async function request(settings: KeychainSettings, fetcher: Fetch, method: string, path: string, token: string, body?: unknown): Promise<Answer> {
	const headers: Record<string, string> = { Accept: "application/json" };
	if (token) headers["X-Vault-Token"] = token;
	if (body !== undefined) headers["Content-Type"] = "application/json";
	let response: Response;
	let text: string;
	try {
		response = await fetcher(`${settings.vaultAddr}/v1/${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store", credentials: "omit" });
		text = await response.text();
	} catch {
		throw new KeychainError("unreachable", "Vault could not be reached from this browser.");
	}
	if (text.length > LIMITS.answer) throw new KeychainError("refused", "Vault answered with more than a keychain can hold.");
	let parsed: unknown = null;
	try {
		parsed = text ? JSON.parse(text) : null;
	} catch {
		// Not JSON: the status says what happened.
	}
	return { status: response.status, body: parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null };
}

/** Vault's identity entity IDs are UUIDs; anything that could not be a path segment is refused. */
const ENTITY_ID = /^[A-Za-z0-9-]{8,64}$/;

/** Logs in to the JWT auth method with the person's sign-in token. */
export async function login(settings: KeychainSettings, jwt: string, fetcher: Fetch): Promise<VaultSession> {
	const answer = await request(settings, fetcher, "POST", `auth/${settings.jwtMount}/login`, "", { role: settings.jwtRole, jwt });
	const auth = field(answer.body, "auth");
	const token = field(auth, "client_token");
	if (answer.status !== 200 || typeof token !== "string" || !token) throw new KeychainError("refused", `Vault refused the sign-in: ${reasonOf(answer)}`);
	const entity = field(auth, "entity_id");
	return { settings, token, entityId: typeof entity === "string" && ENTITY_ID.test(entity) ? entity : "", fetcher };
}

/** Ends the session's token. A token that cannot be revoked runs out by itself; nothing waits on it. */
export async function revoke(session: VaultSession): Promise<void> {
	try {
		await request(session.settings, session.fetcher, "POST", "auth/token/revoke-self", session.token);
	} catch {
		// Unreachable now: the token was short-lived to begin with.
	}
}

/**
 * One keychain operation: a fresh login with the person's sign-in token, `operation`, and the token's revocation,
 * whatever came of the operation.
 */
export async function withVault<T>(settings: KeychainSettings, jwt: () => Promise<string | null>, fetcher: Fetch, operation: (session: VaultSession) => Promise<T>): Promise<T> {
	let presented: string | null;
	try {
		presented = await jwt();
	} catch {
		presented = null;
	}
	if (!presented) throw new KeychainError("sign_in", "Sign in to use your keychain.");
	const session = await login(settings, presented, fetcher);
	try {
		return await operation(session);
	} finally {
		await revoke(session);
	}
}

/** The path of something in the person's own folder, below "data" or "metadata". */
export function folderPath(session: VaultSession, area: "data" | "metadata", rest: string): string {
	const { mount, prefix } = session.settings;
	return `${mount}/${area}/${prefix}/${session.entityId}/${rest}`;
}

/** What the token may do on each of `paths` (sys/capabilities-self): a set of capabilities per path. */
export async function capabilities(session: VaultSession, paths: readonly string[]): Promise<Map<string, ReadonlySet<string>>> {
	const answer = await request(session.settings, session.fetcher, "POST", "sys/capabilities-self", session.token, { paths });
	if (answer.status !== 200) throw new KeychainError("refused", `Vault did not say what you may do: ${reasonOf(answer)}`);
	const data = field(answer.body, "data") ?? answer.body;
	const found = new Map<string, ReadonlySet<string>>();
	for (const path of paths) {
		const list = field(data, path);
		found.set(path, new Set(Array.isArray(list) ? list.filter((item): item is string => typeof item === "string") : []));
	}
	return found;
}

/** A secret's data and version; null when there is none (never written, or deleted). */
export async function kvRead(session: VaultSession, rest: string): Promise<{ data: unknown; version: number } | null> {
	const answer = await request(session.settings, session.fetcher, "GET", folderPath(session, "data", rest), session.token);
	if (answer.status === 404) return null;
	const outer = field(answer.body, "data");
	const version = field(field(outer, "metadata"), "version");
	if (answer.status !== 200 || typeof version !== "number" || !Number.isInteger(version) || version < 1) throw new KeychainError("refused", `Vault did not give what was asked for: ${reasonOf(answer)}`);
	return { data: field(outer, "data"), version };
}

/**
 * Writes a secret with check-and-set: `cas` is the version this write replaces, 0 for a secret that must not exist
 * yet. Vault refuses the write when someone else wrote in between, which is a KeychainError "conflict".
 */
export async function kvWrite(session: VaultSession, rest: string, data: Record<string, unknown>, cas: number): Promise<void> {
	const answer = await request(session.settings, session.fetcher, "POST", folderPath(session, "data", rest), session.token, { options: { cas }, data });
	if (answer.status === 200 || answer.status === 204) return;
	if (answer.status === 400 && /check-and-set/i.test(reasonOf(answer))) throw new KeychainError("conflict", "Your keychain was changed somewhere else at the same moment.");
	throw new KeychainError("refused", `Vault did not save it: ${reasonOf(answer)}`);
}

/** The names directly in a folder of the person's keychain; none when the folder is empty or was never written. */
export async function kvList(session: VaultSession, folder: string): Promise<unknown[]> {
	const answer = await request(session.settings, session.fetcher, "GET", `${folderPath(session, "metadata", folder)}/?list=true`, session.token);
	if (answer.status === 404) return [];
	const keys = field(field(answer.body, "data"), "keys");
	if (answer.status !== 200 || !Array.isArray(keys)) throw new KeychainError("refused", `Vault did not list your keychain: ${reasonOf(answer)}`);
	return keys;
}

/** Removes a secret with every version of it. Removing what is not there is not an error. */
export async function kvRemove(session: VaultSession, rest: string): Promise<void> {
	const answer = await request(session.settings, session.fetcher, "DELETE", folderPath(session, "metadata", rest), session.token);
	if (answer.status !== 200 && answer.status !== 204 && answer.status !== 404) throw new KeychainError("refused", `Vault did not delete it: ${reasonOf(answer)}`);
}
