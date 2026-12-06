/**
 * The two Secret Manager calls the keychain makes, each on the person's one secret, with the STS access token: access
 * a version (by number, or "latest") and add a version. Never list, get, create or change a secret, nor its IAM
 * policy: the person's grants on their own secret (roles/secretmanager.secretAccessor and secretVersionAdder) allow
 * these two only, and the page needs no more.
 *
 * What is read is not trusted: the version's name must be this secret's, its payload at most 64 KiB, its CRC32C right,
 * and its text UTF-8. What is added carries its CRC32C, which Google checks.
 */
import { KeychainError } from "../../errors";
import { SECRET_BYTES } from "../cloud/document";
import { crc32c } from "./crc32c";
import { errorOf, jsonRecord, send, type Fetch } from "./request";

export interface SecretCall {
	/** Secret Manager's API root (endpoints.ts). */
	base: string;
	/** The secret's resource name (endpoints.ts secretName). */
	secret: string;
	accessToken: string;
	quotaProject: string;
}

export interface Accessed {
	/** The version's number. */
	version: number;
	text: string;
}

/** The longest base64 that 64 KiB make. */
const MAX_BASE64 = 4 * Math.ceil(SECRET_BYTES / 3);
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
/** A version's resource name: projects/<ID or number>/[locations/<location>/]secrets/<id>/versions/<n>. */
const VERSION_NAME = /^projects\/[a-z0-9-]{1,30}\/((?:locations\/[a-z0-9-]{1,40}\/)?secrets\/[\w-]{1,255})\/versions\/([1-9]\d{0,14})$/;

const UNREADABLE = "Your keychain's secret in Google Cloud holds something this page does not recognise (it is not text, or it was changed on the way). Ask a Google Cloud administrator to look at it; the page leaves it as it is.";

function headers(call: SecretCall): Record<string, string> {
	return { Authorization: `Bearer ${call.accessToken}`, "x-goog-user-project": call.quotaProject };
}

/** The secret's name without its project ("[locations/<l>/]secrets/<id>"): Google may answer the project by number. */
function inProject(secret: string): string {
	return secret.slice(secret.indexOf("/", "projects/".length) + 1);
}

/** The number in a version's name, when it is a version of this secret; a KeychainError "refused" otherwise. */
export function versionOf(name: unknown, secret: string): number {
	const match = typeof name === "string" ? VERSION_NAME.exec(name) : null;
	const number = Number(match?.[2]);
	if (match?.[1] !== inProject(secret) || !Number.isSafeInteger(number)) throw new KeychainError("refused", "Google Cloud answered with a version of another secret than your keychain's. The page leaves your keychain as it is.");
	return number;
}

function toBase64(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCodePoint(byte);
	return btoa(binary);
}

/** A payload's data, checked: base64 of at most 64 KiB of UTF-8, with the CRC32C Google keeps with it (when it says one). */
export function payloadText(payload: unknown): string {
	const { data, dataCrc32c } = (payload && typeof payload === "object" ? payload : {}) as Record<string, unknown>;
	if (typeof data !== "string" || data.length > MAX_BASE64 || data.length % 4 !== 0 || !BASE64.test(data)) throw new KeychainError("refused", UNREADABLE);
	let binary: string;
	try {
		binary = atob(data);
	} catch {
		throw new KeychainError("refused", UNREADABLE);
	}
	const bytes = Uint8Array.from(binary, char => char.codePointAt(0) ?? 0);
	if (bytes.length > SECRET_BYTES) throw new KeychainError("refused", UNREADABLE);
	const expected = typeof dataCrc32c === "string" || typeof dataCrc32c === "number" ? Number(dataCrc32c) : null;
	if (expected !== null && expected !== crc32c(bytes)) throw new KeychainError("refused", UNREADABLE);
	try {
		return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
	} catch {
		throw new KeychainError("refused", UNREADABLE);
	}
}

/** Reads one version ("latest", or a number). Rejects with a GcpError (Google said no) or a KeychainError. */
export async function accessVersion(fetcher: Fetch, call: SecretCall, version: number | "latest"): Promise<Accessed> {
	const answer = await send(fetcher, `${call.base}/${call.secret}/versions/${version}:access`, { method: "GET", headers: headers(call) });
	if (answer.status !== 200) throw errorOf(answer);
	const body = jsonRecord(answer.text);
	const number = versionOf(body.name, call.secret);
	if (version !== "latest" && number !== version) throw new KeychainError("refused", "Google Cloud answered with another version than the one asked for. The page leaves your keychain as it is.");
	return { version: number, text: payloadText(body.payload) };
}

/** Adds a version holding `text` (at most 64 KiB: document.ts checks first); resolves with its number. */
export async function addVersion(fetcher: Fetch, call: SecretCall, text: string): Promise<number> {
	const bytes = new TextEncoder().encode(text);
	const body = JSON.stringify({ payload: { data: toBase64(bytes), dataCrc32c: String(crc32c(bytes)) } });
	const answer = await send(fetcher, `${call.base}/${call.secret}:addVersion`, { method: "POST", headers: { ...headers(call), "Content-Type": "application/json" }, body });
	if (answer.status !== 200) throw errorOf(answer);
	return versionOf(jsonRecord(answer.text).name, call.secret);
}
