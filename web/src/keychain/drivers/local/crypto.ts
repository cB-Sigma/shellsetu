/**
 * The browser keychain's cryptography, all of it WebCrypto except the passphrase's key derivation (Argon2id, in the
 * SSH client's WebAssembly: webssh.argon2id).
 *
 * - A random 256-bit data key (the DEK) encrypts every record with AES-GCM, a fresh random 96-bit IV per write.
 * - The DEK is stored only wrapped (AES-GCM) by a key derived from the passphrase: Argon2id, 64 MiB, 3 passes, one
 *   lane, a random 16-byte salt. Neither key is extractable once made: the DEK exists as extractable only for the
 *   moment it is first wrapped.
 * - Every ciphertext is bound by its additional data to the keychain's scope (whose keychain) and to what it is (the
 *   wrapped DEK with its KDF parameters and salt; a record with its kind and ID), so nothing can be moved to another
 *   record, another person's keychain, or under other parameters without failing to decrypt.
 * - The stored KDF parameters are bounded before anything is derived: a tampered header cannot make the page derive
 *   for minutes or with gigabytes, nor below the weakest setting allowed.
 *
 * JavaScript cannot wipe memory: what is decrypted lives until it is garbage-collected. The derived key's bytes are
 * overwritten as soon as WebCrypto has them.
 */
import { KeychainError } from "../../errors";
import { LIMITS } from "../../model";

/** The key derivation: Argon2id (webssh.argon2id) in the page; a fast stand-in in unit tests. Returns 32 bytes. */
export type Kdf = (passphrase: string, salt: Uint8Array, memoryKiB: number, passes: number) => Promise<Uint8Array>;

export interface KdfParams {
	memoryKiB: number;
	passes: number;
}

/** What a new keychain is made with. */
export const KDF_DEFAULT: KdfParams = { memoryKiB: 64 * 1024, passes: 3 };
/** What a stored header may say (internal/sshclient/keychainkdf checks the same). */
export const KDF_BOUNDS = { memoryKiB: { min: 19 * 1024, max: 128 * 1024 }, passes: { min: 2, max: 6 } } as const;

export const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
export const FORMAT_VERSION = 1;

/** A passphrase's length in characters. */
export const PASSPHRASE = { min: 10, max: 1024 } as const;

/** One AES-GCM ciphertext and its IV. */
export interface Sealed {
	iv: Uint8Array;
	ct: Uint8Array;
}

/** What opens a keychain: the format, the KDF's parameters and salt, and the wrapped DEK. Nothing in it is secret. */
export interface Header {
	format: typeof FORMAT_VERSION;
	kdf: KdfParams;
	salt: Uint8Array;
	dek: Sealed;
}

const AES = "AES-GCM";
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** A copy on its own ArrayBuffer: what WebCrypto's types want, and never a view into someone else's memory. */
function own(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
	return new Uint8Array(bytes);
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
	return crypto.getRandomValues(new Uint8Array(length));
}

function inRange(value: unknown, range: { min: number; max: number }): value is number {
	return typeof value === "number" && Number.isInteger(value) && value >= range.min && value <= range.max;
}

/** True for parameters inside the bounds. */
export function validParams(raw: unknown): raw is KdfParams {
	if (!raw || typeof raw !== "object") return false;
	const { memoryKiB, passes } = raw as Record<string, unknown>;
	return inRange(memoryKiB, KDF_BOUNDS.memoryKiB) && inRange(passes, KDF_BOUNDS.passes);
}

function bytesOf(raw: unknown, min: number, max: number): Uint8Array | null {
	return raw instanceof Uint8Array && raw.length >= min && raw.length <= max ? own(raw) : null;
}

/** A stored ciphertext → a valid one (a 12-byte IV, a ciphertext no longer than any record may be), or null. */
export function sanitizeSealed(raw: unknown, maxBytes: number = LIMITS.answer + TAG_BYTES): Sealed | null {
	if (!raw || typeof raw !== "object") return null;
	const { iv, ct } = raw as Record<string, unknown>;
	const checkedIv = bytesOf(iv, IV_BYTES, IV_BYTES);
	const checkedCt = bytesOf(ct, TAG_BYTES, maxBytes);
	return checkedIv && checkedCt ? { iv: checkedIv, ct: checkedCt } : null;
}

/** A stored header → a valid one, or null: anything unexpected, or parameters out of bounds, is not a header. */
export function sanitizeHeader(raw: unknown): Header | null {
	if (!raw || typeof raw !== "object") return null;
	const { format, kdf, salt, dek } = raw as Record<string, unknown>;
	if (format !== FORMAT_VERSION || !validParams(kdf)) return null;
	const checkedSalt = bytesOf(salt, SALT_BYTES, SALT_BYTES);
	const wrapped = sanitizeSealed(dek, KEY_BYTES + TAG_BYTES);
	if (!checkedSalt || wrapped?.ct.length !== KEY_BYTES + TAG_BYTES) return null;
	return { format: FORMAT_VERSION, kdf: { memoryKiB: kdf.memoryKiB, passes: kdf.passes }, salt: checkedSalt, dek: wrapped };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
	return a.length === b.length && a.every((byte, at) => byte === b[at]);
}

/**
 * True when two headers are the same keychain's: byte for byte. The salt and the wrapped DEK are random for every
 * keychain made, so a keychain deleted and made again, or a header swapped for another, never equals the old one.
 */
export function sameHeader(a: Header, b: Header): boolean {
	return a.format === b.format && a.kdf.memoryKiB === b.kdf.memoryKiB && a.kdf.passes === b.kdf.passes && sameBytes(a.salt, b.salt) && sameBytes(a.dek.iv, b.dek.iv) && sameBytes(a.dek.ct, b.dek.ct);
}

/** What a passphrase lacks, as a sentence; null when it will do. */
export function passphraseProblem(passphrase: string): string | null {
	if (passphrase.length < PASSPHRASE.min) return `A passphrase is at least ${PASSPHRASE.min} characters.`;
	if (passphrase.length > PASSPHRASE.max) return `A passphrase is at most ${PASSPHRASE.max} characters.`;
	return null;
}

export function base64(bytes: Uint8Array): string {
	let text = "";
	for (const byte of bytes) text += String.fromCodePoint(byte);
	return btoa(text);
}

/** Base64 → bytes, or null for anything that is not base64. */
export function fromBase64(text: unknown): Uint8Array | null {
	if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return null;
	try {
		return Uint8Array.from(atob(text), character => character.codePointAt(0) ?? 0);
	} catch {
		return null;
	}
}

/** The additional data of the wrapped DEK: the scope, and every parameter that went into the key wrapping it. */
function dekAad(scope: string, kdf: KdfParams, salt: Uint8Array): Uint8Array<ArrayBuffer> {
	return encoder.encode(`v1|${scope}|dek|${kdf.memoryKiB}|${kdf.passes}|${base64(salt)}`);
}

/** The additional data of a record: whose keychain, which kind of record, which one. */
export function recordAad(scope: string, kind: string, id: string): Uint8Array<ArrayBuffer> {
	return encoder.encode(`v1|${scope}|${kind}|${id}`);
}

const WRONG = "That passphrase does not open this keychain.";

/** The key-encryption key from the passphrase; its raw bytes are overwritten once WebCrypto holds them. */
async function passphraseKey(kdf: Kdf, passphrase: string, params: KdfParams, salt: Uint8Array): Promise<CryptoKey> {
	if (!validParams(params) || salt.length !== SALT_BYTES) throw new KeychainError("refused", "This keychain's stored settings are not ones this page accepts.");
	if (!passphrase || passphrase.length > PASSPHRASE.max) throw new KeychainError("locked", WRONG);
	const derived = await kdf(passphrase, own(salt), params.memoryKiB, params.passes);
	try {
		if (!(derived instanceof Uint8Array) || derived.length !== KEY_BYTES) throw new KeychainError("refused", "The keychain's key could not be derived.");
		return await crypto.subtle.importKey("raw", own(derived), AES, false, ["wrapKey", "unwrapKey"]);
	} finally {
		if (derived instanceof Uint8Array) derived.fill(0);
	}
}

/** A new keychain's header, and its DEK (not extractable), opened by `passphrase`. */
export async function newHeader(kdf: Kdf, passphrase: string, scope: string, params: KdfParams = KDF_DEFAULT): Promise<{ header: Header; dek: CryptoKey }> {
	const salt = randomBytes(SALT_BYTES);
	const kek = await passphraseKey(kdf, passphrase, params, salt);
	const fresh = await crypto.subtle.generateKey({ name: AES, length: 256 }, true, ["encrypt", "decrypt"]);
	const iv = randomBytes(IV_BYTES);
	const additionalData = dekAad(scope, params, salt);
	const ct = new Uint8Array(await crypto.subtle.wrapKey("raw", fresh, kek, { name: AES, iv, additionalData }));
	const header: Header = { format: FORMAT_VERSION, kdf: { ...params }, salt, dek: { iv, ct } };
	// The extractable one is dropped here; what is kept is the same key, unwrapped as not extractable.
	return { header, dek: await unwrapDek(kek, scope, header) };
}

async function unwrapDek(kek: CryptoKey, scope: string, header: Header): Promise<CryptoKey> {
	try {
		return await crypto.subtle.unwrapKey("raw", own(header.dek.ct), kek, { name: AES, iv: own(header.dek.iv), additionalData: dekAad(scope, header.kdf, header.salt) }, { name: AES, length: 256 }, false, ["encrypt", "decrypt"]);
	} catch {
		// A wrong passphrase, or a header that was changed: AES-GCM cannot tell them apart, and neither can the page.
		throw new KeychainError("locked", WRONG);
	}
}

/** The DEK of a keychain, opened with `passphrase`; a KeychainError "locked" when it does not open it. */
export async function openHeader(kdf: Kdf, passphrase: string, scope: string, header: Header): Promise<CryptoKey> {
	return unwrapDek(await passphraseKey(kdf, passphrase, header.kdf, header.salt), scope, header);
}

/** Encrypts a value as JSON. */
export async function seal(dek: CryptoKey, aad: Uint8Array<ArrayBuffer>, value: unknown): Promise<Sealed> {
	const iv = randomBytes(IV_BYTES);
	const ct = new Uint8Array(await crypto.subtle.encrypt({ name: AES, iv, additionalData: aad }, dek, encoder.encode(JSON.stringify(value))));
	return { iv, ct };
}

/** Decrypts a record; a KeychainError "refused" when it does not decrypt (changed, moved, or another key's). */
export async function unseal(dek: CryptoKey, aad: Uint8Array<ArrayBuffer>, sealed: Sealed): Promise<unknown> {
	let plain: ArrayBuffer;
	try {
		plain = await crypto.subtle.decrypt({ name: AES, iv: own(sealed.iv), additionalData: aad }, dek, own(sealed.ct));
	} catch {
		throw new KeychainError("refused", "Part of your keychain could not be decrypted: it was changed outside this page.");
	}
	try {
		return JSON.parse(decoder.decode(plain)) as unknown;
	} catch {
		throw new KeychainError("refused", "Part of your keychain could not be read.");
	}
}
