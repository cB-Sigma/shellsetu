/**
 * A browser keychain's backup file (.shellsetu-keychain): JSON with the header (KDF parameters, salt, the DEK wrapped
 * by the passphrase) and every record as stored, all of it ciphertext. It opens with the passphrase the keychain had
 * when it was exported. A file is anybody's: everything in it is checked as strictly as what IndexedDB holds, and its
 * size, its number of records and its KDF parameters are bounded before anything is derived or decrypted.
 */
import { KEYCHAIN_ID } from "../../../lib/identityRef";
import { LIMITS } from "../../model";
import { base64, fromBase64, sanitizeHeader, sanitizeSealed, type Header, type Sealed } from "./crypto";

export const BACKUP_FORMAT = "shellsetu-keychain";
export const BACKUP_EXTENSION = ".shellsetu-keychain";
/** The largest file read at all: every key with a certificate at the size limit, in base64, and room to spare. */
export const MAX_BACKUP_BYTES = 8 * 1024 * 1024;
const MAX_RECORDS = LIMITS.keys + LIMITS.identities + 1;

export const INDEX_RECORD = "index";
const RECORD_NAME = new RegExp(`^(index|(keys|identities)/${KEYCHAIN_ID.source.slice(1, -1)})$`);
const SCOPE = /^(local|[0-9a-f]{64})$/;

export interface Backup {
	/** The scope the records were encrypted under (their additional data names it). */
	scope: string;
	header: Header;
	records: Map<string, Sealed>;
}

export class BackupError extends Error {}

function sealedText(sealed: Sealed): { iv: string; ct: string } {
	return { iv: base64(sealed.iv), ct: base64(sealed.ct) };
}

function sealedFrom(raw: unknown): unknown {
	if (!raw || typeof raw !== "object") return null;
	const { iv, ct } = raw as Record<string, unknown>;
	return { iv: fromBase64(iv), ct: fromBase64(ct) };
}

/** The file's text for a keychain. */
export function backupText(backup: Backup, exported: Date = new Date()): string {
	const { header, scope, records } = backup;
	return JSON.stringify({
		format: BACKUP_FORMAT,
		version: 1,
		exported: exported.toISOString(),
		scope,
		header: { format: header.format, kdf: header.kdf, salt: base64(header.salt), dek: sealedText(header.dek) },
		records: Object.fromEntries([...records].map(([name, sealed]) => [name, sealedText(sealed)])),
	});
}

function parsed(text: string): Record<string, unknown> {
	if (text.length > MAX_BACKUP_BYTES) throw new BackupError("This file is too large to be a keychain backup.");
	let value: unknown;
	try {
		value = JSON.parse(text);
	} catch {
		throw new BackupError("This file is not a keychain backup.");
	}
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new BackupError("This file is not a keychain backup.");
	return value as Record<string, unknown>;
}

function headerFrom(raw: unknown): Header {
	const fields = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
	const header = sanitizeHeader({ format: fields.format, kdf: fields.kdf, salt: fromBase64(fields.salt), dek: sealedFrom(fields.dek) });
	if (!header) throw new BackupError("This backup's settings are damaged or not ones this page accepts.");
	return header;
}

function recordsFrom(raw: unknown): Map<string, Sealed> {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new BackupError("This backup holds no keychain.");
	const entries = Object.entries(raw as Record<string, unknown>);
	if (entries.length > MAX_RECORDS) throw new BackupError("This backup holds more than a keychain can.");
	const records = new Map<string, Sealed>();
	for (const [name, value] of entries) {
		const sealed = RECORD_NAME.test(name) ? sanitizeSealed(sealedFrom(value)) : null;
		if (!sealed) throw new BackupError("This backup is damaged.");
		records.set(name, sealed);
	}
	if (!records.has(INDEX_RECORD)) throw new BackupError("This backup holds no keychain.");
	return records;
}

/** Reads a backup file's text; a BackupError (with a sentence for the person) for anything that is not a valid one. */
export function parseBackup(text: string): Backup {
	const fields = parsed(text);
	if (fields.format !== BACKUP_FORMAT || fields.version !== 1) throw new BackupError("This file is not a keychain backup of this page.");
	if (typeof fields.scope !== "string" || !SCOPE.test(fields.scope)) throw new BackupError("This backup is damaged.");
	return { scope: fields.scope, header: headerFrom(fields.header), records: recordsFrom(fields.records) };
}
