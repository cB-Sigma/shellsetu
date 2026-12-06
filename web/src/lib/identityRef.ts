/**
 * How the browser remembers that a connection logs in with an identity of the person's keychain: the identity's ID
 * and its label when it was saved, and nothing else. The identity itself (its user name, its password or key) is in
 * Vault and is fetched when the connection is made.
 */
export interface IdentityRef {
	id: string;
	/** The identity's label when the reference was saved; what is shown where the keychain cannot be asked. */
	label: string;
}

/** What an ID of the keychain looks like (keychain/model.ts makes them). */
export const KEYCHAIN_ID = /^[a-z0-9]{20}$/;
export const MAX_LABEL = 64;

/** True for text that can be shown as a label: not empty, not too long, no control characters. */
export function isLabel(value: unknown): value is string {
	if (typeof value !== "string" || value.length === 0 || value.length > MAX_LABEL || value !== value.trim()) return false;
	// eslint-disable-next-line no-control-regex
	return !/[\u0000-\u001f\u007f]/.test(value);
}

/** A stored value as a reference with only the known fields, or null. */
export function sanitizeIdentityRef(raw: unknown): IdentityRef | null {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
	const { id, label } = raw as Record<string, unknown>;
	if (typeof id !== "string" || !KEYCHAIN_ID.test(id) || !isLabel(label)) return null;
	return { id, label };
}
