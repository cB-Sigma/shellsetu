/** What a keychain operation can fail with, whichever driver keeps the keychain (driver.ts). */
export type KeychainFailure =
	/** Vault could not be reached from this browser. */
	| "unreachable"
	/** Vault said no (the login, the policy); or a browser keychain's stored data could not be read. */
	| "refused"
	/** A check-and-set write found that someone else had written first. */
	| "conflict"
	/** The identity asked for is not in the keychain. */
	| "missing"
	/** The identity is there, the key it logs in with is not. */
	| "key_missing"
	/** What is to be saved is not something the keychain keeps, or the keychain is full. */
	| "invalid"
	/** The person has to sign in first. */
	| "sign_in"
	/** A browser keychain is locked, or the passphrase given does not open it. */
	| "locked";

/** Something a keychain operation could not do; `message` is a sentence for the person. */
export class KeychainError extends Error {
	constructor(
		readonly reason: KeychainFailure,
		message: string,
	) {
		super(message);
	}
}
