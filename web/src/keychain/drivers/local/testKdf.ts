/**
 * For tests only (nothing of the app imports this): a fast stand-in for Argon2id with the same shape and bounds, so
 * the unit tests run the browser keychain's real WebCrypto without the WebAssembly. Argon2id itself is tested in Go
 * (internal/sshclient/keychainkdf) and in the end-to-end suite. It counts its calls and the parameters it was given.
 */
import { KDF_BOUNDS, type Kdf } from "./crypto";

export const kdfCalls: { memoryKiB: number; passes: number }[] = [];

export const testKdf: Kdf = async (passphrase, salt, memoryKiB, passes) => {
	if (!passphrase || salt.length !== 16 || memoryKiB < KDF_BOUNDS.memoryKiB.min || memoryKiB > KDF_BOUNDS.memoryKiB.max || passes < KDF_BOUNDS.passes.min || passes > KDF_BOUNDS.passes.max) throw new Error("out of bounds");
	kdfCalls.push({ memoryKiB, passes });
	const input = new TextEncoder().encode(`${passphrase}|${memoryKiB}|${passes}|`);
	const joined = new Uint8Array(input.length + salt.length);
	joined.set(input);
	joined.set(salt, input.length);
	return new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
};
