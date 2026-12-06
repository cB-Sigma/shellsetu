/**
 * The Vault (or OpenBao) driver: the person's own folder in a KV version 2 engine, reached from the browser with a
 * login per operation (keychain.ts, vault.ts, unchanged). It does not lock: nothing that opens it stays in the tab.
 */
import type { DriverCapabilities, KeychainDriver } from "../driver";
import { addIdentity, addKey, fetchCredential, open, probe, remove, removeOrphans, rename, type KeychainEnv } from "../keychain";

export const VAULT_CAPABILITIES: DriverCapabilities = { lock: false, passkey: false, backup: false, hostsDocument: true, syncsDevices: true, operatorReadable: true };

/** `env` is asked at each operation (inside it, so a throw is a rejection): it throws a KeychainError where the service has no keychain (any more). */
export function vaultDriver(env: () => KeychainEnv): KeychainDriver {
	return {
		id: "vault",
		capabilities: VAULT_CAPABILITIES,
		async probe() {
			try {
				const answer = await probe(env());
				return answer.available ? { status: "unlocked", index: answer.index } : { status: "absent" };
			} catch {
				return { status: "absent" };
			}
		},
		list: async () => open(env()),
		get: async identityId => fetchCredential(env(), identityId),
		putKey: async key => addKey(env(), key),
		putIdentity: async identity => addIdentity(env(), identity),
		rename: async (kind, id, label) => rename(env(), kind, id, label),
		remove: async (kind, id) => remove(env(), kind, id),
		removeOrphans: async orphans => removeOrphans(env(), orphans),
		lock() {
			// Nothing to drop: every operation logged in for itself and revoked its token.
		},
	};
}
