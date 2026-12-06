/**
 * Known hosts, kept in localStorage by host name and port (lib/address.ts, knownHostsKey: the name on port 22, as
 * before ports existed, and "[name]:port" on any other, as OpenSSH writes it). Host keys are public, so this is not
 * secret; it is what lets the page notice a changed key.
 */
import type { HostKeyInfo } from "./api";

export interface KnownHost {
	type: string;
	fingerprint: string;
	publicKey: string;
	/** Set when the host presented a certificate: the CA is what is trusted, so a re-issued host certificate still matches. */
	caFingerprint?: string;
	/** Epoch milliseconds. */
	addedAt: number;
}

export type HostKeyVerdict = { status: "trusted" } | { status: "new" } | { status: "changed"; known: KnownHost };

type StorageLike = Pick<Storage, "getItem" | "setItem">;

const KEY = "shellsetu.knownHosts.v1";

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

export class KnownHosts {
	private readonly storage: StorageLike | null;
	constructor(storage: StorageLike | null = safeStorage()) {
		this.storage = storage;
	}

	private read(): Record<string, KnownHost> {
		try {
			const parsed: unknown = JSON.parse(this.storage?.getItem(KEY) ?? "{}");
			return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, KnownHost>) : {};
		} catch {
			return {};
		}
	}

	get(host: string): KnownHost | undefined {
		const all = this.read();
		return Object.hasOwn(all, host) ? all[host] : undefined;
	}

	/**
	 * Compares what the server presented with what is remembered under `host`, or, when nothing is, under `legacy`
	 * (where it may have been kept before ports existed). A key that matches what is kept there is trusted and moved
	 * to `host`; the old entry goes unless `keepLegacy` (a listed server is called so). One that does not match is a
	 * changed key only when `legacy.thisServer`; otherwise it says nothing about this server, which is new.
	 */
	check(host: string, info: HostKeyInfo, legacy?: { name: string; thisServer: boolean }, keepLegacy = false): HostKeyVerdict {
		const known = this.get(host);
		if (known) return matches(known, info) ? { status: "trusted" } : { status: "changed", known };
		const old = legacy ? this.get(legacy.name) : undefined;
		if (!legacy || !old) return { status: "new" };
		if (!matches(old, info)) return legacy.thisServer ? { status: "changed", known: old } : { status: "new" };
		this.trust(host, info);
		if (legacy.thisServer || !keepLegacy) this.forget(legacy.name);
		return { status: "trusted" };
	}

	trust(host: string, info: HostKeyInfo, now = Date.now()): void {
		const all = this.read();
		all[host] = {
			type: info.type,
			fingerprint: info.fingerprint,
			publicKey: info.publicKey,
			...(info.isCertificate && info.caFingerprint ? { caFingerprint: info.caFingerprint } : {}),
			addedAt: now,
		};
		this.write(all);
	}

	forget(host: string): void {
		const all = this.read();
		delete all[host];
		this.write(all);
	}

	private write(all: Record<string, KnownHost>): void {
		try {
			this.storage?.setItem(KEY, JSON.stringify(all));
		} catch {
			// Storage full or blocked: the key is simply asked about again next time.
		}
	}
}

function matches(known: KnownHost, info: HostKeyInfo): boolean {
	if (known.caFingerprint && info.isCertificate && info.caFingerprint) return known.caFingerprint === info.caFingerprint;
	// A host that used a certificate and now shows a bare key (or the reverse) counts as changed.
	if (Boolean(known.caFingerprint) !== info.isCertificate) return false;
	return known.fingerprint === info.fingerprint;
}

export const knownHosts = new KnownHosts();
