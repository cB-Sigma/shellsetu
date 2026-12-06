import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import { ADA, FakeVault, FAKE_SETTINGS } from "../keychain/fakeVault";
import type { KeychainEnv } from "../keychain/keychain";
import { forgetConnection, forgetConnections, loadConnections, rememberConnection, savedConnections, savedFor, saveConnection, type SavedConnection } from "../lib/connections";
import { chosenPortFor, choosePort, loadPorts, storePorts } from "../lib/ports";
import { CONNECTIONS_DOCUMENT, connectionsSettled, documentFrom, FORGOTTEN_FOR, FUTURE_ALLOWANCE, loadForgotten, mergeDocuments, RETRY_MS, sanitizeForgotten, startConnectionsSync } from "./connectionsSync";

const OWNER = "ada@example.test";
const DEV: Target = { id: "srv-1", name: "dev", host: "10.0.0.1" };
const WEB: Target = { id: "srv-2", name: "web", host: "10.0.0.2" };

function memoryStorage() {
	const items = new Map<string, string>();
	return {
		items,
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => {
			items.set(key, value);
		},
		removeItem: (key: string) => {
			items.delete(key);
		},
	};
}

const entry = (id: string, user: string, at: number, more: Partial<SavedConnection> = {}): SavedConnection => ({ id, name: id, user, at, ...more });

let vault: FakeVault;
let storage: ReturnType<typeof memoryStorage>;
const env = (): KeychainEnv => ({ settings: FAKE_SETTINGS, fetcher: vault.fetcher, token: async () => "ada-jwt" });

/** What Vault holds for Ada. */
function stored() {
	return vault.folder(ADA)[CONNECTIONS_DOCUMENT] as { v: number; connections: SavedConnection[]; ports: { id: string; port: number; at: number }[] } | undefined;
}

/** Starts keeping the list in Vault, as the page does when the keychain turns out to be Vault's, and waits for it. */
async function withKeychain(): Promise<void> {
	startConnectionsSync(OWNER, true, env);
	await connectionsSettled();
}

beforeEach(() => {
	vault = new FakeVault();
	storage = memoryStorage();
	vi.stubGlobal("localStorage", storage);
	authStore.patch({ status: "signed_in", user: OWNER });
});

afterEach(() => {
	startConnectionsSync(null, false);
	vi.useRealTimers();
	vi.unstubAllGlobals();
	authStore.patch({ status: "off", user: "" });
});

describe("the merge", () => {
	it("keeps the newest entry of a server and user name, and of a server's port, this browser's on a tie", () => {
		const remote = { connections: [entry("srv-1", "root", 5, { login: "key" }), entry("srv-2", "root", 1)], ports: [{ id: "srv-1", port: 2222, at: 5 }], forgotten: [] };
		const local = { connections: [entry("srv-1", "root", 3, { login: "password" }), entry("srv-2", "root", 1, { login: "password" })], ports: [{ id: "srv-1", port: 2201, at: 9 }], forgotten: [] };
		const merged = mergeDocuments(remote, local, [], 20);
		expect(merged.connections).toEqual([entry("srv-1", "root", 5, { login: "key" }), entry("srv-2", "root", 1, { login: "password" })]);
		expect(merged.ports).toEqual([{ id: "srv-1", port: 2201, at: 9 }]);
	});

	it("leaves out what was forgotten after it was saved, not what was saved after", () => {
		const remote = { connections: [entry("srv-1", "root", 5), entry("srv-1", "deploy", 5), entry("srv-2", "root", 20)], ports: [{ id: "srv-1", port: 2222, at: 5 }], forgotten: [] };
		const none = { connections: [], ports: [], forgotten: [] };
		const one = mergeDocuments(
			remote,
			none,
			[
				{ kind: "connection", id: "srv-1", user: "root", at: 10 },
				{ kind: "port", id: "srv-1", at: 10 },
			],
			20,
		);
		expect(one.connections.map(e => `${e.id} ${e.user}`)).toEqual(["srv-2 root", "srv-1 deploy"]);
		expect(one.ports).toEqual([]);
		const all = mergeDocuments(remote, none, [{ kind: "all", at: 10 }], 20);
		expect(all.connections.map(e => `${e.id} ${e.user}`)).toEqual(["srv-2 root"]);
		// What was forgotten is kept with the list, so that it holds on another device too; not for ever, and not twice.
		expect(one.forgotten).toEqual([
			{ kind: "connection", id: "srv-1", user: "root", at: 10 },
			{ kind: "port", id: "srv-1", at: 10 },
		]);
		const later = mergeDocuments(one, none, [{ kind: "port", id: "srv-1", at: 15 }], 20);
		expect(later.forgotten).toEqual([
			{ kind: "connection", id: "srv-1", user: "root", at: 10 },
			{ kind: "port", id: "srv-1", at: 15 },
		]);
		expect(mergeDocuments(one, none, [], 10 + FORGOTTEN_FOR + 1).forgotten).toEqual([]);
		// An older entry another device still holds does not come back.
		const resurrected = mergeDocuments(one, { connections: [entry("srv-1", "root", 7)], ports: [{ id: "srv-1", port: 2201, at: 8 }], forgotten: [] }, [], 20);
		expect(resurrected.connections.map(e => `${e.id} ${e.user}`)).toEqual(["srv-2 root", "srv-1 deploy"]);
		expect(resurrected.ports).toEqual([]);
	});

	it("takes a record of a device whose clock runs ahead as no later than a little after now", () => {
		const now = 1_000_000_000_000;
		const remote = documentFrom({ v: 1, connections: [], ports: [], forgotten: [{ kind: "all", at: now + 365 * 86_400_000 }] });
		const local = { connections: [entry("web-1", "alice", now)], ports: [{ id: "web-1", port: 2222, at: now }], forgotten: [] };
		const merged = mergeDocuments(remote, local, [], now);
		expect(merged.forgotten).toEqual([{ kind: "all", at: now + FUTURE_ALLOWANCE }]);
		// What is saved after that is kept, as it would be had the clock been right; nothing is forgotten for a year.
		const later = now + 2 * FUTURE_ALLOWANCE;
		const next = mergeDocuments(merged, { connections: [entry("web-1", "alice", later)], ports: [{ id: "web-1", port: 2222, at: later }], forgotten: [] }, [], later);
		expect(next.connections.map(e => e.user)).toEqual(["alice"]);
		expect(next.ports).toEqual([{ id: "web-1", port: 2222, at: later }]);
		expect(sanitizeForgotten([{ kind: "all", at: now + 1e12 }], now)).toEqual([{ kind: "all", at: now + FUTURE_ALLOWANCE }]);
	});

	it("reads only valid documents and records", () => {
		expect(documentFrom(null)).toEqual({ connections: [], ports: [], forgotten: [] });
		expect(documentFrom({ connections: [{ id: "srv-1", name: "dev", user: "root", at: 1, password: "hunter2" }], ports: [{ id: "srv-1", port: 0 }], forgotten: [{ kind: "all", at: 2, extra: 1 }] })).toEqual({
			connections: [entry("srv-1", "root", 1, { name: "dev" })],
			ports: [],
			forgotten: [{ kind: "all", at: 2 }],
		});
		expect(sanitizeForgotten([{ kind: "all", at: 1 }, { kind: "port", at: 1 }, { kind: "connection", id: "a", at: 1 }, { kind: "x", at: 1 }, null])).toEqual([{ kind: "all", at: 1 }]);
	});
});

describe("without a keychain", () => {
	it("keeps everything in this browser, as before, and never asks Vault", async () => {
		startConnectionsSync(OWNER, false, env);
		rememberConnection(DEV, "root", "password", 1);
		choosePort(DEV, 2222);
		forgetConnection(WEB, "root");
		await connectionsSettled();
		expect(loadConnections(OWNER)).toHaveLength(1);
		expect(chosenPortFor(DEV)).toBe(2222);
		expect(loadForgotten(OWNER)).toEqual([]);
		expect(vault.sent).toEqual([]);
	});
});

describe("with a Vault keychain", () => {
	it("moves this browser's saved connections and ports into Vault, and clears them here only once stored", async () => {
		saveConnection(OWNER, entry("srv-1", "root", 1, { name: "dev" }));
		storePorts(OWNER, [{ id: "srv-1", port: 2222, at: 1 }]);
		await withKeychain();
		expect(stored()).toEqual({ v: 1, connections: [entry("srv-1", "root", 1, { name: "dev" })], ports: [{ id: "srv-1", port: 2222, at: 1 }], forgotten: [] });
		expect(loadConnections(OWNER)).toEqual([]);
		expect(loadPorts(OWNER)).toEqual([]);
		// The page goes on showing them, from Vault.
		expect(savedFor(DEV).map(e => e.user)).toEqual(["root"]);
		expect(chosenPortFor(DEV)).toBe(2222);
		expect(vault.live.size).toBe(0);
	});

	it("merges with what Vault holds, the newest winning", async () => {
		vault.secrets.set(`shellsetu/${ADA}/${CONNECTIONS_DOCUMENT}`, { version: 1, data: { v: 1, connections: [entry("srv-1", "root", 5, { login: "key" })], ports: [{ id: "srv-1", port: 2201, at: 9 }] } });
		saveConnection(OWNER, entry("srv-1", "root", 3, { login: "password" }));
		saveConnection(OWNER, entry("srv-2", "deploy", 4));
		storePorts(OWNER, [{ id: "srv-1", port: 2222, at: 2 }]);
		await withKeychain();
		expect(stored()?.connections).toEqual([entry("srv-1", "root", 5, { login: "key" }), entry("srv-2", "deploy", 4)]);
		expect(stored()?.ports).toEqual([{ id: "srv-1", port: 2201, at: 9 }]);
	});

	it("follows a person to another browser: what one saved, the other shows", async () => {
		await withKeychain();
		rememberConnection(DEV, "deploy", "password", 7);
		choosePort(DEV, 2201);
		await connectionsSettled();
		// A second browser: nothing of its own.
		storage.items.clear();
		startConnectionsSync(null, false);
		expect(savedConnections()).toEqual([]);
		await withKeychain();
		expect(savedFor(DEV).map(e => `${e.user} ${e.login}`)).toEqual(["deploy password"]);
		expect(chosenPortFor(DEV)).toBe(2201);
	});

	it("forgets in Vault what is forgotten here, one entry, a port or everything", async () => {
		vault.secrets.set(`shellsetu/${ADA}/${CONNECTIONS_DOCUMENT}`, { version: 1, data: { v: 1, connections: [entry("srv-1", "root", 1), entry("srv-1", "deploy", 1)], ports: [{ id: "srv-1", port: 2201, at: 1 }] } });
		await withKeychain();
		forgetConnection(DEV, "root");
		choosePort(DEV, null);
		await connectionsSettled();
		expect(stored()?.connections.map(e => e.user)).toEqual(["deploy"]);
		expect(stored()?.ports).toEqual([]);
		expect(loadForgotten(OWNER)).toEqual([]);
		forgetConnections();
		await connectionsSettled();
		expect(stored()?.connections).toEqual([]);
		expect(savedConnections()).toEqual([]);
	});

	it("goes on from this browser while Vault cannot be reached, loses no change, and takes it there later", async () => {
		vi.useFakeTimers();
		vault.secrets.set(`shellsetu/${ADA}/${CONNECTIONS_DOCUMENT}`, { version: 1, data: { v: 1, connections: [entry("srv-2", "root", 1)], ports: [] } });
		vault.offline = true;
		saveConnection(OWNER, entry("srv-1", "root", 1, { name: "dev" }));
		await withKeychain();
		// What this browser holds is used meanwhile; nothing of it was cleared.
		expect(savedFor(DEV).map(e => e.user)).toEqual(["root"]);
		rememberConnection(DEV, "deploy", "password", 2);
		forgetConnection(WEB, "root");
		await connectionsSettled();
		expect(loadConnections(OWNER)).toHaveLength(2);
		expect(loadForgotten(OWNER)).toHaveLength(1);
		vault.offline = false;
		await vi.advanceTimersByTimeAsync(RETRY_MS);
		await connectionsSettled();
		expect(stored()?.connections.map(e => `${e.id} ${e.user}`)).toEqual(["srv-1 deploy", "srv-1 root"]);
		expect(loadConnections(OWNER)).toEqual([]);
		expect(loadForgotten(OWNER)).toEqual([]);
	});

	it("keeps a change made while a write was on its way, for the next one", async () => {
		await withKeychain();
		let once = true;
		vault.before = sent => {
			if (once && sent.method === "POST" && sent.path.includes(CONNECTIONS_DOCUMENT)) {
				once = false;
				saveConnection(OWNER, entry("srv-2", "late", 9));
			}
		};
		rememberConnection(DEV, "root", "password", 1);
		await connectionsSettled();
		expect(loadConnections(OWNER).map(e => e.user)).toEqual(["late"]);
		rememberConnection(DEV, "deploy", "password", 10);
		await connectionsSettled();
		expect(stored()?.connections.map(e => e.user).sort()).toEqual(["deploy", "late", "root"]);
	});

	it("leaves another person's list alone", async () => {
		saveConnection("bob@example.test", entry("srv-1", "bob", 1));
		await withKeychain();
		expect(loadConnections("bob@example.test")).toHaveLength(1);
		expect(stored()).toBeUndefined();
	});

	it("writes nothing when Vault holds it already", async () => {
		saveConnection(OWNER, entry("srv-1", "root", 1, { name: "dev" }));
		await withKeychain();
		const writes = () => vault.sent.filter(sent => sent.method === "POST" && sent.path.endsWith(`/${CONNECTIONS_DOCUMENT}`)).length;
		expect(writes()).toBe(1);
		await withKeychain();
		// Choosing the port a server already has, or leaving the field empty with none remembered, changes nothing.
		choosePort(DEV, null);
		await connectionsSettled();
		expect(writes()).toBe(1);
		expect(loadForgotten(OWNER)).toEqual([]);
	});

	it("keeps the list in this browser where Vault does not let the person keep it", async () => {
		vault.policy = false;
		await withKeychain();
		rememberConnection(DEV, "root", "password", 1);
		await connectionsSettled();
		expect(loadConnections(OWNER)).toHaveLength(1);
		expect(vault.sent.filter(sent => sent.path.includes(CONNECTIONS_DOCUMENT) && sent.path.startsWith("secret/"))).toEqual([]);
	});

	it("waits longer after each failure, and stops when there is nothing to take there", async () => {
		vi.useFakeTimers();
		vault.offline = true;
		let visits = 0;
		const counting = (): KeychainEnv => ({ ...env(), token: async () => (visits++, "ada-jwt") });
		saveConnection(OWNER, entry("srv-1", "root", 1, { name: "dev" }));
		startConnectionsSync(OWNER, true, counting);
		await connectionsSettled();
		expect(visits).toBe(1);
		await vi.advanceTimersByTimeAsync(RETRY_MS);
		expect(visits).toBe(2);
		await vi.advanceTimersByTimeAsync(RETRY_MS);
		expect(visits).toBe(2);
		await vi.advanceTimersByTimeAsync(RETRY_MS);
		expect(visits).toBe(3);
		vault.offline = false;
		await vi.advanceTimersByTimeAsync(4 * RETRY_MS);
		await connectionsSettled();
		// Two visits once Vault answers: whether the person may keep the document there, then the write.
		expect(visits).toBe(5);
		expect(loadConnections(OWNER)).toEqual([]);
		await vi.advanceTimersByTimeAsync(100 * RETRY_MS);
		expect(visits).toBe(5);
	});

	it("sends nobody's list to another person's keychain: a visit made as someone else writes nothing", async () => {
		await withKeychain();
		saveConnection(OWNER, entry("srv-1", "root", 1, { name: "dev" }));
		vault.before = sent => {
			if (sent.path === "auth/jwt/login") authStore.patch({ status: "signed_in", user: "grace@example.test" });
		};
		rememberConnection(DEV, "deploy", "password", 2);
		await connectionsSettled();
		vault.before = () => undefined;
		expect(stored()).toBeUndefined();
		expect(loadConnections(OWNER)).toHaveLength(2);
	});
});
