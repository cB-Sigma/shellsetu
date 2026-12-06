import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import type { CertificateSettings } from "../config";
import type { SessionState } from "../ssh/base";
import { FilesSession } from "../ssh/filesSession";
import { clearIdentity, clearOwnKey } from "../ssh/identity";
import { importKey } from "../ssh/login";
import { createMockWebSSH, demoIdentityFiles, MOCK_PASSWORD, mockControl } from "../ssh/mock";
import {
	connectionsFor,
	forgetConnection,
	forgetConnections,
	loadConnections,
	loginOf,
	MAX_CONNECTIONS,
	MAX_PER_SERVER,
	ownerOf,
	preferredConnection,
	preferredFrom,
	rememberConnection,
	removeConnection,
	removeConnections,
	sanitizeConnections,
	saveConnection,
	savedConnections,
	savedFor,
	serversUsing,
	storageKey,
	type SavedConnection,
} from "./connections";

// Whether the service signs certificates is a setting the server answers at load; here each test says which it is.
const deployment = vi.hoisted(() => ({ certificates: null as CertificateSettings | null }));
vi.mock("../auth/signIn", async original => ({ ...(await original<typeof import("../auth/signIn")>()), certificatesFrom: () => deployment.certificates }));
const VAULT: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "ssh", signPath: "ssh/sign/role", principals: "" };

/** localStorage as far as the page uses it. */
function memoryStorage(initial: Record<string, string> = {}) {
	const items = new Map(Object.entries(initial));
	return {
		items,
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => void items.set(key, value),
		removeItem: (key: string) => void items.delete(key),
	};
}

/** A storage that refuses everything, as a browser with storage blocked does. */
const blocked = {
	getItem(): string | null {
		throw new Error("blocked");
	},
	setItem(): void {
		throw new Error("blocked");
	},
	removeItem(): void {
		throw new Error("blocked");
	},
};

const entry = (id: string, user: string, at: number, login?: SavedConnection["login"]): SavedConnection => (login ? { id, name: id, user, login, at } : { id, name: id, user, at });

describe("sanitizeConnections", () => {
	it("keeps valid entries, the most recently used first", () => {
		const raw = [entry("a", "root", 10), entry("b", "deploy", 30, "password"), entry("a", "deploy", 20, "key")];
		expect(sanitizeConnections(raw)).toEqual([entry("b", "deploy", 30, "password"), entry("a", "deploy", 20, "key"), entry("a", "root", 10)]);
	});

	it("is empty for garbage", () => {
		for (const raw of [null, undefined, 1, "x", {}, { connections: [] }, [null, 7, "x", [], {}]]) expect(sanitizeConnections(raw)).toEqual([]);
	});

	it("leaves out entries of the wrong shape and keeps the rest", () => {
		const good = entry("a", "root", 5);
		const bad = [
			{ ...good, id: "" },
			{ ...good, id: 7 },
			{ ...good, id: "x".repeat(256) },
			{ ...good, name: "" },
			{ ...good, name: null },
			{ ...good, user: "bad user" },
			{ ...good, user: "" },
			{ ...good, user: ["root"] },
			{ ...good, at: "yesterday" },
			{ ...good, at: Number.NaN },
			{ ...good, at: -1 },
			{ id: "a", user: "root" },
		];
		expect(sanitizeConnections([...bad, good])).toEqual([good]);
	});

	it("keeps only the known fields: nothing else that was put there comes back or is written again", () => {
		const raw = [{ ...entry("a", "root", 5, "password"), password: "hunter2", passphrase: "p", key: "-----BEGIN OPENSSH PRIVATE KEY-----", token: "eyJ", answers: ["123456"] }];
		expect(sanitizeConnections(raw)).toEqual([entry("a", "root", 5, "password")]);
		const storage = memoryStorage({ [storageKey("")]: JSON.stringify(raw) });
		saveConnection("", entry("b", "root", 6), storage);
		expect(JSON.parse(storage.items.get(storageKey(""))!)).toEqual([entry("b", "root", 6), entry("a", "root", 5, "password")]);
		expect(storage.items.get(storageKey(""))).not.toMatch(/hunter2|PRIVATE KEY|eyJ|123456|passphrase|answers/);
	});

	it("reads a login it does not know as the default one", () => {
		expect(sanitizeConnections([{ ...entry("a", "root", 5), login: "telnet" }])).toEqual([entry("a", "root", 5)]);
	});

	it("keeps one entry per server and user: the newest", () => {
		expect(sanitizeConnections([entry("a", "root", 1, "password"), entry("a", "root", 9), entry("a", "root", 4, "key")])).toEqual([entry("a", "root", 9)]);
	});

	it("keeps the most recently used few per server", () => {
		const raw = Array.from({ length: MAX_PER_SERVER + 3 }, (_, index) => entry("a", `user${index}`, index));
		const kept = sanitizeConnections(raw);
		expect(kept).toHaveLength(MAX_PER_SERVER);
		expect(kept[0].user).toBe(`user${MAX_PER_SERVER + 2}`);
		expect(kept.at(-1)?.user).toBe("user3");
	});

	it("stops at the limit, dropping the oldest", () => {
		const raw = Array.from({ length: MAX_CONNECTIONS + 20 }, (_, index) => entry(`host${index}`, "root", index));
		const kept = sanitizeConnections(raw);
		expect(kept).toHaveLength(MAX_CONNECTIONS);
		expect(kept[0].id).toBe(`host${MAX_CONNECTIONS + 19}`);
		expect(kept.at(-1)?.id).toBe("host20");
	});
});

describe("the stored list", () => {
	it("saving puts a connection first and replaces the one of the same server and user", () => {
		const storage = memoryStorage();
		saveConnection("", entry("a", "root", 1), storage);
		saveConnection("", entry("a", "deploy", 2, "password"), storage);
		saveConnection("", entry("b", "root", 3), storage);
		saveConnection("", entry("a", "root", 4, "password"), storage);
		expect(loadConnections("", storage)).toEqual([entry("a", "root", 4, "password"), entry("b", "root", 3), entry("a", "deploy", 2, "password")]);
	});

	it("a sixth user on a server pushes out the one used longest ago; the total is capped the same way", () => {
		const storage = memoryStorage();
		for (let index = 0; index <= MAX_PER_SERVER; index++) saveConnection("", entry("a", `user${index}`, index), storage);
		expect(loadConnections("", storage).map(saved => saved.user)).toEqual(["user5", "user4", "user3", "user2", "user1"]);
		for (let index = 0; index < MAX_CONNECTIONS; index++) saveConnection("", entry(`host${index}`, "root", 100 + index), storage);
		const all = loadConnections("", storage);
		expect(all).toHaveLength(MAX_CONNECTIONS);
		expect(all.some(saved => saved.id === "a")).toBe(false);
	});

	it("does not save an entry of the wrong shape", () => {
		const storage = memoryStorage();
		saveConnection("", entry("a", "bad user", 1), storage);
		saveConnection("", { ...entry("a", "root", 1), at: Number.NaN }, storage);
		expect(storage.items.size).toBe(0);
	});

	it("forgets one user on one server, or everything", () => {
		const storage = memoryStorage();
		saveConnection("", entry("a", "root", 1), storage);
		saveConnection("", entry("a", "deploy", 2), storage);
		saveConnection("", entry("b", "root", 3), storage);
		removeConnection("", "a", "root", storage);
		expect(loadConnections("", storage)).toEqual([entry("b", "root", 3), entry("a", "deploy", 2)]);
		removeConnections("", storage);
		expect(loadConnections("", storage)).toEqual([]);
		expect(storage.items.size).toBe(0);
	});

	it("keeps each person's list apart, and apart from the list without sign-in", () => {
		const storage = memoryStorage();
		saveConnection("", entry("a", "root", 1), storage);
		saveConnection("ada@example.test", entry("a", "ada", 2, "password"), storage);
		saveConnection("bob@example.test", entry("a", "bob", 3), storage);
		expect(loadConnections("", storage)).toEqual([entry("a", "root", 1)]);
		expect(loadConnections("ada@example.test", storage)).toEqual([entry("a", "ada", 2, "password")]);
		expect(loadConnections("bob@example.test", storage)).toEqual([entry("a", "bob", 3)]);
		removeConnections("ada@example.test", storage);
		expect(loadConnections("ada@example.test", storage)).toEqual([]);
		expect(loadConnections("bob@example.test", storage)).toEqual([entry("a", "bob", 3)]);
		expect([...storage.items.keys()].sort()).toEqual(["shellsetu.connections.v1", "shellsetu.connections.v1:bob@example.test"]);
	});

	it("works with garbage in storage: read as nothing, and replaced by the next save", () => {
		for (const garbage of ["", "{", "null", "7", '"x"', '{"a":1}', "[[[", '[{"id":7}]']) {
			const storage = memoryStorage({ [storageKey("")]: garbage });
			expect(loadConnections("", storage)).toEqual([]);
			saveConnection("", entry("a", "root", 1), storage);
			expect(loadConnections("", storage)).toEqual([entry("a", "root", 1)]);
		}
	});

	it("works without storage: nothing is remembered and nothing throws", () => {
		for (const storage of [null, blocked]) {
			expect(loadConnections("", storage)).toEqual([]);
			expect(() => saveConnection("", entry("a", "root", 1), storage)).not.toThrow();
			expect(() => removeConnection("", "a", "root", storage)).not.toThrow();
			expect(() => removeConnections("", storage)).not.toThrow();
		}
	});
});

describe("whose list is used", () => {
	it("one shared list without sign-in, the signed-in person's with it, none while nobody is signed in", () => {
		expect(ownerOf({ status: "off", user: "" })).toBe("");
		expect(ownerOf({ status: "signed_in", user: " Ada@Example.test " })).toBe("ada@example.test");
		for (const status of ["loading", "signed_out", "leaving", "misconfigured", "unavailable"] as const) expect(ownerOf({ status, user: "ada@example.test" })).toBeNull();
		expect(ownerOf({ status: "signed_in", user: "" })).toBeNull();
	});
});

describe("what a click on a server uses", () => {
	const list = [entry("a", "deploy", 30, "password"), entry("b", "ops", 25, "key"), entry("a", "root", 20), entry("a", "admin", 10, "certificate")];

	it("the most recently used saved connection of that server", () => {
		expect(preferredFrom(list, "a", "root")).toEqual({ user: "deploy", login: "password", saved: true });
		expect(preferredFrom(list, "b", "root")).toEqual({ user: "ops", login: "key", saved: true });
		expect(connectionsFor(list, "a").map(saved => saved.user)).toEqual(["deploy", "root", "admin"]);
	});

	it("a saved connection without a login uses the default one", () => {
		expect(preferredFrom([entry("a", "root", 20)], "a", "deploy")).toEqual({ user: "root", saved: true });
	});

	it("with nothing saved: the defaults, with the user that was remembered before", () => {
		expect(preferredFrom(list, "c", "root")).toEqual({ user: "root", saved: false });
		expect(preferredFrom([], "a", "deploy")).toEqual({ user: "deploy", saved: false });
	});

	it("a saved login this deployment does not offer is the default here", () => {
		deployment.certificates = null;
		expect(loginOf({ login: "certificate" })).toBe("key");
		expect(loginOf({ login: "password" })).toBe("password");
		expect(loginOf({})).toBe("key");
		deployment.certificates = VAULT;
		expect(loginOf({ login: "certificate" })).toBe("certificate");
		expect(loginOf({})).toBe("certificate");
		deployment.certificates = null;
	});
});

describe("on the page", () => {
	const DEV: Target = { name: "dev", host: "10.0.0.1", id: "srv-1" };
	/** An older answer of the relay: no ID, so the name is the ID. */
	const OLD: Target = { name: "old", host: "10.0.0.2" };
	let storage: ReturnType<typeof memoryStorage>;

	beforeEach(() => {
		storage = memoryStorage();
		vi.stubGlobal("localStorage", storage);
		deployment.certificates = null;
		authStore.patch({ status: "off", user: "" });
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		authStore.patch({ status: "off", user: "" });
	});

	it("remembers what worked by the server's ID, with its name, and uses the newest for a click", () => {
		rememberConnection(DEV, "root", "key", 1);
		rememberConnection(DEV, "deploy", "password", 2);
		rememberConnection(OLD, "root", "password", 3);
		expect(JSON.parse(storage.items.get("shellsetu.connections.v1")!)).toEqual([
			{ id: "old", name: "old", user: "root", login: "password", at: 3 },
			{ id: "srv-1", name: "dev", user: "deploy", login: "password", at: 2 },
			// The default login is left unsaid, as for a saved tab.
			{ id: "srv-1", name: "dev", user: "root", at: 1 },
		]);
		expect(preferredConnection(DEV)).toEqual({ user: "deploy", login: "password", saved: true });
		expect(savedFor(DEV).map(saved => saved.user)).toEqual(["deploy", "root"]);
		// The same server under a new name is still found; another server with the old name is not.
		expect(preferredConnection({ ...DEV, name: "renamed" }).user).toBe("deploy");
		expect(preferredConnection({ name: "dev", host: "10.0.0.9", id: "srv-2" })).toEqual({ user: "root", saved: false });
	});

	it("another way that works replaces what was remembered for that user", () => {
		rememberConnection(DEV, "root", "password", 1);
		rememberConnection(DEV, "root", "key", 2);
		expect(savedFor(DEV)).toEqual([{ id: "srv-1", name: "dev", user: "root", at: 2 }]);
		expect(preferredConnection(DEV)).toEqual({ user: "root", saved: true });
	});

	it("where certificates are signed, the certificate is the login left unsaid and a key of one's own is named", () => {
		deployment.certificates = VAULT;
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		rememberConnection(DEV, "root", "certificate", 1);
		rememberConnection(DEV, "deploy", "key", 2);
		expect(savedFor(DEV)).toEqual([
			{ id: "srv-1", name: "dev", user: "deploy", login: "key", at: 2 },
			{ id: "srv-1", name: "dev", user: "root", at: 1 },
		]);
	});

	it("keeps people apart: each sees their own, and nobody signed in sees and saves nothing", () => {
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		rememberConnection(DEV, "ada", "password", 1);
		authStore.patch({ status: "signed_in", user: "bob@example.test" });
		expect(savedConnections()).toEqual([]);
		expect(preferredConnection(DEV)).toEqual({ user: "root", saved: false });
		rememberConnection(DEV, "bob", "password", 2);
		authStore.patch({ status: "signed_out", user: "" });
		expect(savedConnections()).toEqual([]);
		rememberConnection(DEV, "nobody", "password", 3);
		forgetConnections();
		expect([...storage.items.keys()].sort()).toEqual(["shellsetu.connections.v1:ada@example.test", "shellsetu.connections.v1:bob@example.test"]);
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		expect(preferredConnection(DEV)).toEqual({ user: "ada", login: "password", saved: true });
		forgetConnections();
		expect([...storage.items.keys()]).toEqual(["shellsetu.connections.v1:bob@example.test"]);
	});

	it("works with storage that is garbage, blocked or absent", () => {
		storage.items.set("shellsetu.connections.v1", "{not json");
		expect(preferredConnection(DEV)).toEqual({ user: "root", saved: false });
		for (const broken of [blocked, undefined]) {
			vi.stubGlobal("localStorage", broken);
			expect(preferredConnection(DEV)).toEqual({ user: "root", saved: false });
			expect(() => rememberConnection(DEV, "root", "password")).not.toThrow();
			expect(() => forgetConnection(DEV, "root")).not.toThrow();
			expect(() => forgetConnections()).not.toThrow();
			expect(savedConnections()).toEqual([]);
		}
	});
});

describe("a tab that connects", () => {
	/** Takes a password, like every mock host without "prod" or "legacy" in its name. */
	const STAGE: Target = { name: "stage-server-1", host: "198.51.100.5" };
	const mock = createMockWebSSH();
	const sessions: FilesSession[] = [];
	let storage: ReturnType<typeof memoryStorage>;

	function waitFor(session: FilesSession, test: (state: SessionState) => boolean): Promise<SessionState> {
		return new Promise(resolve => {
			const check = () => {
				if (!test(session.state)) return false;
				resolve(session.state);
				return true;
			};
			if (check()) return;
			const stop = session.store.subscribe(() => {
				if (check()) stop();
			});
		});
	}
	/** A Files tab that trusts the host key it is asked about. */
	function open(user: string, options: ConstructorParameters<typeof FilesSession>[2]): FilesSession {
		const session = new FilesSession(STAGE, user, options);
		sessions.push(session);
		session.store.subscribe(() => {
			if (session.state.hostKey) session.answerHostKey(true);
		});
		session.start();
		return session;
	}
	const connected = (state: SessionState) => state.status === "connected";
	const ended = (state: SessionState) => state.status === "ended";

	beforeAll(() => {
		mockControl.delayScale = 0;
	});
	beforeEach(() => {
		storage = memoryStorage();
		vi.stubGlobal("localStorage", storage);
		vi.stubGlobal("location", new URL("https://ssh.example/"));
		vi.stubGlobal("webssh", mock);
		deployment.certificates = null;
		authStore.patch({ status: "off", user: "" });
		clearIdentity();
		clearOwnKey();
	});
	afterEach(() => {
		for (const session of sessions.splice(0)) session.dispose();
		vi.unstubAllGlobals();
	});

	it("saves the user and the login's name once it is up, and never what it logged in with", async () => {
		await waitFor(open("deploy", { login: "password", password: MOCK_PASSWORD }), connected);
		expect(preferredConnection(STAGE)).toEqual({ user: "deploy", login: "password", saved: true });
		const stored = JSON.stringify([...storage.items]);
		expect(stored).not.toContain(MOCK_PASSWORD);
		expect(Object.keys(JSON.parse(storage.items.get("shellsetu.connections.v1")!)[0]).sort()).toEqual(["at", "id", "login", "name", "user"]);
	});

	it("saves nothing for a login that was refused, so what worked before stays", async () => {
		await waitFor(open("root", { login: "password", password: "not-the-password" }), ended);
		expect(savedFor(STAGE)).toEqual([]);
		// With no key imported a key login does not even start.
		await waitFor(open("root", { login: "key" }), ended);
		expect(savedFor(STAGE)).toEqual([]);
	});

	it("a remembered login that is refused can be replaced: the tab is switched to another, and that one is remembered", async () => {
		rememberConnection(STAGE, "root", "password", 1);
		const session = open("root", { login: preferredConnection(STAGE).login, password: "not-the-password" });
		await waitFor(session, ended);
		expect(preferredConnection(STAGE)).toEqual({ user: "root", login: "password", saved: true });
		const files = demoIdentityFiles();
		importKey(files, await mock.inspectIdentity(files));
		session.setLogin("key");
		session.connect();
		await waitFor(session, connected);
		expect(preferredConnection(STAGE)).toEqual({ user: "root", saved: true });
		expect(savedFor(STAGE)).toHaveLength(1);
	});

	it("a reconnect of the same tab does not move its connection in front of one used since", async () => {
		const session = open("deploy", { login: "password", password: MOCK_PASSWORD });
		await waitFor(session, connected);
		rememberConnection(STAGE, "root", "password", Date.now() + 1000);
		session.store.subscribe(() => {
			if (session.state.authPrompt) session.answerAuthPrompt([MOCK_PASSWORD]);
		});
		session.connect();
		await waitFor(session, connected);
		expect(preferredConnection(STAGE).user).toBe("root");
	});
});

describe("a saved connection that logs in with an identity of the keychain", () => {
	const identity = { id: "k".repeat(20), label: "Database servers" };
	const entry = (id: string, user: string, at: number, extra: Partial<SavedConnection> = {}): SavedConnection => ({ id, name: id, user, at, ...extra });

	it("stores the identity's ID and label, and nothing else that came with them", () => {
		const storage = memoryStorage();
		saveConnection("", { ...entry("dev", "deploy", 5), login: "password", identity: { ...identity, password: "hunter2", user: "deploy", key: "PRIVATE KEY" } as never }, storage);
		expect(JSON.parse(storage.items.get("shellsetu.connections.v1")!)).toEqual([{ id: "dev", name: "dev", user: "deploy", at: 5, login: "password", identity }]);
		expect([...storage.items.values()].join()).not.toMatch(/hunter2|PRIVATE KEY/);
	});

	it("drops a reference that is not an ID and a label, keeping the rest of the entry", () => {
		for (const bad of [{ id: "short", label: "x" }, { id: "../../etc/passwd000000", label: "x" }, { id: identity.id, label: "" }, { id: identity.id, label: "x".repeat(65) }, "text", 7, null, [identity]]) {
			expect(sanitizeConnections([{ ...entry("dev", "root", 1), identity: bad }])).toEqual([entry("dev", "root", 1)]);
		}
	});

	it("is what a click on the server uses, until a connection without it works there", () => {
		const list = [entry("dev", "deploy", 20, { login: "password", identity }), entry("dev", "root", 10)];
		expect(preferredFrom(list, "dev", "root")).toEqual({ user: "deploy", login: "password", identity, saved: true });
		expect(preferredFrom([entry("dev", "root", 30), ...list], "dev", "root")).toEqual({ user: "root", saved: true });
	});

	it("is found by the identity it uses, each server once", () => {
		const other = { id: "m".repeat(20), label: "Other" };
		const list = [entry("dev", "deploy", 3, { identity }), entry("dev", "ops", 2, { identity }), entry("db", "deploy", 1, { identity }), entry("web", "root", 4, { identity: other }), entry("plain", "root", 5)];
		expect(serversUsing(list, identity.id)).toEqual(["dev", "db"]);
		expect(serversUsing(list, other.id)).toEqual(["web"]);
		expect(serversUsing(list, "z".repeat(20))).toEqual([]);
	});
});
