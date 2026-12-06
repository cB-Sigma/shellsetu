/**
 * The store with each driver setting: which keychain the page shows (never one the relay did not allow, never the
 * browser's for someone Vault says no to), and the browser keychain's locking: idle, sign-out, page close, other tabs.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { authStore } from "../auth/signIn";
import type { CertificateSettings, KeychainConfig } from "../config";
import { MemoryBackend } from "./drivers/local/backend";
import { channelName } from "./drivers/local/autolock";
import { testKdf } from "./drivers/local/testKdf";
import { FakeVault } from "./fakeVault";
import { LocalDriver } from "./drivers/local/local";
import { checkIdle, credentialFor, followKeychain, keychainPresent, keychainService, keychainStore, keychainUsable, localParts, lockKeychain, saveIdentity, scopeOf, setupKeychain, touchKeychain, unlockKeychain, vaultConfigured } from "./store";

const deployment = vi.hoisted(() => ({ certificates: null as CertificateSettings | null, keychain: { driver: "auto", autoLockMinutes: 15 } as KeychainConfig }));
vi.mock("../auth/signIn", async original => ({
	...(await original<typeof import("../auth/signIn")>()),
	certificatesFrom: () => deployment.certificates,
	keychainConfig: () => deployment.keychain,
	bearerToken: async () => "ada-jwt",
}));

const VAULT: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", signPath: "ssh/sign/example", keychainMount: "secret", keychainPrefix: "shellsetu" };
const PASSPHRASE = "a long passphrase";
const PASSWORD = "correct horse battery staple";

let vault: FakeVault;
const backends = new Map<string, MemoryBackend>();
const settled = () => new Promise<void>(resolve => setTimeout(resolve, 10));
/** The page's listeners, as followKeychain added them (both tabs' in the two-tab test). */
const listeners = new Map<string, (() => void)[]>();
const fire = (type: string) => listeners.get(type)?.forEach(listener => listener());
const pagehide = () => fire("pagehide");
/** Lets messages between tabs (BroadcastChannel) arrive while setTimeout is faked. */
const delivered = async () => {
	for (let turn = 0; turn < 5; turn++) await new Promise<void>(resolve => setImmediate(resolve));
};
const memoryBackend = (scope: string): MemoryBackend => {
	if (!backends.has(scope)) backends.set(scope, new MemoryBackend());
	return backends.get(scope)!;
};

/** Changes who uses the page (or what the relay says) and waits for the keychain to be found out again. */
async function as(status: "off" | "signed_in" | "signed_out", user = ""): Promise<void> {
	authStore.patch({ status, user });
	await settled();
}

beforeAll(() => {
	localParts.backend = memoryBackend;
	localParts.kdf = testKdf;
	vi.stubGlobal("addEventListener", (type: string, listener: () => void) => {
		listeners.set(type, [...(listeners.get(type) ?? []), listener]);
	});
	followKeychain();
});
beforeEach(async () => {
	vault = new FakeVault();
	vi.stubGlobal("fetch", vault.fetcher);
	backends.clear();
	localParts.backend = memoryBackend;
	vi.stubGlobal("isSecureContext", undefined);
	deployment.certificates = null;
	deployment.keychain = { driver: "auto", autoLockMinutes: 15 };
	await as("signed_out", "");
});
afterEach(() => {
	vi.useRealTimers();
});

describe("which keychain", () => {
	// The reviewers' proof: Vault configured, its keychain paths dropped as invalid (the server leaves them out), the
	// relay's "auto" (an older relay's, or one that did not decide): the browser keychain was offered. Never again.
	it("auto with Vault configured but its keychain settings invalid: no keychain at all, never the browser's", async () => {
		deployment.certificates = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", signPath: "ssh/sign/example" };
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		await expect(setupKeychain(PASSPHRASE)).rejects.toMatchObject({ reason: "refused" });
		await expect(saveIdentity({ label: "root", user: "root", password: PASSWORD })).rejects.toBeTruthy();
		expect(backends.size).toBe(0);
		expect(keychainService()).toBe(false);
	});

	it("every shape of Vault deployment counts as Vault for auto; only step-ca without Vault does not", () => {
		const vault = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", signPath: "" };
		const none = { vaultAddr: "", jwtMount: "", jwtRole: "", signPath: "" };
		expect(vaultConfigured(null)).toBe(false);
		expect(vaultConfigured({ ...none, issuer: "step-ca", signing: "relay" })).toBe(false);
		// The relay signs with Vault: Vault's settings still come with it.
		expect(vaultConfigured({ ...vault, issuer: "vault", signing: "relay" })).toBe(true);
		// step-ca signs and Vault keeps the keychains, its paths invalid.
		expect(vaultConfigured({ ...vault, issuer: "step-ca", signing: "relay" })).toBe(true);
		// A certificates section without an issuer is Vault's, whatever fields came with it.
		expect(vaultConfigured({ ...none })).toBe(true);
		expect(vaultConfigured({ ...none, issuer: "step-ca", keychainPrefix: "shellsetu" })).toBe(true);
	});

	it("auto, step-ca signing with Vault for keychains whose paths are invalid: no keychain", async () => {
		deployment.certificates = { issuer: "step-ca", signing: "relay", vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", signPath: "" };
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get().status).toBe("off");
		expect(backends.size).toBe(0);
	});

	it("auto, step-ca without any Vault: the browser's keychain", async () => {
		deployment.certificates = { issuer: "step-ca", signing: "relay", vaultAddr: "", jwtMount: "", jwtRole: "", signPath: "" };
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "setup", driver: "local" });
	});

	it("auto, the relay signing with Vault and a keychain configured: Vault's", async () => {
		deployment.certificates = { ...VAULT, issuer: "vault", signing: "relay" };
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "available", driver: "vault" });
		expect(backends.size).toBe(0);
	});

	it("auto with Vault configured is Vault, and someone Vault says no to gets none, never the browser's", async () => {
		deployment.certificates = VAULT;
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "available", driver: "vault" });
		await as("signed_out");
		vault.policy = false;
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		expect(backends.size).toBe(0);
	});

	it("auto without Vault: the browser's, without sign-in and per signed-in person; none while signed out", async () => {
		await as("off");
		expect(keychainStore.get()).toMatchObject({ status: "setup", driver: "local" });
		expect([...backends.keys()]).toEqual(["local"]);
		await as("signed_out");
		expect(keychainStore.get().status).toBe("off");
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "setup", driver: "local" });
		expect(backends.has(await scopeOf("ada@example.test"))).toBe(true);
		expect(await scopeOf("ada@example.test")).toMatch(/^[0-9a-f]{64}$/);
		expect(vault.sent).toEqual([]);
	});

	it("vault: Vault or nothing; local: the browser's even where Vault is configured; off: nothing", async () => {
		deployment.keychain = { driver: "vault", autoLockMinutes: 15 };
		await as("off");
		expect(keychainStore.get().status).toBe("off");
		deployment.keychain = { driver: "local", autoLockMinutes: 15 };
		deployment.certificates = VAULT;
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "setup", driver: "local" });
		expect(vault.sent).toEqual([]);
		deployment.keychain = { driver: "off", autoLockMinutes: 15 };
		await as("signed_out");
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get().status).toBe("off");
		expect(vault.sent).toEqual([]);
	});

	it("the terminal's shortcut is the keychain's only once a browser keychain exists", async () => {
		await as("off");
		expect(keychainService()).toBe(false);
		await setupKeychain(PASSPHRASE);
		expect(keychainService()).toBe(true);
		expect(keychainUsable()).toBe(true);
	});
});

describe("a browser that cannot keep a keychain", () => {
	it("plain http (no secure context): the panel says HTTPS is needed; nothing is left at checking", async () => {
		vi.stubGlobal("isSecureContext", false);
		await as("off");
		expect(keychainStore.get()).toMatchObject({ status: "unsupported", driver: "local" });
		expect(keychainStore.get().problem).toMatch(/HTTPS/);
		expect(keychainPresent()).toBe(true);
		expect(keychainUsable()).toBe(false);
		await as("signed_out");
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get().status).toBe("unsupported");
		expect(backends.size).toBe(0);
	});

	it("no IndexedDB: said, not hidden", async () => {
		localParts.backend = () => ({ ...new MemoryBackend(), head: () => Promise.reject(new Error("no IndexedDB")) }) as unknown as MemoryBackend;
		await as("off");
		expect(keychainStore.get()).toMatchObject({ status: "unsupported" });
		expect(keychainStore.get().problem).toMatch(/IndexedDB/);
	});

	it("anything else failing while it is found out: unsupported, never stuck at checking", async () => {
		localParts.backend = () => {
			throw new Error("broken");
		};
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get().status).toBe("unsupported");
	});
});

describe("the browser keychain's locking", () => {
	beforeEach(async () => {
		await as("off");
		await setupKeychain(PASSPHRASE);
		await saveIdentity({ label: "Root", user: "root", password: PASSWORD });
	});

	it("lock now: the index is cleared from the page, a credential is refused, unlocking brings it back", async () => {
		const id = keychainStore.get().index.identities[0].id;
		lockKeychain();
		expect(keychainStore.get()).toMatchObject({ status: "locked", index: { keys: [], identities: [] } });
		await expect(credentialFor({ id, label: "Root" })).rejects.toMatchObject({ reason: "locked" });
		await expect(unlockKeychain("not the passphrase")).rejects.toMatchObject({ reason: "locked" });
		expect(keychainStore.get().status).toBe("locked");
		await unlockKeychain(PASSPHRASE);
		expect(keychainStore.get().status).toBe("available");
		expect(await credentialFor({ id, label: "Root" })).toMatchObject({ password: PASSWORD });
	});

	it("locks itself after the minutes without use, counted from the last use", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 1 };
		await as("signed_out");
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "off", user: "" });
		await vi.advanceTimersByTimeAsync(10);
		await unlockKeychain(PASSPHRASE);
		await vi.advanceTimersByTimeAsync(50_000);
		const id = keychainStore.get().index.identities[0].id;
		await credentialFor({ id, label: "Root" });
		await vi.advanceTimersByTimeAsync(50_000);
		expect(keychainStore.get().status).toBe("available");
		await vi.advanceTimersByTimeAsync(11_000);
		expect(keychainStore.get()).toMatchObject({ status: "locked", index: { identities: [] } });
	});

	it("signing out, and leaving the page, lock it", async () => {
		await as("signed_out");
		expect(keychainStore.get().status).toBe("off");
		await as("off");
		expect(keychainStore.get().status).toBe("locked");
		await unlockKeychain(PASSPHRASE);
		pagehide();
		expect(keychainStore.get().status).toBe("locked");
	});

	it("another tab's lock locks this one, and this one's lock is told to the others; nothing else is taken", async () => {
		const other = new BroadcastChannel(channelName("local"));
		const heard: unknown[] = [];
		other.onmessage = event => heard.push(event.data);
		other.postMessage({ type: "unlock", passphrase: PASSPHRASE });
		await settled();
		expect(keychainStore.get().status).toBe("available");
		other.postMessage({ type: "lock" });
		await settled();
		expect(keychainStore.get().status).toBe("locked");
		await unlockKeychain(PASSPHRASE);
		lockKeychain();
		await settled();
		expect(heard).toContainEqual({ type: "lock" });
		// What the tabs tell each other never carries a secret.
		expect(JSON.stringify(heard)).not.toContain(PASSPHRASE);
		other.close();
	});

	it("idle in one tab locks that tab only: the person's other tab, in use, stays unlocked", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 1 };
		await as("signed_out");
		// The second tab: the same page loaded again, with its own store, on the same browser storage.
		vi.resetModules();
		const tabB = await import("./store");
		const authB = (await import("../auth/signIn")).authStore;
		tabB.localParts.backend = memoryBackend;
		tabB.localParts.kdf = testKdf;
		tabB.followKeychain();
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "off", user: "" });
		authB.patch({ status: "off", user: "" });
		await vi.advanceTimersByTimeAsync(10);
		await unlockKeychain(PASSPHRASE);
		await tabB.unlockKeychain(PASSPHRASE);
		const id = keychainStore.get().index.identities[0].id;
		await vi.advanceTimersByTimeAsync(30_000);
		await tabB.credentialFor({ id, label: "Root" });
		await vi.advanceTimersByTimeAsync(31_000);
		await delivered();
		expect(keychainStore.get().status).toBe("locked");
		expect(tabB.keychainStore.get().status).toBe("available");
		// "Lock now" in one tab still locks both.
		await unlockKeychain(PASSPHRASE);
		lockKeychain();
		await delivered();
		expect(tabB.keychainStore.get().status).toBe("locked");
		authB.patch({ status: "signed_out", user: "" });
		await vi.advanceTimersByTimeAsync(10);
	});

	// The reviewers' proof: a dropped session retries every 15 s by itself, and each attempt read the keychain as a use,
	// so with nobody at the keyboard a one-minute auto-lock never came.
	it("automatic reconnects do not keep it unlocked, and one after the auto-lock was due finds it locked", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 1 };
		await as("signed_out");
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
		authStore.patch({ status: "off", user: "" });
		await vi.advanceTimersByTimeAsync(10);
		await unlockKeychain(PASSPHRASE);
		const id = keychainStore.get().index.identities[0].id;
		for (let attempt = 0; attempt < 3; attempt++) {
			await vi.advanceTimersByTimeAsync(15_000);
			expect(await credentialFor({ id, label: "Root" }, { automatic: true })).toMatchObject({ password: PASSWORD });
		}
		await vi.advanceTimersByTimeAsync(15_001);
		expect(keychainStore.get()).toMatchObject({ status: "locked", index: { identities: [] } });
		await expect(credentialFor({ id, label: "Root" }, { automatic: true })).rejects.toMatchObject({ reason: "locked" });
		// The timer held back (a background tab, a computer asleep): the clock alone locks it at the next attempt.
		await unlockKeychain(PASSPHRASE);
		vi.setSystemTime(Date.now() + 2 * 60_000);
		expect(keychainStore.get().status).toBe("available");
		checkIdle();
		expect(keychainStore.get().status).toBe("locked");
		// What the person starts still counts.
		await unlockKeychain(PASSPHRASE);
		await vi.advanceTimersByTimeAsync(50_000);
		await credentialFor({ id, label: "Root" });
		await vi.advanceTimersByTimeAsync(50_000);
		expect(keychainStore.get().status).toBe("available");
	});

	it("another tab's writes do not keep an idle tab unlocked: reading them again is no use of this tab", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 1 };
		await as("signed_out");
		vi.resetModules();
		const tabB = await import("./store");
		const authB = (await import("../auth/signIn")).authStore;
		tabB.localParts.backend = memoryBackend;
		tabB.localParts.kdf = testKdf;
		tabB.followKeychain();
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "off", user: "" });
		authB.patch({ status: "off", user: "" });
		await vi.advanceTimersByTimeAsync(10);
		await unlockKeychain(PASSPHRASE);
		await tabB.unlockKeychain(PASSPHRASE);
		for (let save = 0; save < 4; save++) {
			await vi.advanceTimersByTimeAsync(40_000);
			await tabB.saveIdentity({ label: `Saved ${save}`, user: "root", password: PASSWORD });
			await delivered();
			await vi.advanceTimersByTimeAsync(10);
		}
		// 160 s without use here, with a one-minute auto-lock; the other tab, in use, stays unlocked.
		expect(keychainStore.get()).toMatchObject({ status: "locked", index: { identities: [] } });
		expect(tabB.keychainStore.get().status).toBe("available");
		authB.patch({ status: "signed_out", user: "" });
		await vi.advanceTimersByTimeAsync(10);
	});

	it("typing in a keychain form counts as use", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 1 };
		await as("signed_out");
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "off", user: "" });
		await vi.advanceTimersByTimeAsync(10);
		await unlockKeychain(PASSPHRASE);
		await vi.advanceTimersByTimeAsync(50_000);
		touchKeychain();
		await vi.advanceTimersByTimeAsync(50_000);
		expect(keychainStore.get().status).toBe("available");
		await vi.advanceTimersByTimeAsync(11_000);
		expect(keychainStore.get().status).toBe("locked");
		// While locked it does nothing: no timer is started that could lock anything later.
		touchKeychain();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("time asleep counts: coming back to the page after the auto-lock was due locks at once", async () => {
		await as("signed_out");
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
		authStore.patch({ status: "off", user: "" });
		await vi.advanceTimersByTimeAsync(10);
		await unlockKeychain(PASSPHRASE);
		// The clock moves, the timers do not run: a computer asleep.
		vi.setSystemTime(Date.now() + 16 * 60_000);
		expect(keychainStore.get().status).toBe("available");
		fire("visibilitychange");
		expect(keychainStore.get()).toMatchObject({ status: "locked", index: { identities: [] } });
		await unlockKeychain(PASSPHRASE);
		vi.setSystemTime(Date.now() + 16 * 60_000);
		// A use after the deadline is refused rather than counted.
		const id = "a".repeat(20);
		await expect(credentialFor({ id, label: "Root" })).rejects.toMatchObject({ reason: "locked" });
		expect(keychainStore.get().status).toBe("locked");
	});

	it("deleted in another tab: this tab locks, shows a keychain to set up, and a save fails instead of going nowhere", async () => {
		const other = new LocalDriver({ scope: "local", backend: backends.get("local")!, kdf: testKdf });
		const channel = new BroadcastChannel(channelName("local"));
		await other.destroy();
		channel.postMessage({ type: "changed" });
		await settled();
		expect(keychainStore.get()).toMatchObject({ status: "setup", index: { identities: [] } });
		await expect(saveIdentity({ label: "Lost", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "locked" });
		expect(backends.get("local")!.records.size).toBe(0);
		channel.close();
	});

	it("deleted in another tab and this tab not told: the save fails, and the page follows the driver", async () => {
		await new LocalDriver({ scope: "local", backend: backends.get("local")!, kdf: testKdf }).destroy();
		await expect(saveIdentity({ label: "Lost", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "locked", message: expect.stringMatching(/deleted or replaced/) });
		await settled();
		expect(keychainStore.get().status).toBe("setup");
		expect(backends.get("local")!.records.size).toBe(0);
	});

	it("another tab's write is read again here", async () => {
		const other = new BroadcastChannel(channelName("local"));
		const backend = backends.get("local")!;
		backend.records.delete("index");
		other.postMessage({ type: "changed" });
		await settled();
		expect(keychainStore.get().index.identities).toEqual([]);
		other.close();
	});
});
