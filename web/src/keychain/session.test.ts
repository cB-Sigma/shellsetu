import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import type { CertificateSettings } from "../config";
import { loadConnections, preferredConnection, savedConnections, serversUsing } from "../lib/connections";
import type { IdentityRef } from "../lib/identityRef";
import { sanitizeSavedTabs } from "../lib/tabs";
import type { SessionState } from "../ssh/base";
import { describeError, keychainFailed } from "../ssh/errors";
import { FilesSession } from "../ssh/filesSession";
import { clearIdentity, clearOwnKey } from "../ssh/identity";
import { createMockWebSSH, demoIdentityFiles, MOCK_PASSWORD, mockControl } from "../ssh/mock";
import { FakeVault } from "./fakeVault";
import { deleteEntry, followKeychain, keychainSettingsFrom, keychainStore, refreshKeychain, saveIdentity, saveKey } from "./store";

// The deployment's settings and the person's sign-in token are what the server and the issuer give; here each test
// says what they are. Everything else is the real code, against an in-memory Vault.
const deployment = vi.hoisted(() => ({ certificates: null as CertificateSettings | null, jwt: "ada-jwt" as string | null }));
vi.mock("../auth/signIn", async original => ({
	...(await original<typeof import("../auth/signIn")>()),
	certificatesFrom: () => deployment.certificates,
	bearerToken: async () => deployment.jwt,
}));

const VAULT: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", signPath: "ssh/sign/example", keychainMount: "secret", keychainPrefix: "shellsetu" };
/** A mock host that takes a password (and any key without a certificate). */
const STAGE: Target = { name: "stage-server-1", host: "198.51.100.5" };

function memoryStorage() {
	const items = new Map<string, string>();
	return { items, getItem: (key: string) => items.get(key) ?? null, setItem: (key: string, value: string) => void items.set(key, value), removeItem: (key: string) => void items.delete(key) };
}

const mock = createMockWebSSH();
const sessions: FilesSession[] = [];
let vault: FakeVault;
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
const asking = (state: SessionState) => state.authPrompt !== null;
const ref = (identity: { id: string; label: string }): IdentityRef => ({ id: identity.id, label: identity.label });

beforeAll(() => {
	mockControl.delayScale = 0;
});
beforeEach(() => {
	vault = new FakeVault();
	storage = memoryStorage();
	vi.stubGlobal("localStorage", storage);
	vi.stubGlobal("sessionStorage", memoryStorage());
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("webssh", mock);
	// The relay hands out a ticket to whoever is signed in; everything else the page fetches here is Vault's.
	const relay: typeof fetch = async (input, init) => (String(input).startsWith("/api/") ? new Response(JSON.stringify({ success: true, ticket: "a-ticket" })) : vault.fetcher(input, init));
	vi.stubGlobal("fetch", relay);
	deployment.certificates = VAULT;
	deployment.jwt = "ada-jwt";
	// Whether the keychain shows follows this; the sign-in token itself comes from above.
	authStore.patch({ status: "off", user: "" });
	clearIdentity();
	clearOwnKey();
});
afterEach(() => {
	for (const session of sessions.splice(0)) session.dispose();
	vi.unstubAllGlobals();
});

describe("where the keychain is", () => {
	it("comes from the server's settings, and is nowhere when they do not say", () => {
		expect(keychainSettingsFrom(VAULT)).toEqual({ vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", mount: "secret", prefix: "shellsetu" });
		expect(keychainSettingsFrom(null)).toBeNull();
		expect(keychainSettingsFrom({ ...VAULT, keychainMount: undefined })).toBeNull();
		expect(keychainSettingsFrom({ ...VAULT, keychainPrefix: "" })).toBeNull();
	});

	it("is nowhere when a path is not a plain path: nothing of it becomes part of an address", () => {
		for (const bad of ["../sys", "a//b", "/secret", "secret/", "sec ret", "secret?list=true", "a/../b", "x".repeat(129), "{{identity.entity.id}}"]) {
			expect(keychainSettingsFrom({ ...VAULT, keychainMount: bad }), bad).toBeNull();
			expect(keychainSettingsFrom({ ...VAULT, keychainPrefix: bad }), bad).toBeNull();
		}
	});
});

describe("whether the page shows a keychain", () => {
	const settled = () => new Promise<void>(resolve => setTimeout(resolve, 5));

	it("follows the sign-in: asked of Vault once signed in, shown only on a yes, gone at sign-out", async () => {
		followKeychain();
		expect(keychainStore.get().status).toBe("off");
		expect(vault.logins).toBe(0);
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		expect(keychainStore.get().status).toBe("checking");
		await settled();
		expect(keychainStore.get()).toMatchObject({ status: "available", index: { keys: [], identities: [] } });
		expect(vault.live.size).toBe(0);
		authStore.patch({ status: "signed_out", user: "" });
		expect(keychainStore.get().status).toBe("off");
	});

	it("shows none when Vault says no, cannot be reached, or the service names no place for one", async () => {
		vault.policy = false;
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await settled();
		expect(keychainStore.get().status).toBe("off");

		authStore.patch({ status: "signed_out", user: "" });
		vault.policy = true;
		vault.offline = true;
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await settled();
		expect(keychainStore.get().status).toBe("off");

		authStore.patch({ status: "signed_out", user: "" });
		vault.offline = false;
		deployment.certificates = { ...VAULT, keychainMount: undefined };
		const before = vault.logins;
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await settled();
		expect(keychainStore.get().status).toBe("off");
		expect(vault.logins).toBe(before);
		authStore.patch({ status: "off", user: "" });
	});

	it("an answer that arrives after the sign-out is dropped", async () => {
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		authStore.patch({ status: "signed_out", user: "" });
		await settled();
		expect(keychainStore.get().status).toBe("off");
		authStore.patch({ status: "off", user: "" });
	});
});

describe("a tab that logs in with an identity of the keychain", () => {
	it("fetches the user name and the password when it connects, and remembers only which identity it was", async () => {
		const identity = await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		const loginsBefore = vault.logins;
		// The user it was opened with is a guess; the keychain says who the identity logs in as.
		const session = open("root", { identity: ref(identity) });
		const state = await waitFor(session, connected);
		expect(state).toMatchObject({ user: "deploy", login: "password", identity: { id: identity.id, label: "Stage servers" }, authPrompt: null });
		expect(vault.logins).toBe(loginsBefore + 1);
		expect(vault.live.size).toBe(0);

		expect(preferredConnection(STAGE)).toEqual({ user: "deploy", login: "password", identity: { id: identity.id, label: "Stage servers" }, saved: true });
		expect(serversUsing(savedConnections(), identity.id)).toEqual(["stage-server-1"]);
		const stored = JSON.stringify([...storage.items]);
		expect(stored).not.toContain(MOCK_PASSWORD);
		expect(stored).not.toMatch(/hvs\.|ada-jwt/);
		expect(Object.keys(loadConnections("")[0]).sort()).toEqual(["at", "id", "identity", "login", "name", "user"]);
		expect(Object.keys(loadConnections("")[0].identity!).sort()).toEqual(["id", "label"]);
	});

	it("fetches again for every connection attempt: nothing of the secret is kept between them", async () => {
		const identity = await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		const session = open("deploy", { identity: ref(identity) });
		await waitFor(session, connected);
		const reads = () => vault.sent.filter(sent => sent.method === "GET" && sent.path.includes(`/identities/${identity.id}`)).length;
		expect(reads()).toBe(1);
		session.connect();
		await waitFor(session, connected);
		expect(reads()).toBe(2);
		// What the session object still holds has no password in it.
		expect(JSON.stringify(session.state)).not.toContain(MOCK_PASSWORD);
		expect(vault.live.size).toBe(0);
	});

	it("uses a password that was typed for it (the identity was saved a moment ago) without fetching", async () => {
		const identity = await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		const loginsBefore = vault.logins;
		const session = open("deploy", { login: "password", password: MOCK_PASSWORD, identity: ref(identity) });
		await waitFor(session, connected);
		expect(vault.logins).toBe(loginsBefore);
		expect(preferredConnection(STAGE).identity).toEqual(ref(identity));
	});

	it("says so when the identity is gone, offers the other logins, and the one that then works replaces it", async () => {
		const identity = await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		await waitFor(open("deploy", { identity: ref(identity) }), connected);
		await deleteEntry("identities", identity.id);
		expect(preferredConnection(STAGE).identity).toEqual(ref(identity));

		const session = open("deploy", { identity: preferredConnection(STAGE).identity });
		const state = await waitFor(session, ended);
		expect(state.error).toMatchObject({ local: "identity_missing", message: "Stage servers" });
		expect(keychainFailed(state.error)).toBe(true);
		expect(describeError(state.error!)).toEqual({ title: "Identity not in your keychain", detail: "The identity “Stage servers” is not in your keychain any more. Choose another way to log in." });
		expect(state.reconnect).toBeNull();

		// The card's choice: a password, typed. Choosing a login lets go of the identity.
		session.setLogin("password");
		expect(session.state.identity).toBeNull();
		session.connect();
		await waitFor(session, asking);
		session.answerAuthPrompt([MOCK_PASSWORD]);
		await waitFor(session, connected);
		expect(preferredConnection(STAGE)).toEqual({ user: "deploy", login: "password", saved: true });
	});

	it("says the keychain cannot be reached when Vault is down or says no, which a retry may fix", async () => {
		const identity = await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		vault.offline = true;
		const session = open("deploy", { identity: ref(identity) });
		const state = await waitFor(session, ended);
		expect(state.error).toMatchObject({ local: "keychain_unavailable", message: "Stage servers" });
		expect(describeError(state.error!).detail).toBe("Your keychain in Vault could not be read just now, so “Stage servers” could not be fetched. Try again, or choose another way to log in.");
		expect(savedConnections()).toEqual([]);
		// The identity is still the tab's: connecting again tries the keychain again.
		vault.offline = false;
		session.connect();
		await waitFor(session, connected);

		vault.policy = false;
		const refused = await waitFor(open("deploy", { identity: ref(identity) }), ended);
		expect(refused.error?.local).toBe("keychain_unavailable");
		deployment.jwt = null;
		expect((await waitFor(open("deploy", { identity: ref(identity) }), ended)).error?.local).toBe("keychain_unavailable");
	});

	it("logs in with a saved key, asking for its passphrase each time when the key is stored encrypted", async () => {
		const files = demoIdentityFiles({ bare: true, encrypted: true });
		const info = await mock.inspectIdentity({ ...files, passphrase: "the passphrase" });
		const key = await saveKey({ label: "Laptop", privateKey: files.privateKey, type: info.keyType, fingerprint: info.fingerprint, encrypted: true });
		const identity = await saveIdentity({ label: "With my key", user: "ops", key: key.id });
		expect(JSON.stringify([...vault.secrets])).not.toContain("the passphrase");

		const session = open("root", { identity: ref(identity) });
		const first = await waitFor(session, asking);
		expect(first.authPrompt).toEqual({ kind: "passphrase", name: "Laptop", instruction: "", prompts: [{ text: "Passphrase", echo: false }], wrong: false });
		session.answerAuthPrompt(["wrong"]);
		const again = await waitFor(session, state => state.authPrompt?.kind === "passphrase" && state.authPrompt.wrong);
		expect(again.status).toBe("connecting");
		session.answerAuthPrompt(["the passphrase"]);
		const state = await waitFor(session, connected);
		expect(state).toMatchObject({ user: "ops", login: "key", authPrompt: null });
		expect(preferredConnection(STAGE)).toMatchObject({ user: "ops", login: "key", identity: ref(identity) });
		const everywhere = JSON.stringify([...storage.items]) + JSON.stringify(vault.sent) + JSON.stringify(session.state);
		expect(everywhere).not.toContain("the passphrase");
		expect(JSON.stringify([...storage.items])).not.toContain("PRIVATE KEY");

		// A second connection asks again; closing the question stops the login without trapping the tab.
		session.connect();
		await waitFor(session, asking);
		session.answerAuthPrompt(null);
		expect((await waitFor(session, ended)).error?.code).toBe("auth_cancelled");
	});

	it("says that the key is gone when the identity's key was deleted", async () => {
		const files = demoIdentityFiles({ bare: true });
		const info = await mock.inspectIdentity(files);
		const key = await saveKey({ label: "Laptop", privateKey: files.privateKey, type: info.keyType, fingerprint: info.fingerprint, encrypted: false });
		const identity = await saveIdentity({ label: "With my key", user: "ops", key: key.id });
		await waitFor(open("ops", { identity: ref(identity) }), connected);
		await deleteEntry("keys", key.id);
		const state = await waitFor(open("ops", { identity: ref(identity) }), ended);
		expect(state.error).toMatchObject({ local: "identity_key_missing", message: "With my key" });
		expect(describeError(state.error!).detail).toBe("The saved key that “With my key” logs in with is not in your keychain any more. Choose another way to log in.");
	});

	it("a saved tab carries the identity's ID and label, and nothing else of it", () => {
		const identity = { id: "a".repeat(20), label: "Stage servers" };
		expect(sanitizeSavedTabs({ tabs: [{ host: "dev", user: "deploy", login: "password", identity: { ...identity, password: "x", user: "deploy" } }, { host: "dev", user: "root", identity: { id: "nope", label: "x" } }], active: 0 })).toEqual({
			tabs: [{ host: "dev", user: "deploy", login: "password", identity }, { host: "dev", user: "root" }],
			active: 0,
		});
	});

	it("what the page knows of the keychain after all this is labels and fingerprints, never a secret", async () => {
		const files = demoIdentityFiles({ bare: true });
		const info = await mock.inspectIdentity(files);
		await saveKey({ label: "Laptop", privateKey: files.privateKey, type: info.keyType, fingerprint: info.fingerprint, encrypted: false });
		await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await new Promise<void>(resolve => setTimeout(resolve, 5));
		await refreshKeychain();
		const known = JSON.stringify(keychainStore.get());
		expect(known).toContain("Laptop");
		expect(known).toContain(info.fingerprint);
		expect(known).not.toContain("PRIVATE KEY");
		expect(known).not.toContain(MOCK_PASSWORD);
		authStore.patch({ status: "off", user: "" });
	});
});
