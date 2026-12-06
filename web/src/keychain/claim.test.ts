import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import type { CertificateSettings } from "../config";
import type { IdentityRef } from "../lib/identityRef";
import type { SessionState } from "../ssh/base";
import { FilesSession } from "../ssh/filesSession";
import { clearIdentity, clearOwnKey, setIdentity } from "../ssh/identity";
import { createMockWebSSH, demoIdentityFiles, MOCK_PASSWORD, mockControl } from "../ssh/mock";
import { FakeVault } from "./fakeVault";
import { saveIdentity, saveKey } from "./store";

// As in session.test.ts: the real code against an in-memory Vault, with the settings and the sign-in token given here.
const deployment = vi.hoisted(() => ({ certificates: null as CertificateSettings | null, jwt: "ada-jwt" as string | null }));
vi.mock("../auth/signIn", async original => ({
	...(await original<typeof import("../auth/signIn")>()),
	certificatesFrom: () => deployment.certificates,
	bearerToken: async () => deployment.jwt,
}));

const VAULT: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", signPath: "ssh/sign/example", keychainMount: "secret", keychainPrefix: "shellsetu" };
const STAGE: Target = { name: "stage-server-1", host: "198.51.100.5" };

function memoryStorage() {
	const items = new Map<string, string>();
	return { getItem: (key: string) => items.get(key) ?? null, setItem: (key: string, value: string) => void items.set(key, value), removeItem: (key: string) => void items.delete(key) };
}

const mock = createMockWebSSH();
const sessions: FilesSession[] = [];
/** The body of every ticket request the page made. */
const asked: string[] = [];
let vault: FakeVault;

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

/** A Files tab that logs in with an identity of the keychain and trusts the host key it is asked about. */
function open(identity: IdentityRef): FilesSession {
	const session = new FilesSession(STAGE, "root", { identity });
	sessions.push(session);
	session.store.subscribe(() => {
		if (session.state.hostKey) session.answerHostKey(true);
	});
	session.start();
	return session;
}

const connected = (state: SessionState) => state.status === "connected";

beforeAll(() => {
	mockControl.delayScale = 0;
});
beforeEach(() => {
	vault = new FakeVault();
	asked.length = 0;
	vi.stubGlobal("localStorage", memoryStorage());
	vi.stubGlobal("sessionStorage", memoryStorage());
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("webssh", mock);
	const relay: typeof fetch = async (input, init) => {
		if (!String(input).startsWith("/api/")) return vault.fetcher(input, init);
		asked.push(String(init?.body));
		return new Response(JSON.stringify({ success: true, ticket: "a-ticket" }));
	};
	vi.stubGlobal("fetch", relay);
	deployment.certificates = VAULT;
	deployment.jwt = "ada-jwt";
	authStore.patch({ status: "off", user: "" });
	clearIdentity();
	clearOwnKey();
});
afterEach(() => {
	for (const session of sessions.splice(0)) session.dispose();
	vi.unstubAllGlobals();
});

describe("what a ticket request says when the login comes from the keychain", () => {
	it("a saved key with its certificate: that certificate's serial and its key's fingerprint", async () => {
		// The certificate from sign-in is at hand too, and is not what this tab logs in with.
		const signed = demoIdentityFiles({ keyId: "vault-ada" });
		setIdentity(signed, await mock.inspectIdentity(signed), "signed");
		const files = demoIdentityFiles({ keyId: "saved" });
		const info = await mock.inspectIdentity(files);
		const key = await saveKey({ label: "Laptop", privateKey: files.privateKey, certificate: files.certificate, type: info.keyType, fingerprint: info.fingerprint, encrypted: false });
		const identity = await saveIdentity({ label: "With my key", user: "deploy", key: key.id });
		const state = await waitFor(open({ id: identity.id, label: identity.label }), connected);
		expect(state).toMatchObject({ user: "deploy", login: "key" });
		expect(asked.map(body => JSON.parse(body) as unknown)).toEqual([{ target: "stage-server-1", certificateSerial: info.certificate!.serial, certificateFingerprint: info.fingerprint }]);
		expect(asked[0]).not.toMatch(/cert-v01|PRIVATE KEY|hvs\.|ada-jwt/);
	});

	it("a saved key without a certificate: nothing", async () => {
		const files = demoIdentityFiles({ bare: true });
		const info = await mock.inspectIdentity(files);
		const key = await saveKey({ label: "Laptop", privateKey: files.privateKey, type: info.keyType, fingerprint: info.fingerprint, encrypted: false });
		const identity = await saveIdentity({ label: "With my key", user: "ops", key: key.id });
		await waitFor(open({ id: identity.id, label: identity.label }), connected);
		expect(asked).toEqual(['{"target":"stage-server-1"}']);
	});

	it("a saved password: nothing", async () => {
		const identity = await saveIdentity({ label: "Stage servers", user: "deploy", password: MOCK_PASSWORD });
		await waitFor(open({ id: identity.id, label: identity.label }), connected);
		expect(asked).toEqual(['{"target":"stage-server-1"}']);
	});
});
