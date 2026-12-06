import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import type { CertificateSettings } from "../config";
import { sanitizeSavedTabs } from "../lib/tabs";
import type { AuthPrompt, ConnectOptions, SSHError, WebSSH } from "./api";
import type { SessionState } from "./base";
import { FilesSession } from "./filesSession";
import { clearIdentity, clearOwnKey, identityStore, ownKeyStore, setIdentity } from "./identity";
import { defaultLogin, importKey, keyFor, LOGIN_LABEL, loginFrom, loginMethods } from "./login";
import { createMockWebSSH, demoIdentityFiles, MOCK_CODE, MOCK_PASSWORD, mockControl } from "./mock";

// Whether the service signs certificates is a setting the server answers at load; here each test says which it is.
const deployment = vi.hoisted(() => ({ certificates: null as CertificateSettings | null }));
vi.mock("../auth/signIn", async original => ({ ...(await original<typeof import("../auth/signIn")>()), certificatesFrom: () => deployment.certificates }));

const VAULT: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "ssh", signPath: "ssh/sign/role", principals: "" };
/** Takes a password, like every mock host without "prod" or "legacy" in its name. */
const STAGE: Target = { name: "stage-server-1", host: "198.51.100.5" };
/** Asks its own questions: the password, then a code. */
const LEGACY: Target = { name: "legacy-bastion", host: "bastion.internal" };
/** Takes certificates only. */
const PROD: Target = { name: "prod-web-1", host: "192.0.2.11" };

const mock = createMockWebSSH();
/** The options of every connection the page started, as the client is left holding them after connect() returned. */
const started: ConnectOptions[] = [];
/** What each of those carried at the moment of the call. */
const carried: { password?: string; identity: boolean; asks: boolean }[] = [];
const client: WebSSH = {
	...mock,
	connect(options) {
		carried.push({ password: options.password, identity: options.identity !== undefined, asks: options.onAuthPrompt !== undefined });
		started.push(options);
		return mock.connect(options);
	},
};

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

const sessions: FilesSession[] = [];
/** A Files tab that trusts the host key it is asked about. */
function open(target: Target, options: ConstructorParameters<typeof FilesSession>[2] = {}): FilesSession {
	const session = new FilesSession(target, "root", options);
	sessions.push(session);
	session.store.subscribe(() => {
		if (session.state.hostKey) session.answerHostKey(true);
	});
	session.start();
	return session;
}

const connected = (state: SessionState) => state.status === "connected";
const ended = (state: SessionState) => state.status === "ended";
const asked = (state: SessionState) => state.authPrompt !== null;

beforeAll(() => {
	mockControl.delayScale = 0;
	authStore.patch({ status: "off" });
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("webssh", client);
});

beforeEach(() => {
	deployment.certificates = null;
	started.length = 0;
	carried.length = 0;
	clearIdentity();
	clearOwnKey();
});

afterEach(() => {
	for (const session of sessions.splice(0)) session.dispose();
});

describe("the login methods on offer", () => {
	it("without signed certificates: the imported key first, and a password", () => {
		expect(loginMethods(false)).toEqual(["key", "password"]);
		expect(defaultLogin(false)).toBe("key");
		expect(loginFrom("password", false)).toBe("password");
		// A tab saved where certificates were signed, opened where they are not.
		expect(loginFrom("certificate", false)).toBe("key");
	});

	it("with signed certificates: the certificate from sign-in first, then a key of one's own, then a password", () => {
		expect(loginMethods(true)).toEqual(["certificate", "key", "password"]);
		expect(defaultLogin(true)).toBe("certificate");
		expect(loginFrom("key", true)).toBe("key");
	});

	it("reads anything else as the default", () => {
		for (const value of [undefined, null, "", "none", 7, {}]) {
			expect(loginFrom(value, false)).toBe("key");
			expect(loginFrom(value, true)).toBe("certificate");
		}
	});

	it("has a name for each", () => {
		expect(LOGIN_LABEL).toEqual({ certificate: "Certificate from sign-in", key: "My key", password: "Password" });
	});

	it("keeps an imported key as the identity, or beside the signed certificate where there is one", async () => {
		const files = demoIdentityFiles();
		const info = await mock.inspectIdentity(files);
		importKey(files, info);
		expect(identityStore.get()).toMatchObject({ identity: files, source: "imported" });
		expect(ownKeyStore.get().identity).toBeNull();
		expect(keyFor("key").identity).toBe(files);

		clearIdentity();
		deployment.certificates = VAULT;
		const signed = demoIdentityFiles({ keyId: "vault-alice" });
		setIdentity(signed, await mock.inspectIdentity(signed), "signed");
		importKey(files, info);
		// The certificate from sign-in is still what a certificate login uses.
		expect(identityStore.get()).toMatchObject({ identity: signed, source: "signed" });
		expect(keyFor("certificate").identity).toBe(signed);
		expect(keyFor("key").identity).toBe(files);
	});
});

describe("the mock client's logins without a key", () => {
	function connect(target: Target, overrides: Partial<ConnectOptions>) {
		const prompts: AuthPrompt[] = [];
		const closed = new Promise<SSHError>(resolve => {
			mock.connect({
				url: `wss://ssh.example/api/v1/relay?target=${target.name}`,
				host: target.name,
				user: "root",
				cols: 80,
				rows: 24,
				shell: false,
				onStep: step => step === "ready" && resolve({ code: "closed", message: "ready" }),
				onHostKey: async () => true,
				onData: () => undefined,
				onClose: resolve,
				...overrides,
				onAuthPrompt: overrides.onAuthPrompt && (prompt => (prompts.push(prompt), overrides.onAuthPrompt!(prompt))),
			});
		});
		return { prompts, closed };
	}

	it("takes the password, asks for it when none was given, and refuses a wrong one", async () => {
		expect(await connect(STAGE, { password: MOCK_PASSWORD }).closed).toMatchObject({ message: "ready" });
		const asking = connect(STAGE, { onAuthPrompt: async () => [MOCK_PASSWORD] });
		expect(await asking.closed).toMatchObject({ message: "ready" });
		expect(asking.prompts).toEqual([{ kind: "password", name: "", instruction: "", prompts: [{ text: "Password", echo: false }] }]);
		const wrong = await connect(STAGE, { password: "letmein" }).closed;
		expect(wrong.code).toBe("password_refused");
		expect(wrong.message).not.toContain("letmein");
	});

	it("says so where a server takes no password", async () => {
		expect(await connect(PROD, { password: MOCK_PASSWORD }).closed).toMatchObject({ code: "password_unavailable" });
	});

	it("answers a server's single hidden question with the password and puts the rest to the page", async () => {
		const login = connect(LEGACY, { password: MOCK_PASSWORD, onAuthPrompt: async () => [MOCK_CODE] });
		expect(await login.closed).toMatchObject({ message: "ready" });
		expect(login.prompts).toEqual([{ kind: "server", name: "", instruction: "", prompts: [{ text: "Verification code: ", echo: true }] }]);
		const both = connect(LEGACY, { onAuthPrompt: async prompt => [prompt.prompts[0].echo ? MOCK_CODE : MOCK_PASSWORD] });
		expect(await both.closed).toMatchObject({ message: "ready" });
		expect(both.prompts.map(prompt => prompt.prompts[0].text)).toEqual(["Password: ", "Verification code: "]);
		expect(await connect(LEGACY, { password: MOCK_PASSWORD, onAuthPrompt: async () => ["000000"] }).closed).toMatchObject({ code: "password_refused" });
	});

	it("stops with auth_cancelled when a question is not answered", async () => {
		const unanswered: ConnectOptions["onAuthPrompt"][] = [async () => null, async () => [], async () => [7 as unknown as string], () => Promise.reject(new Error("no")), undefined];
		for (const onAuthPrompt of unanswered) expect(await connect(LEGACY, { password: MOCK_PASSWORD, onAuthPrompt }).closed).toMatchObject({ code: "auth_cancelled" });
	});

	it("still wants a key when it was given nothing to log in with", async () => {
		expect(await connect(STAGE, {}).closed).toMatchObject({ code: "bad_identity" });
	});
});

describe("a tab that logs in with a password", () => {
	it("needs no key, sends the password it was opened with once, and keeps it nowhere", async () => {
		const session = open(STAGE, { login: "password", password: MOCK_PASSWORD });
		const state = await waitFor(session, connected);
		expect(state).toMatchObject({ login: "password", authPrompt: null, error: null });
		expect(carried).toEqual([{ password: MOCK_PASSWORD, identity: false, asks: true }]);
		// Taken off the options the client's callbacks hold on to, and off the session.
		expect(started[0]).not.toHaveProperty("password");
		expect(started[0]).not.toHaveProperty("identity");
		expect(JSON.stringify(session.state)).not.toContain(MOCK_PASSWORD);
		expect(Object.values(session).filter(value => typeof value === "string")).not.toContain(MOCK_PASSWORD);
	});

	it("asks again on a reconnect instead of remembering the password", async () => {
		const session = open(STAGE, { login: "password", password: MOCK_PASSWORD });
		await waitFor(session, connected);
		mockControl.dropAll();
		await waitFor(session, state => state.status === "reconnecting");
		session.reconnectNow();
		const waiting = await waitFor(session, asked);
		expect(waiting).toMatchObject({ status: "reconnecting", step: "auth", authPrompt: { kind: "password", prompts: [{ text: "Password", echo: false }] } });
		expect(carried[1]).toEqual({ password: undefined, identity: false, asks: true });
		session.answerAuthPrompt([MOCK_PASSWORD]);
		const back = await waitFor(session, connected);
		expect(back.authPrompt).toBeNull();
		expect(JSON.stringify(session.state)).not.toContain(MOCK_PASSWORD);
	});

	it("shows the server's own question and goes on with the answer", async () => {
		const session = open(LEGACY, { login: "password", password: MOCK_PASSWORD });
		const waiting = await waitFor(session, asked);
		expect(waiting.authPrompt).toEqual({ kind: "server", name: "", instruction: "", prompts: [{ text: "Verification code: ", echo: true }] });
		session.answerAuthPrompt([MOCK_CODE]);
		expect((await waitFor(session, connected)).authPrompt).toBeNull();
	});

	it("says which of the three ways a login did not work", async () => {
		const wrong = open(STAGE, { login: "password", password: "letmein" });
		expect((await waitFor(wrong, ended)).error).toMatchObject({ code: "password_refused" });
		const unavailable = open(PROD, { login: "password", password: MOCK_PASSWORD });
		expect((await waitFor(unavailable, ended)).error).toMatchObject({ code: "password_unavailable" });
		const cancelled = open(STAGE, { login: "password" });
		await waitFor(cancelled, asked);
		cancelled.answerAuthPrompt(null);
		expect(await waitFor(cancelled, ended)).toMatchObject({ authPrompt: null, error: { code: "auth_cancelled" } });
	});

	it("takes its question back when the attempt is given up", async () => {
		const session = open(STAGE, { login: "password" });
		await waitFor(session, asked);
		session.disconnect();
		expect(session.state).toMatchObject({ status: "ended", authPrompt: null, error: { code: "closed" } });
		// The answer that comes too late goes nowhere.
		session.answerAuthPrompt([MOCK_PASSWORD]);
		expect(session.state.status).toBe("ended");
	});

	it("retries a refused password by asking, not with the one that was refused", async () => {
		const session = open(STAGE, { login: "password", password: "letmein" });
		await waitFor(session, ended);
		session.connect();
		await waitFor(session, asked);
		expect(carried[1].password).toBeUndefined();
		session.answerAuthPrompt([MOCK_PASSWORD]);
		await waitFor(session, connected);
	});

	it("can be switched to after a key was refused, and back", async () => {
		const files = demoIdentityFiles();
		setIdentity(files, await mock.inspectIdentity(files));
		const session = open(LEGACY);
		expect(session.state.login).toBe("key");
		expect((await waitFor(session, ended)).error).toMatchObject({ code: "auth_failed" });
		// A key login gives the server no way to ask: the refusal is not turned into a password prompt.
		expect(carried[0]).toEqual({ password: undefined, identity: true, asks: false });
		session.setLogin("password");
		session.connect();
		await waitFor(session, asked);
		session.answerAuthPrompt([MOCK_PASSWORD]);
		await waitFor(session, asked);
		session.answerAuthPrompt([MOCK_CODE]);
		await waitFor(session, connected);
	});
});

describe("where the service signs certificates", () => {
	beforeEach(async () => {
		deployment.certificates = VAULT;
		const signed = demoIdentityFiles({ keyId: "vault-alice" });
		setIdentity(signed, await mock.inspectIdentity(signed), "signed");
	});

	it("a tab logs in with the certificate from sign-in unless told otherwise", async () => {
		const session = open(PROD);
		const state = await waitFor(session, connected);
		expect(state.login).toBe("certificate");
		expect(carried).toEqual([{ password: undefined, identity: true, asks: false }]);
	});

	it("a password login ignores the certificate", async () => {
		const session = open(STAGE, { login: "password", password: MOCK_PASSWORD });
		await waitFor(session, connected);
		expect(carried).toEqual([{ password: MOCK_PASSWORD, identity: false, asks: true }]);
	});

	it("a login with one's own key says what is missing until one is imported, then uses that key", async () => {
		const session = open(PROD, { login: "key" });
		expect(session.state).toMatchObject({ status: "ended", error: { local: "no_identity" } });
		expect(carried).toEqual([]);
		const files = demoIdentityFiles();
		importKey(files, await mock.inspectIdentity(files));
		let used: unknown;
		const connect = client.connect;
		client.connect = options => ((used = options.identity), connect(options));
		try {
			session.connect();
			await waitFor(session, connected);
		} finally {
			client.connect = connect;
		}
		expect(used).toBe(files);
	});
});

describe("what is saved about a tab's login", () => {
	it("is the method's name and nothing else", () => {
		const raw = { tabs: [{ host: "a", user: "root", login: "password", password: "hunter2" }, { host: "b", user: "root", kind: "files", login: "key" }, { host: "c", user: "root", login: "telnet" }], active: 0 };
		expect(sanitizeSavedTabs(raw)).toEqual({ tabs: [{ host: "a", user: "root", login: "password" }, { host: "b", user: "root", kind: "files", login: "key" }, { host: "c", user: "root" }], active: 0 });
	});
});
