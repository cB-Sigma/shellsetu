import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import type { CertificateSettings } from "../config";
import type { ConnectOptions, IdentityInfo, WebSSH } from "./api";
import type { SessionState } from "./base";
import { certificateClaim, sameClaim } from "./claim";
import { FilesSession } from "./filesSession";
import { clearIdentity, clearOwnKey, setIdentity } from "./identity";
import { importKey } from "./login";
import { createMockWebSSH, demoIdentityFiles, MOCK_PASSWORD, mockControl } from "./mock";

// The person is signed in (so the relay is asked for a ticket) and each test says whether certificates are signed.
const deployment = vi.hoisted(() => ({ certificates: null as CertificateSettings | null, jwt: "ada-jwt" as string | null }));
vi.mock("../auth/signIn", async original => ({
	...(await original<typeof import("../auth/signIn")>()),
	certificatesFrom: () => deployment.certificates,
	bearerToken: async () => deployment.jwt,
}));

const VAULT: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "ssh", signPath: "ssh/sign/role", principals: "" };
/** Takes certificates only. */
const PROD: Target = { name: "prod-web-1", host: "192.0.2.11", id: "peer-prod" };
/** Takes a password, and any key. */
const STAGE: Target = { name: "stage-server-1", host: "198.51.100.5", id: "peer-stage" };
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const TICKETS = "/api/v1/relay/tickets";

const mock = createMockWebSSH();
/** The body of every ticket request, as text and parsed. */
const asked: { text: string; body: Record<string, unknown> }[] = [];
/** The address every connection was opened at, and the identity it carried. */
const opened: { url: string; identity: ConnectOptions["identity"] }[] = [];
/** Runs while a ticket request is on its way, once. */
let meanwhile: (() => void) | null = null;

const client: WebSSH = {
	...mock,
	connect(options) {
		opened.push({ url: options.url, identity: options.identity });
		return mock.connect(options);
	},
};

const relay: typeof fetch = async (input, init) => {
	if (String(input) !== TICKETS) throw new TypeError(`unexpected request to ${String(input)}`);
	const text = String(init?.body);
	asked.push({ text, body: JSON.parse(text) as Record<string, unknown> });
	const during = meanwhile;
	meanwhile = null;
	during?.();
	return new Response(JSON.stringify({ success: true, ticket: `ticket-${asked.length}` }));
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

/** A key with a certificate, as the SSH client describes it. */
async function withCertificate(keyId: string) {
	const files = demoIdentityFiles({ keyId });
	const info = await mock.inspectIdentity(files);
	return { files, info, claim: { certificateSerial: info.certificate!.serial, certificateFingerprint: info.fingerprint } };
}

beforeAll(() => {
	mockControl.delayScale = 0;
	authStore.patch({ status: "off" });
});

beforeEach(() => {
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("webssh", client);
	vi.stubGlobal("fetch", relay);
	deployment.certificates = null;
	deployment.jwt = "ada-jwt";
	asked.length = 0;
	opened.length = 0;
	meanwhile = null;
	clearIdentity();
	clearOwnKey();
});

afterEach(() => {
	for (const session of sessions.splice(0)) session.dispose();
	vi.unstubAllGlobals();
});

describe("what an identity says about its certificate", () => {
	const info = (serial: unknown, fingerprint: string): IdentityInfo => ({
		keyType: "ssh-ed25519",
		fingerprint,
		publicKey: "ssh-ed25519 AAAA",
		certificate: { keyId: "k", serial: serial as string, principals: [], validAfter: 0, validBefore: 0, caFingerprint: "", extensions: [] },
	});
	const print = `SHA256:${"a".repeat(43)}`;

	it("is the serial in decimal and the fingerprint of the key, as the SSH client read them", async () => {
		const { info: described, claim } = await withCertificate("vault-ada");
		expect(certificateClaim(described)).toEqual(claim);
		expect(claim.certificateSerial).toMatch(/^(0|[1-9]\d{0,19})$/);
		expect(claim.certificateFingerprint).toMatch(FINGERPRINT);
		expect(certificateClaim(info("0", print))).toEqual({ certificateSerial: "0", certificateFingerprint: print });
		expect(certificateClaim(info("18446744073709551615", print))).toEqual({ certificateSerial: "18446744073709551615", certificateFingerprint: print });
	});

	it("is nothing for a key without a certificate, or for no identity", async () => {
		const bare = demoIdentityFiles({ bare: true });
		expect(certificateClaim(await mock.inspectIdentity(bare))).toBeNull();
		expect(certificateClaim(null)).toBeNull();
		expect(certificateClaim(undefined)).toBeNull();
	});

	it("is nothing rather than something the relay would refuse", () => {
		for (const serial of ["", "-1", "1.5", "0x2a", " 42", "007", "00", "18446744073709551616", "1".repeat(21), 42, undefined]) expect(certificateClaim(info(serial, print)), String(serial)).toBeNull();
		for (const fingerprint of ["", "a".repeat(43), `SHA256:${"a".repeat(42)}`, `SHA256:${"a".repeat(44)}`, `SHA256:${"a".repeat(43)}=`, `MD5:${"a".repeat(43)}`]) expect(certificateClaim(info("42", fingerprint)), fingerprint).toBeNull();
	});

	it("is the same claim only when both parts are, and two that say nothing are the same", () => {
		const one = { certificateSerial: "1", certificateFingerprint: print };
		expect(sameClaim(one, { ...one })).toBe(true);
		expect(sameClaim(null, null)).toBe(true);
		expect(sameClaim(one, null)).toBe(false);
		expect(sameClaim(one, { ...one, certificateSerial: "2" })).toBe(false);
		expect(sameClaim(one, { ...one, certificateFingerprint: `SHA256:${"b".repeat(43)}` })).toBe(false);
	});
});

describe("what a ticket request tells the relay about the login", () => {
	it("the certificate from sign-in: its serial and its key's fingerprint, and nothing else of it", async () => {
		deployment.certificates = VAULT;
		const { files, info, claim } = await withCertificate("vault-ada");
		setIdentity(files, info, "signed");
		await waitFor(open(PROD), connected);
		expect(asked.map(request => request.body)).toEqual([{ target: "peer-prod", ...claim }]);
		expect(Object.keys(asked[0].body).sort()).toEqual(["certificateFingerprint", "certificateSerial", "target"]);
		// Neither the certificate nor the key travels, and nothing about the certificate is in the address.
		expect(asked[0].text).not.toMatch(/cert-v01|PRIVATE KEY|ssh-ed25519|vault-ada/);
		expect(opened[0].url).toBe("wss://ssh.example/api/v1/relay?target=peer-prod&ticket=ticket-1");
		expect(opened[0].identity).toBe(files);
	});

	it("a key of one's own with a certificate: that certificate, not the one from sign-in", async () => {
		deployment.certificates = VAULT;
		const signed = await withCertificate("vault-ada");
		setIdentity(signed.files, signed.info, "signed");
		const own = await withCertificate("my-own");
		importKey(own.files, own.info);
		await waitFor(open(PROD, { login: "key" }), connected);
		expect(asked.map(request => request.body)).toEqual([{ target: "peer-prod", ...own.claim }]);
		expect(own.claim).not.toEqual(signed.claim);
		expect(opened[0].identity).toBe(own.files);
	});

	it("an imported key with a certificate, where nothing is signed at sign-in", async () => {
		const own = await withCertificate("my-own");
		importKey(own.files, own.info);
		await waitFor(open(PROD), connected);
		expect(asked.map(request => request.body)).toEqual([{ target: "peer-prod", ...own.claim }]);
	});

	it("a key without a certificate: nothing", async () => {
		const bare = demoIdentityFiles({ bare: true });
		importKey(bare, await mock.inspectIdentity(bare));
		await waitFor(open(STAGE), connected);
		expect(asked.map(request => request.text)).toEqual(['{"target":"peer-stage"}']);
	});

	it("a password: nothing, also where a certificate from sign-in is at hand", async () => {
		deployment.certificates = VAULT;
		const { files, info } = await withCertificate("vault-ada");
		setIdentity(files, info, "signed");
		await waitFor(open(STAGE, { login: "password", password: MOCK_PASSWORD }), connected);
		expect(asked.map(request => request.text)).toEqual(['{"target":"peer-stage"}']);
	});

	it("every attempt says it again, for the certificate it then has", async () => {
		deployment.certificates = VAULT;
		const first = await withCertificate("vault-ada");
		setIdentity(first.files, first.info, "signed");
		const session = open(PROD);
		await waitFor(session, connected);
		const second = await withCertificate("vault-ada");
		setIdentity(second.files, second.info, "signed");
		session.connect();
		await waitFor(session, connected);
		expect(asked.map(request => request.body)).toEqual([
			{ target: "peer-prod", ...first.claim },
			{ target: "peer-prod", ...second.claim },
		]);
	});

	it("a certificate renewed while the ticket was on its way: another ticket is asked for, naming the one that logs in", async () => {
		deployment.certificates = VAULT;
		const first = await withCertificate("vault-ada");
		setIdentity(first.files, first.info, "signed");
		const second = await withCertificate("vault-ada");
		meanwhile = () => setIdentity(second.files, second.info, "signed");
		await waitFor(open(PROD), connected);
		expect(asked.map(request => request.body)).toEqual([
			{ target: "peer-prod", ...first.claim },
			{ target: "peer-prod", ...second.claim },
		]);
		expect(opened).toEqual([{ url: "wss://ssh.example/api/v1/relay?target=peer-prod&ticket=ticket-2", identity: second.files }]);
	});

	it("a key removed while the ticket was on its way is not used", async () => {
		const own = await withCertificate("my-own");
		importKey(own.files, own.info);
		meanwhile = clearIdentity;
		const state = await waitFor(open(PROD), ended);
		expect(state.error).toMatchObject({ local: "no_identity" });
		expect(opened).toEqual([]);
	});

	it("without a sign-in there is no ticket request, and the address says nothing of the certificate", async () => {
		deployment.jwt = null;
		const own = await withCertificate("my-own");
		importKey(own.files, own.info);
		await waitFor(open(PROD), connected);
		expect(asked).toEqual([]);
		expect(opened[0].url).toBe("wss://ssh.example/api/v1/relay?target=peer-prod");
	});
});
