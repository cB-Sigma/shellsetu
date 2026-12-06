/**
 * The store with KEYCHAIN_DRIVER=gcp: the GCP keychain only when chosen and only for someone Google lets in (never a
 * browser or Vault keychain instead), its token dropped at sign-out and when the page is left, and another tab's save
 * read again. The rest of what a cloud keychain does in the page is the AWS keychain's too (store.aws.test.ts).
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { authStore } from "../auth/signIn";
import type { KeychainConfig } from "../config";
import { ADA_SUB, ADA_TOKEN, FAKE_GCP, FakeGcp, GRACE_TOKEN } from "./drivers/gcp/fakeGcp";
import { secretIdOf } from "./drivers/gcp/gcp";
import { ownerOf } from "../lib/connections";
import { keychainWords } from "./words";
import { keychainService, keychainStore, followKeychain, refreshKeychain, saveIdentity, scopeOf } from "./store";

const deployment = vi.hoisted((): { keychain: KeychainConfig; token: string } => ({ keychain: { driver: "gcp", autoLockMinutes: 15 }, token: "" }));
vi.mock("../auth/signIn", async original => ({
	...(await original<typeof import("../auth/signIn")>()),
	certificatesFrom: () => null,
	keychainConfig: () => deployment.keychain,
	bearerToken: async () => deployment.token,
}));

const PASSWORD = "correct horse battery staple";
const ADA = "ada@example.test";
const settled = () =>
	new Promise<void>(resolve => {
		setTimeout(resolve, 10);
	});
let gcp: FakeGcp;
let pagehide: (() => void) | null = null;

async function as(status: "off" | "signed_in" | "signed_out", user = ""): Promise<void> {
	authStore.patch({ status, user });
	await settled();
	await vi.waitFor(() => expect(keychainStore.get().status).not.toBe("checking"));
}

beforeAll(() => {
	vi.stubGlobal("addEventListener", (type: string, listener: () => void) => {
		if (type === "pagehide") pagehide = listener;
	});
	followKeychain();
});
beforeEach(async () => {
	gcp = new FakeGcp();
	gcp.provision(ADA_SUB, await secretIdOf(FAKE_GCP.secretPrefix, ADA_SUB));
	vi.stubGlobal("fetch", gcp.fetcher);
	deployment.keychain = { driver: "gcp", autoLockMinutes: 15, gcp: FAKE_GCP };
	deployment.token = ADA_TOKEN;
	await as("signed_out");
});
afterEach(() => {
	vi.useRealTimers();
});

describe("the GCP keychain in the page", () => {
	it("is there for a signed-in person Google lets in, and says where it is", async () => {
		await as("signed_in", ADA);
		expect(keychainStore.get()).toMatchObject({ status: "available", driver: "gcp", capabilities: { operatorReadable: true, hostsDocument: false, lock: false } });
		expect(keychainService()).toBe(true);
		await saveIdentity({ label: "Root", user: "root", password: PASSWORD });
		expect(keychainStore.get().index.identities.map(identity => identity.label)).toEqual(["Root"]);
		expect(keychainWords("gcp").passwordHint).toContain("Google Cloud administrators");
	});

	it("is none for someone not provisioned, without sign-in, and when the relay's settings are incomplete; never another keychain", async () => {
		deployment.token = GRACE_TOKEN;
		await as("signed_in", "grace@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		await as("off");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		deployment.keychain = { driver: "gcp", autoLockMinutes: 15 };
		deployment.token = ADA_TOKEN;
		const sent = gcp.sent.length;
		await as("signed_in", ADA);
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		expect(gcp.sent).toHaveLength(sent);
		expect(gcp.count("add")).toBe(0);
	});

	it("is never chosen by auto, even with GCP settings", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 15, gcp: FAKE_GCP };
		await as("signed_in", ADA);
		expect(keychainStore.get().driver).not.toBe("gcp");
		expect(gcp.sent).toHaveLength(0);
	});

	it("drops the token at sign-out and when the page is left", async () => {
		await as("signed_in", ADA);
		await refreshKeychain();
		expect(gcp.count("sts")).toBe(1);
		pagehide?.();
		await refreshKeychain();
		expect(gcp.count("sts")).toBe(2);
		await as("signed_out");
		expect(keychainStore.get().status).toBe("off");
		await as("signed_in", ADA);
		expect(gcp.count("sts")).toBe(3);
	});

	it("reads the keychain again when another tab of the person's saved", async () => {
		await as("signed_in", ADA);
		const other = new BroadcastChannel(`shellsetu-keychain-gcp-${await scopeOf(ownerOf(authStore.get()) ?? "")}`);
		try {
			const secret = gcp.secrets.get(await secretIdOf(FAKE_GCP.secretPrefix, ADA_SUB));
			secret?.versions.push({ text: JSON.stringify({ v: 1, seq: 1, index: { v: 1, keys: [], identities: [{ id: "otherdevice000000000", label: "From the other tab", user: "root", kind: "password" }] }, keys: {}, identities: { otherdevice000000000: { v: 1, password: PASSWORD } } }), state: "ENABLED" });
			other.postMessage({ type: "changed" });
			await vi.waitFor(() => expect(keychainStore.get().index.identities.map(identity => identity.label)).toEqual(["From the other tab"]));
		} finally {
			other.close();
		}
	});
});
