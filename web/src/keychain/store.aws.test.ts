/**
 * The store with KEYCHAIN_DRIVER=aws: the AWS keychain only when chosen and only for someone AWS lets in (never a
 * browser or Vault keychain instead), and its credentials dropped at sign-out and when the page is left.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { authStore } from "../auth/signIn";
import type { KeychainConfig } from "../config";
import { ADA_TOKEN, FAKE_AWS, FakeAws } from "./drivers/aws/fakeAws";
import { ownerOf } from "../lib/connections";
import { keychainWords } from "./words";
import { credentialFor, followKeychain, keychainService, keychainStore, refreshKeychain, saveIdentity, scopeOf } from "./store";

const deployment = vi.hoisted(() => ({ keychain: { driver: "aws", autoLockMinutes: 15 } as KeychainConfig, token: "" }));
vi.mock("../auth/signIn", async original => ({
	...(await original<typeof import("../auth/signIn")>()),
	certificatesFrom: () => null,
	keychainConfig: () => deployment.keychain,
	bearerToken: async () => deployment.token,
}));

const PASSWORD = "correct horse battery staple";
const settled = () => new Promise<void>(resolve => setTimeout(resolve, 10));
let aws: FakeAws;
let pagehide: (() => void) | null = null;
const lookedAtAgain: Array<() => void> = [];

async function as(status: "off" | "signed_in" | "signed_out", user = ""): Promise<void> {
	authStore.patch({ status, user });
	await settled();
	await vi.waitFor(() => expect(keychainStore.get().status).not.toBe("checking"));
}

beforeAll(() => {
	vi.stubGlobal("addEventListener", (type: string, listener: () => void) => {
		if (type === "pagehide") pagehide = listener;
		if (type === "visibilitychange") lookedAtAgain.push(listener);
	});
	followKeychain();
});
beforeEach(async () => {
	aws = new FakeAws();
	vi.stubGlobal("fetch", aws.fetcher);
	deployment.keychain = { driver: "aws", autoLockMinutes: 15, aws: FAKE_AWS };
	deployment.token = ADA_TOKEN;
	await as("signed_out");
});
afterEach(() => {
	vi.useRealTimers();
});

describe("the AWS keychain in the page", () => {
	it("is there for a signed-in person AWS lets in, and says where it is", async () => {
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "available", driver: "aws", capabilities: { operatorReadable: true, hostsDocument: false } });
		expect(keychainService()).toBe(true);
		await saveIdentity({ label: "Root", user: "root", password: PASSWORD });
		expect(keychainStore.get().index.identities.map(identity => identity.label)).toEqual(["Root"]);
		expect(keychainWords("aws").passwordHint).toContain("AWS administrators");
	});

	it("is none for someone AWS refuses, without sign-in, and when the relay's settings are incomplete; never another keychain", async () => {
		deployment.token = "not-a-token";
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		await as("off");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		deployment.keychain = { driver: "aws", autoLockMinutes: 15 };
		deployment.token = ADA_TOKEN;
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get()).toMatchObject({ status: "off", driver: null });
		expect(aws.sent.filter(request => request.service === "secretsmanager")).toHaveLength(0);
	});

	it("is never chosen by auto, even with AWS settings", async () => {
		deployment.keychain = { driver: "auto", autoLockMinutes: 15, aws: FAKE_AWS };
		await as("signed_in", "ada@example.test");
		expect(keychainStore.get().driver).not.toBe("aws");
		expect(aws.sent).toHaveLength(0);
	});

	it("drops the credentials at sign-out and when the page is left", async () => {
		await as("signed_in", "ada@example.test");
		await refreshKeychain();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(1);
		pagehide?.();
		await refreshKeychain();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
		await as("signed_out");
		expect(keychainStore.get().status).toBe("off");
		await as("signed_in", "ada@example.test");
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(3);
	});

	it("drops this tab's credentials after the auto-lock's minutes without use, and stays shown", async () => {
		deployment.keychain = { driver: "aws", autoLockMinutes: 1, aws: FAKE_AWS };
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await vi.waitFor(() => expect(keychainStore.get().status).toBe("available"));
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(1);
		await vi.advanceTimersByTimeAsync(50_000);
		await refreshKeychain();
		await vi.advanceTimersByTimeAsync(50_000);
		await refreshKeychain();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(1);
		await vi.advanceTimersByTimeAsync(61_000);
		expect(keychainStore.get().status).toBe("available");
		await refreshKeychain();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
	});

	it("drops the credentials when the page is looked at again after the deadline (sleep, throttled tab)", async () => {
		deployment.keychain = { driver: "aws", autoLockMinutes: 1, aws: FAKE_AWS };
		vi.useFakeTimers({ toFake: ["Date"] });
		await as("signed_in", "ada@example.test");
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(1);
		vi.setSystemTime(Date.now() + 61_000);
		for (const listener of lookedAtAgain) listener();
		await refreshKeychain();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
	});

	it("automatic reconnects and another tab's change do not put off the auto-lock; after it, they exchange the token afresh and keep nothing", async () => {
		deployment.keychain = { driver: "aws", autoLockMinutes: 1, aws: FAKE_AWS };
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await vi.waitFor(() => expect(keychainStore.get().status).toBe("available"));
		const { id } = await saveIdentity({ label: "Root", user: "root", password: PASSWORD });
		const ref = { id, label: "Root" };
		const exchanges = () => aws.count("AssumeRoleWithWebIdentity");
		expect(exchanges()).toBe(1);
		// Before the deadline an automatic read uses what is held, and does not count as use.
		await vi.advanceTimersByTimeAsync(40_000);
		expect(await credentialFor(ref, { automatic: true })).toMatchObject({ password: PASSWORD });
		await vi.advanceTimersByTimeAsync(15_000);
		await credentialFor(ref, { automatic: true });
		expect(exchanges()).toBe(1);
		// The deadline counts from the save, not from the reconnects: the credentials go at one minute.
		await vi.advanceTimersByTimeAsync(6_000);
		await credentialFor(ref, { automatic: true });
		expect(exchanges()).toBe(2);
		// That read kept nothing and armed nothing: the next one exchanges again.
		await credentialFor(ref, { automatic: true });
		expect(exchanges()).toBe(3);
		// What the person does counts again: held until the next deadline.
		await credentialFor(ref);
		await credentialFor(ref);
		expect(exchanges()).toBe(4);
		await vi.advanceTimersByTimeAsync(61_000);
		await credentialFor(ref);
		expect(exchanges()).toBe(5);
	});

	it("another tab's change read again does not put off the auto-lock either", async () => {
		deployment.keychain = { driver: "aws", autoLockMinutes: 1, aws: FAKE_AWS };
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		await vi.waitFor(() => expect(keychainStore.get().status).toBe("available"));
		const other = new BroadcastChannel(`shellsetu-keychain-aws-${await scopeOf(ownerOf(authStore.get()) ?? "")}`);
		const changed = async () => {
			const reads = aws.count("GetSecretValue");
			other.postMessage({ type: "changed" });
			await vi.waitFor(() => expect(aws.count("GetSecretValue")).toBeGreaterThan(reads));
			await vi.advanceTimersByTimeAsync(10);
		};
		try {
			await vi.advanceTimersByTimeAsync(50_000);
			await changed();
			expect(aws.count("AssumeRoleWithWebIdentity")).toBe(1);
			// Had the reread counted as use, the credentials would still be held at 61 s.
			await vi.advanceTimersByTimeAsync(11_000);
			await refreshKeychain();
			expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
		} finally {
			other.close();
		}
	});
});
