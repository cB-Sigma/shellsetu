import { beforeEach, describe, expect, it } from "vitest";
import { ADA, FakeVault, FAKE_SETTINGS, GRACE } from "../keychain/fakeVault";
import { addIdentity, type KeychainEnv } from "../keychain/keychain";
import { KeychainError } from "../keychain/vault";
import { withHost, type PersonalHost } from "./model";
import { browserKey, browserStorage, keychainStorage } from "./storage";

const host = (address: string, name = address, more: Partial<PersonalHost> = {}): PersonalHost => ({ address, name, at: 1, ...more });

function memory(initial: Record<string, string> = {}) {
	const data = new Map(Object.entries(initial));
	return {
		data,
		getItem: (key: string) => data.get(key) ?? null,
		setItem: (key: string, value: string) => void data.set(key, value),
		removeItem: (key: string) => void data.delete(key),
	};
}

describe("in the browser", () => {
	it("keeps one list per signed-in person, and one where there is no sign-in", async () => {
		const storage = memory();
		await browserStorage("ada@example.test", storage).update(hosts => withHost(hosts, host("192.0.2.1", "a")));
		await browserStorage("", storage).update(hosts => withHost(hosts, host("192.0.2.2", "b")));
		expect([...storage.data.keys()].sort()).toEqual(["shellsetu.personal.v1", "shellsetu.personal.v1:ada@example.test"]);
		expect(browserKey("")).toBe("shellsetu.personal.v1");
		expect(await browserStorage("ada@example.test", storage).load()).toEqual([host("192.0.2.1", "a")]);
		expect(await browserStorage("grace@example.test", storage).load()).toEqual([]);
		expect(JSON.parse(storage.data.get("shellsetu.personal.v1")!)).toEqual({ v: 1, hosts: [host("192.0.2.2", "b")] });
	});

	it("stores only the known fields and removes the key with the last entry", async () => {
		const storage = memory();
		const browser = browserStorage("", storage);
		await browser.update(() => [{ ...host("192.0.2.1", "a"), password: "hunter2" } as PersonalHost]);
		expect(storage.data.get("shellsetu.personal.v1")).not.toContain("hunter2");
		await browser.update(() => []);
		expect(storage.data.size).toBe(0);
	});

	it("survives storage that is scribbled over, blocked or full", async () => {
		for (const text of ["{", "null", "[]", '{"hosts":7}', '{"hosts":[{"address":"localhost","name":"x"},{"address":"192.0.2.1","name":"ok","at":1}]}']) {
			const hosts = await browserStorage("", memory({ "shellsetu.personal.v1": text })).load();
			expect(hosts.length, text).toBeLessThanOrEqual(1);
		}
		expect(await browserStorage("", null).load()).toEqual([]);
		const blocked = {
			getItem: () => {
				throw new Error("blocked");
			},
			setItem: () => {
				throw new Error("full");
			},
			removeItem: () => {
				throw new Error("blocked");
			},
		};
		expect(await browserStorage("", blocked).load()).toEqual([]);
		// The change still comes back, so the page shows it for as long as it lives.
		expect(await browserStorage("", blocked).update(() => [host("192.0.2.1")])).toEqual([host("192.0.2.1")]);
	});

	it("lets a change stop", async () => {
		const storage = memory();
		await expect(
			browserStorage("", storage).update(() => {
				throw new Error("no");
			}),
		).rejects.toThrow("no");
		expect(storage.data.size).toBe(0);
	});
});

describe("in the keychain", () => {
	let vault: FakeVault;
	const envFor = (jwt: string | null): KeychainEnv => ({ settings: FAKE_SETTINGS, fetcher: vault.fetcher, token: async () => jwt });
	const ada = () => keychainStorage(() => envFor("ada-jwt"));

	beforeEach(() => {
		vault = new FakeVault();
	});

	/** Every operation ends with no token alive: what was logged in was revoked. */
	function expectNoTokenLeft(): void {
		expect(vault.live.size).toBe(0);
		expect(vault.revoked).toBe(vault.logins);
	}

	it("is one document in the person's own folder, beside the index, written with check-and-set", async () => {
		expect(await ada().load()).toEqual([]);
		expect(await ada().update(hosts => withHost(hosts, host("192.0.2.1", "a", { user: "deploy" })))).toEqual([host("192.0.2.1", "a", { user: "deploy" })]);
		expect(vault.folder(ADA)).toEqual({ hosts: { v: 1, hosts: [host("192.0.2.1", "a", { user: "deploy" })] } });
		expect(vault.folder(GRACE)).toEqual({});
		const writes = vault.sent.filter(sent => sent.method === "POST" && sent.path.includes("/data/"));
		expect(writes).toHaveLength(1);
		expect(writes[0].path).toBe(`secret/data/shellsetu/${ADA}/hosts`);
		expect(writes[0].body).toMatchObject({ options: { cas: 0 } });
		await ada().update(hosts => withHost(hosts, host("192.0.2.2", "b")));
		expect(vault.sent.filter(sent => sent.method === "POST" && sent.path.includes("/data/")).at(-1)?.body).toMatchObject({ options: { cas: 1 } });
		expect(await ada().load()).toEqual([host("192.0.2.1", "a", { user: "deploy" }), host("192.0.2.2", "b")]);
		expectNoTokenLeft();
	});

	it("is one login per operation, revoked after, also when the operation fails", async () => {
		await ada().load();
		expect(vault.sent.map(sent => `${sent.method} ${sent.path}`)).toEqual(["POST auth/jwt/login", `GET secret/data/shellsetu/${ADA}/hosts`, "POST auth/token/revoke-self"]);
		expect(vault.logins).toBe(1);
		await ada().update(hosts => hosts);
		expect(vault.logins).toBe(2);
		vault.failing.push({ method: "POST", part: "/hosts", status: 500 });
		await expect(ada().update(hosts => withHost(hosts, host("192.0.2.1")))).rejects.toBeInstanceOf(KeychainError);
		await expect(
			ada().update(() => {
				throw new Error("stop");
			}),
		).rejects.toThrow("stop");
		expectNoTokenLeft();
	});

	it("starts again from what another device wrote in between, and gives up after five tries", async () => {
		let meddled = 0;
		vault.before = sent => {
			if (sent.method !== "POST" || !sent.path.endsWith("/hosts") || meddled > 0) return;
			meddled++;
			vault.secrets.set(`shellsetu/${ADA}/hosts`, { version: 7, data: { v: 1, hosts: [host("192.0.2.9", "theirs")] } });
		};
		expect(await ada().update(hosts => withHost(hosts, host("192.0.2.1", "mine")))).toEqual([host("192.0.2.9", "theirs"), host("192.0.2.1", "mine")]);
		expect(vault.sent.filter(sent => sent.method === "POST" && sent.path.endsWith("/hosts")).at(-1)?.body).toMatchObject({ options: { cas: 7 } });

		let version = 100;
		vault.before = sent => {
			if (sent.method === "POST" && sent.path.endsWith("/hosts")) vault.secrets.set(`shellsetu/${ADA}/hosts`, { version: ++version, data: { v: 1, hosts: [] } });
		};
		await expect(ada().update(hosts => withHost(hosts, host("192.0.2.2")))).rejects.toMatchObject({ reason: "conflict" });
		expect(version).toBe(105);
		expectNoTokenLeft();
	});

	it("checks what Vault answers, and leaves the keychain's index alone", async () => {
		await addIdentity(envFor("ada-jwt"), { label: "Lab", user: "deploy", password: "correct horse" });
		const index = structuredClone(vault.index(ADA));
		vault.secrets.set(`shellsetu/${ADA}/hosts`, { version: 3, data: { v: 1, hosts: [{ address: "192.0.2.1", name: "ok", at: 1, password: "hunter2" }, { address: "localhost", name: "bad" }, "junk"] } });
		expect(await ada().load()).toEqual([host("192.0.2.1", "ok")]);
		await ada().update(hosts => withHost(hosts, host("192.0.2.2", "b")));
		expect(JSON.stringify(vault.folder(ADA).hosts)).not.toContain("hunter2");
		expect(vault.index(ADA)).toEqual(index);
		// And the other way round: a write of the index does not touch the list.
		await addIdentity(envFor("ada-jwt"), { label: "Other", user: "root", password: "correct horse" });
		expect(vault.folder(ADA).hosts).toEqual({ v: 1, hosts: [host("192.0.2.1", "ok"), host("192.0.2.2", "b")] });
	});

	it("says so when Vault cannot be used", async () => {
		vault.offline = true;
		await expect(ada().load()).rejects.toMatchObject({ reason: "unreachable" });
		vault.offline = false;
		await expect(keychainStorage(() => envFor(null)).load()).rejects.toMatchObject({ reason: "sign_in" });
		vault.policy = false;
		await expect(ada().load()).rejects.toMatchObject({ reason: "refused" });
		expect(vault.live.size).toBe(0);
	});
});
