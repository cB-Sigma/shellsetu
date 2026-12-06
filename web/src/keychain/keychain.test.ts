import { beforeEach, describe, expect, it } from "vitest";
import { addIdentity, addKey, fetchCredential, open, probe, remove, removeOrphans, rename, type KeychainEnv } from "./keychain";
import { LIMITS } from "./model";
import { ADA, FakeVault, FAKE_SETTINGS } from "./fakeVault";
import { KeychainError, kvRead, kvWrite, login, withVault, type KeychainSettings } from "./vault";

const settings: KeychainSettings = FAKE_SETTINGS;
const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const CERTIFICATE = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ example\n";
const FINGERPRINT = `SHA256:${"a".repeat(43)}`;
const PASSWORD = "correct horse battery staple";

let vault: FakeVault;
let env: KeychainEnv;
const envFor = (jwt: string | null): KeychainEnv => ({ settings, fetcher: vault.fetcher, token: async () => jwt });
const newKey = (label = "Laptop") => ({ label, privateKey: KEY, type: "ssh-ed25519", fingerprint: FINGERPRINT, encrypted: false });

beforeEach(() => {
	vault = new FakeVault();
	env = envFor("ada-jwt");
});

/** Every operation ends with no token alive: what was logged in was revoked. */
function expectNoTokenLeft(): void {
	expect(vault.live.size).toBe(0);
	expect(vault.revoked).toBe(vault.logins);
}

describe("a visit to Vault", () => {
	it("logs in with the person's sign-in token, and revokes the Vault token when the operation is over", async () => {
		const seen = await withVault(settings, async () => "ada-jwt", vault.fetcher, async session => {
			expect(vault.live.size).toBe(1);
			return session.entityId;
		});
		expect(seen).toBe(ADA);
		expect(vault.sent.map(sent => `${sent.method} ${sent.path}`)).toEqual(["POST auth/jwt/login", "POST auth/token/revoke-self"]);
		expect(vault.sent[0].body).toEqual({ role: "example-role", jwt: "ada-jwt" });
		// The sign-in token goes in the login's body only; the Vault token in a header only, never in an address.
		expect(vault.sent[1].token).toBe("hvs.token-1");
		expect(vault.sent.map(sent => sent.path).join(" ")).not.toMatch(/hvs\.|ada-jwt/);
		// No cookie ever goes to Vault.
		expect([...vault.credentials]).toEqual(["omit"]);
		expectNoTokenLeft();
	});

	it("revokes the token when the operation fails, too", async () => {
		await expect(
			withVault(settings, async () => "ada-jwt", vault.fetcher, async () => {
				throw new Error("the operation failed");
			}),
		).rejects.toThrow("the operation failed");
		expectNoTokenLeft();
	});

	it("uses a new token for every operation", async () => {
		await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		await open(env);
		await fetchCredential(env, vault.index().identities[0].id);
		expect(vault.logins).toBe(3);
		expect(new Set(vault.sent.filter(sent => sent.token).map(sent => sent.token)).size).toBe(3);
		expectNoTokenLeft();
	});

	it("needs a sign-in, and says what Vault said when the login is refused", async () => {
		await expect(open(envFor(null))).rejects.toMatchObject({ reason: "sign_in" });
		await expect(open(envFor("someone-else"))).rejects.toThrow("Vault refused the sign-in: error validating token");
		expect(vault.sent.filter(sent => sent.path !== "auth/jwt/login")).toEqual([]);
	});

	it("says so when Vault cannot be reached", async () => {
		vault.offline = true;
		await expect(open(env)).rejects.toMatchObject({ reason: "unreachable" });
	});

	it("refuses an entity ID that could not be a folder name", async () => {
		vault.people.set("odd-jwt", "../../sys");
		const session = await login(settings, "odd-jwt", vault.fetcher);
		expect(session.entityId).toBe("");
		expect(await probe(envFor("odd-jwt"))).toEqual({ available: false });
	});
});

describe("whether there is a keychain", () => {
	it("is yes when the person may use their own folder, and the list comes with the answer", async () => {
		await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		vault.sent.length = 0;
		const answer = await probe(env);
		expect(answer).toMatchObject({ available: true, index: { identities: [{ label: "One", user: "root", kind: "password" }] } });
		expect(vault.sent.map(sent => `${sent.method} ${sent.path}`)).toEqual(["POST auth/jwt/login", "POST sys/capabilities-self", `GET secret/data/shellsetu/${ADA}/index`, "POST auth/token/revoke-self"]);
		expect(vault.sent[1].body).toEqual({ paths: [`secret/data/shellsetu/${ADA}/index`, `secret/metadata/shellsetu/${ADA}/keys/probe`] });
		expectNoTokenLeft();
	});

	it("is no, without an error and without touching the mount, on a Vault that was never set up for it", async () => {
		vault.policy = false;
		expect(await probe(env)).toEqual({ available: false });
		expect(vault.sent.some(sent => sent.path.startsWith("secret/"))).toBe(false);
		expectNoTokenLeft();
	});

	it("is no when Vault cannot be reached, refuses the login, or the person is not signed in", async () => {
		vault.offline = true;
		expect(await probe(env)).toEqual({ available: false });
		vault.offline = false;
		expect(await probe(envFor("someone-else"))).toEqual({ available: false });
		expect(await probe(envFor(null))).toEqual({ available: false });
		expectNoTokenLeft();
	});

	it("is no when Vault answers the question with something else, and the token is still revoked", async () => {
		vault.failing.push({ method: "POST", part: "sys/capabilities-self", status: 403 });
		expect(await probe(env)).toEqual({ available: false });
		expectNoTokenLeft();
	});

	it("is no when only a part of what the keychain needs is allowed", async () => {
		const real = vault.fetcher;
		const readOnly: typeof fetch = async (input, init) => {
			const response = await real(input, init);
			if (!String(input).endsWith("sys/capabilities-self")) return response;
			const body = (await response.json()) as { data: Record<string, string[]> };
			for (const path of Object.keys(body.data)) body.data[path] = body.data[path].filter(capability => capability === "read" || capability === "list");
			return new Response(JSON.stringify(body));
		};
		expect(await probe({ ...env, fetcher: readOnly })).toEqual({ available: false });
	});
});

describe("keys and identities", () => {
	it("keeps a password identity as a line in the index and its password apart", async () => {
		const { identity, index } = await addIdentity(env, { label: "Database servers", user: "deploy", password: PASSWORD });
		expect(identity).toMatchObject({ label: "Database servers", user: "deploy", kind: "password" });
		expect(identity.id).toMatch(/^[a-z0-9]{20}$/);
		expect(index.identities).toEqual([identity]);
		expect(vault.folder()).toEqual({
			index: { v: 1, keys: [], identities: [identity] },
			[`identities/${identity.id}`]: { v: 1, password: PASSWORD },
		});
		// The index, which is what listing reads, holds nothing secret.
		expect(JSON.stringify(vault.index())).not.toContain(PASSWORD);
		expectNoTokenLeft();
	});

	it("keeps a key exactly as it was imported, with its certificate, and an identity that uses it", async () => {
		const { key } = await addKey(env, { ...newKey(), certificate: CERTIFICATE, encrypted: true });
		const { identity } = await addIdentity(env, { label: "Web", user: "root", key: key.id });
		expect(key).toEqual({ id: key.id, label: "Laptop", type: "ssh-ed25519", fingerprint: FINGERPRINT, certificate: true, encrypted: true });
		expect(vault.folder()[`keys/${key.id}`]).toEqual({ v: 1, privateKey: KEY, certificate: CERTIFICATE });
		// An identity that logs in with a key has no secret of its own.
		expect(Object.keys(vault.folder()).sort()).toEqual(["index", `keys/${key.id}`].sort());
		expect(vault.index().identities).toEqual([{ id: identity.id, label: "Web", user: "root", kind: "key", key: key.id }]);
		expect(JSON.stringify(vault.index())).not.toContain("PRIVATE KEY");
	});

	it("never stores a passphrase: there is no place for one", async () => {
		await addKey(env, { ...newKey(), encrypted: true, ...({ passphrase: "open sesame" } as object) });
		expect(JSON.stringify([...vault.secrets])).not.toContain("open sesame");
		expect(JSON.stringify(vault.sent)).not.toContain("open sesame");
	});

	it("lists without reading a secret", async () => {
		const { key } = await addKey(env, newKey());
		await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		await addIdentity(env, { label: "Two", user: "deploy", key: key.id });
		vault.sent.length = 0;
		const { index, orphans } = await open(env);
		expect(index.keys).toHaveLength(1);
		expect(index.identities.map(identity => identity.label)).toEqual(["One", "Two"]);
		expect(orphans).toEqual([]);
		const reads = vault.sent.filter(sent => sent.method === "GET").map(sent => sent.path);
		expect(reads).toEqual([`secret/data/shellsetu/${ADA}/index`, `secret/metadata/shellsetu/${ADA}/keys/?list=true`, `secret/metadata/shellsetu/${ADA}/identities/?list=true`]);
		expectNoTokenLeft();
	});

	it("an empty keychain is empty, not an error", async () => {
		expect(await open(env)).toEqual({ index: { keys: [], identities: [] }, orphans: [] });
	});

	it("renames by writing the index only", async () => {
		const { identity } = await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		vault.sent.length = 0;
		const index = await rename(env, "identities", identity.id, "Renamed");
		expect(index.identities[0].label).toBe("Renamed");
		expect(vault.index().identities[0].label).toBe("Renamed");
		expect(vault.sent.some(sent => sent.path.includes("/identities/"))).toBe(false);
		await expect(rename(env, "identities", "a".repeat(20), "Other")).rejects.toMatchObject({ reason: "missing" });
		await expect(rename(env, "identities", identity.id, " ")).rejects.toMatchObject({ reason: "invalid" });
	});

	it("deletes the line and the secret with every version; a key's identities stay and say what is missing", async () => {
		const { key } = await addKey(env, newKey());
		const { identity } = await addIdentity(env, { label: "Web", user: "root", key: key.id });
		const password = await addIdentity(env, { label: "Pw", user: "root", password: PASSWORD });
		await remove(env, "keys", key.id);
		expect(vault.folder()[`keys/${key.id}`]).toBeUndefined();
		expect(vault.index().keys).toEqual([]);
		expect(vault.index().identities.map(entry => entry.id)).toEqual([identity.id, password.identity.id]);
		await expect(fetchCredential(env, identity.id)).rejects.toMatchObject({ reason: "key_missing" });
		await remove(env, "identities", password.identity.id);
		expect(Object.keys(vault.folder())).toEqual(["index"]);
		await expect(fetchCredential(env, password.identity.id)).rejects.toMatchObject({ reason: "missing" });
		expectNoTokenLeft();
	});

	it("refuses what a keychain does not keep, before anything is sent", async () => {
		const sentBefore = vault.sent.length;
		await expect(addKey(env, { ...newKey(), privateKey: "ssh-ed25519 AAAA public" })).rejects.toThrow("That is not a private key.");
		await expect(addKey(env, { ...newKey(), privateKey: `${KEY}${"A".repeat(LIMITS.keyText)}` })).rejects.toThrow(/too large/);
		await expect(addKey(env, { ...newKey(), certificate: "not a certificate" })).rejects.toThrow("That is not an SSH certificate.");
		await expect(addKey(env, { ...newKey(), fingerprint: "MD5:00:11" })).rejects.toMatchObject({ reason: "invalid" });
		await expect(addIdentity(env, { label: "One", user: "not a user", password: PASSWORD })).rejects.toMatchObject({ reason: "invalid" });
		await expect(addIdentity(env, { label: "One", user: "root", password: "" })).rejects.toMatchObject({ reason: "invalid" });
		await expect(addIdentity(env, { label: "One", user: "root", password: "x".repeat(LIMITS.password + 1) })).rejects.toMatchObject({ reason: "invalid" });
		await expect(addIdentity(env, { label: "x".repeat(65), user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "invalid" });
		expect(vault.sent).toHaveLength(sentBefore);
	});

	it("refuses a label that is taken, a key that is gone, and more than a keychain holds, leaving nothing behind", async () => {
		await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		await expect(addIdentity(env, { label: "one", user: "deploy", password: "another password" })).rejects.toThrow("Another identity is already called “one”.");
		await expect(addIdentity(env, { label: "Two", user: "root", key: "b".repeat(20) })).rejects.toMatchObject({ reason: "key_missing" });
		// The password that was written for the refused identity is gone again.
		expect(Object.keys(vault.folder())).toHaveLength(2);
		expect(JSON.stringify(vault.folder())).not.toContain("another password");

		const full = Array.from({ length: LIMITS.keys }, (_, n) => ({ id: `k${String(n).padStart(19, "0")}`, label: `Key ${n}`, type: "ssh-ed25519", fingerprint: FINGERPRINT, certificate: false, encrypted: false }));
		vault.secrets.set(`shellsetu/${ADA}/index`, { version: 7, data: { v: 1, keys: full, identities: [] } });
		await expect(addKey(env, newKey("One too many"))).rejects.toThrow("A keychain holds 100 keys at most.");
		expect(Object.keys(vault.folder()).filter(path => path.startsWith("keys/"))).toEqual([]);
		expectNoTokenLeft();
	});
});

describe("two tabs", () => {
	it("do not overwrite each other: the index is written with check-and-set and read again after a conflict", async () => {
		// While this tab is between reading and writing the index, another tab adds an identity of its own.
		let interfered = false;
		vault.before = sent => {
			if (interfered || sent.method !== "POST" || !sent.path.endsWith("/index")) return;
			interfered = true;
			const other = { id: "o".repeat(20), label: "From the other tab", user: "ops", kind: "password" };
			vault.secrets.set(`shellsetu/${ADA}/index`, { version: 1, data: { v: 1, keys: [], identities: [other] } });
		};
		const { index } = await addIdentity(env, { label: "Mine", user: "root", password: PASSWORD });
		expect(index.identities.map(identity => identity.label)).toEqual(["From the other tab", "Mine"]);
		expect(vault.index().identities.map(identity => identity.label)).toEqual(["From the other tab", "Mine"]);
		const writes = vault.sent.filter(sent => sent.method === "POST" && sent.path.endsWith("/index")).map(sent => (sent.body as { options: { cas: number } }).options.cas);
		expect(writes).toEqual([0, 1]);
		expectNoTokenLeft();
	});

	it("give up after a few conflicts without leaving the secret behind", async () => {
		let version = 0;
		vault.before = sent => {
			if (sent.method === "POST" && sent.path.endsWith("/index")) vault.secrets.set(`shellsetu/${ADA}/index`, { version: (version += 2), data: { v: 1, keys: [], identities: [] } });
		};
		await expect(addIdentity(env, { label: "Mine", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "conflict" });
		expect(Object.keys(vault.folder())).toEqual(["index"]);
		expectNoTokenLeft();
	});

	it("a secret is only ever written where there is none (cas 0)", async () => {
		await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		const write = vault.sent.find(sent => sent.method === "POST" && sent.path.includes("/identities/"));
		expect((write?.body as { options: unknown }).options).toEqual({ cas: 0 });
		const session = await login(settings, "ada-jwt", vault.fetcher);
		const path = Object.keys(vault.folder()).find(name => name.startsWith("identities/"))!;
		await expect(kvWrite(session, path, { password: "overwritten" }, 0)).rejects.toMatchObject({ reason: "conflict" });
		expect((await kvRead(session, path))?.data).toEqual({ v: 1, password: PASSWORD });
	});
});

describe("what an interrupted save leaves behind", () => {
	it("is found when the keychain is opened, and removed on request", async () => {
		const { identity } = await addIdentity(env, { label: "One", user: "root", password: PASSWORD });
		// A save whose index write never happened, and one whose clean-up failed too.
		vault.failing.push({ method: "POST", part: "/index", status: 500 }, { method: "DELETE", part: "/identities/", status: 500 });
		await expect(addIdentity(env, { label: "Two", user: "root", password: "left behind" })).rejects.toMatchObject({ reason: "refused" });
		vault.failing.length = 0;
		const { index, orphans } = await open(env);
		expect(index.identities.map(entry => entry.id)).toEqual([identity.id]);
		expect(orphans).toHaveLength(1);
		expect(orphans[0].kind).toBe("identities");
		// Something listed that is not an ID, or a folder, is not an entry and is left alone.
		vault.secrets.set(`shellsetu/${ADA}/identities/not-an-id`, { version: 1, data: {} });
		expect((await open(env)).orphans).toHaveLength(1);
		await removeOrphans(env, [...orphans, { kind: "identities", id: identity.id }]);
		expect(JSON.stringify(vault.folder())).not.toContain("left behind");
		// The entry the index names was not touched, though it was asked for.
		expect(vault.folder()[`identities/${identity.id}`]).toEqual({ v: 1, password: PASSWORD });
		expectNoTokenLeft();
	});
});

describe("what a connection logs in with", () => {
	it("is the identity's user name and password, read at that moment", async () => {
		const { identity } = await addIdentity(env, { label: "One", user: "deploy", password: PASSWORD });
		vault.sent.length = 0;
		expect(await fetchCredential(env, identity.id)).toEqual({ kind: "password", label: "One", user: "deploy", password: PASSWORD });
		expect(vault.sent.filter(sent => sent.method === "GET").map(sent => sent.path)).toEqual([`secret/data/shellsetu/${ADA}/index`, `secret/data/shellsetu/${ADA}/identities/${identity.id}`]);
		expectNoTokenLeft();
	});

	it("is the saved key as it was imported, and whether its passphrase has to be asked for", async () => {
		const { key } = await addKey(env, { ...newKey(), certificate: CERTIFICATE, encrypted: true });
		const { identity } = await addIdentity(env, { label: "Web", user: "root", key: key.id });
		expect(await fetchCredential(env, identity.id)).toEqual({ kind: "key", label: "Web", user: "root", keyLabel: "Laptop", privateKey: KEY, certificate: CERTIFICATE, encrypted: true });
	});

	it("is refused when what Vault holds is not what the keychain wrote", async () => {
		const { identity } = await addIdentity(env, { label: "One", user: "deploy", password: PASSWORD });
		const path = `shellsetu/${ADA}/identities/${identity.id}`;
		for (const data of [{ password: 42 }, { password: "" }, { password: "x".repeat(LIMITS.password + 1) }, { password: "two\nlines" }, ["a password"], "a password", null]) {
			vault.secrets.set(path, { version: 2, data });
			await expect(fetchCredential(env, identity.id)).rejects.toMatchObject({ reason: "missing" });
		}
		const { key } = await addKey(env, newKey());
		const withKey = await addIdentity(env, { label: "Web", user: "root", key: key.id });
		for (const data of [{ privateKey: "ssh-ed25519 AAAA" }, { privateKey: KEY, certificate: "nonsense" }, { privateKey: `${KEY}${"A".repeat(LIMITS.keyText)}` }, { privateKey: [KEY] }]) {
			vault.secrets.set(`shellsetu/${ADA}/keys/${key.id}`, { version: 2, data });
			await expect(fetchCredential(env, withKey.identity.id)).rejects.toMatchObject({ reason: "key_missing" });
		}
		expectNoTokenLeft();
	});

	it("says which of the two is gone: the identity, or the key it uses", async () => {
		await expect(fetchCredential(env, "z".repeat(20))).rejects.toBeInstanceOf(KeychainError);
		await expect(fetchCredential(env, "z".repeat(20))).rejects.toMatchObject({ reason: "missing" });
	});

	it("says the keychain cannot be reached when it cannot, which is not the same as gone", async () => {
		const { identity } = await addIdentity(env, { label: "One", user: "deploy", password: PASSWORD });
		vault.offline = true;
		await expect(fetchCredential(env, identity.id)).rejects.toMatchObject({ reason: "unreachable" });
		vault.offline = false;
		vault.policy = false;
		await expect(fetchCredential(env, identity.id)).rejects.toMatchObject({ reason: "refused" });
		expectNoTokenLeft();
	});
});

describe("each person's folder", () => {
	it("is addressed by the entity ID of the login, and nobody else's is ever asked for", async () => {
		await addIdentity(env, { label: "Ada's", user: "root", password: PASSWORD });
		const grace = envFor("grace-jwt");
		await addIdentity(grace, { label: "Grace's", user: "root", password: "grace's password" });
		expect((await open(grace)).index.identities.map(identity => identity.label)).toEqual(["Grace's"]);
		expect((await open(env)).index.identities.map(identity => identity.label)).toEqual(["Ada's"]);
		for (const sent of vault.sent.filter(request => request.path.startsWith("secret/"))) {
			const owner = vault.sent.find(request => request.path === "auth/jwt/login" && vault.people.get((request.body as { jwt: string }).jwt) && sent.path.includes(vault.people.get((request.body as { jwt: string }).jwt)!));
			expect(owner, sent.path).toBeDefined();
			expect(sent.path).toMatch(/^secret\/(data|metadata)\/shellsetu\/[0-9-]{36}\/(index|keys\/|identities\/)/);
		}
	});

	it("an index that someone filled with nonsense shows only what is valid", async () => {
		const good = { id: "g".repeat(20), label: "Good", user: "root", kind: "password" };
		const data = {
			v: 1,
			keys: [{ id: "k".repeat(20), label: "No fingerprint", type: "ssh-ed25519" }, "text", null, { id: "../../x", label: "Path", type: "ssh-ed25519", fingerprint: FINGERPRINT }],
			identities: [good, { ...good }, { ...good, id: "h".repeat(20), user: "not a user" }, { ...good, id: "i".repeat(20), label: "x".repeat(65) }, { ...good, id: "j".repeat(20), kind: "key" }, { ...good, id: "l".repeat(20), kind: "key", key: "../etc" }, 7],
		};
		vault.secrets.set(`shellsetu/${ADA}/index`, { version: 3, data });
		expect((await open(env)).index).toEqual({ keys: [], identities: [good] });
		for (const nonsense of ["text", 5, null, [], { keys: "many", identities: {} }]) {
			vault.secrets.set(`shellsetu/${ADA}/index`, { version: 4, data: nonsense });
			expect((await open(env)).index).toEqual({ keys: [], identities: [] });
		}
	});

	it("an enormous answer is not read", async () => {
		vault.secrets.set(`shellsetu/${ADA}/index`, { version: 1, data: { v: 1, pad: "x".repeat(LIMITS.answer) } });
		await expect(open(env)).rejects.toThrow("more than a keychain can hold");
		expectNoTokenLeft();
	});
});
