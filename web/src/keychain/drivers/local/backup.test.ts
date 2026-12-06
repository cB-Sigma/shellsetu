import { beforeEach, describe, expect, it } from "vitest";
import { MemoryBackend } from "./backend";
import { MAX_BACKUP_BYTES, parseBackup } from "./backup";
import { KDF_BOUNDS } from "./crypto";
import { LocalDriver } from "./local";
import { kdfCalls, testKdf } from "./testKdf";

const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const FINGERPRINT = `SHA256:${"a".repeat(43)}`;
const PASSWORD = "correct horse battery staple";
const PARAMS = { memoryKiB: KDF_BOUNDS.memoryKiB.min, passes: KDF_BOUNDS.passes.min };
const OTHER_SCOPE = "c".repeat(64);

async function keychain(scope: string, passphrase: string): Promise<LocalDriver> {
	const driver = new LocalDriver({ scope, backend: new MemoryBackend(), kdf: testKdf, params: PARAMS });
	await driver.setup(passphrase);
	return driver;
}

let source: LocalDriver;
let text: string;
beforeEach(async () => {
	source = await keychain("local", "the old passphrase");
	const { key } = await source.putKey({ label: "Laptop", privateKey: KEY, type: "ssh-ed25519", fingerprint: FINGERPRINT, encrypted: false });
	await source.putIdentity({ label: "Deploy", user: "deploy", key: key.id });
	await source.putIdentity({ label: "Root", user: "root", password: PASSWORD });
	text = await source.exportBackup();
});

describe("a backup", () => {
	it("holds only ciphertext and the parameters to open it", () => {
		expect(text).not.toContain(PASSWORD);
		expect(text).not.toContain("Laptop");
		expect(text).not.toContain("PRIVATE KEY");
		const parsed = JSON.parse(text);
		expect(parsed).toMatchObject({ format: "shellsetu-keychain", version: 1, scope: "local", header: { kdf: PARAMS } });
		expect(Object.keys(parsed.records).sort()).toHaveLength(3);
	});

	it("is only made while unlocked", async () => {
		source.lock();
		await expect(source.exportBackup()).rejects.toMatchObject({ reason: "locked" });
	});

	it("imports into another person's keychain with its own passphrase; links and secrets survive, taken labels get a number", async () => {
		const target = await keychain(OTHER_SCOPE, "the new passphrase");
		await target.putIdentity({ label: "Root", user: "admin", password: "something else" });
		const { result, index } = await target.importBackup(text, "the old passphrase");
		expect(result).toEqual({ keys: 1, identities: 2, skipped: 0 });
		expect(index.identities.map(identity => identity.label)).toEqual(["Root", "Deploy", "Root (2)"]);
		const deploy = index.identities.find(identity => identity.label === "Deploy")!;
		expect(await target.get(deploy.id)).toMatchObject({ kind: "key", keyLabel: "Laptop", privateKey: KEY });
		const root = index.identities.find(identity => identity.label === "Root (2)")!;
		expect(await target.get(root.id)).toMatchObject({ kind: "password", password: PASSWORD });
	});

	it("imported twice into the same keychain: fresh IDs where they are taken, each identity on its own copy of the key", async () => {
		const first = await source.importBackup(text, "the old passphrase");
		expect(new Set([...first.index.keys, ...first.index.identities].map(entry => entry.id)).size).toBe(6);
		// A third copy is "Root (3)", not "Root (2) (3)".
		const third = await source.importBackup(text, "the old passphrase");
		expect(third.index.identities.map(identity => identity.label).filter(label => label.startsWith("Root"))).toEqual(["Root", "Root (2)", "Root (3)"]);
		for (const identity of first.index.identities.filter(entry => entry.kind === "key")) {
			expect(first.index.keys.some(key => identity.kind === "key" && key.id === identity.key)).toBe(true);
		}
	});

	it("with the wrong passphrase: refused, nothing added", async () => {
		const target = await keychain(OTHER_SCOPE, "the new passphrase");
		await expect(target.importBackup(text, "not the passphrase")).rejects.toMatchObject({ reason: "locked", message: "That passphrase does not open this backup." });
		expect((await target.list()).index).toEqual({ keys: [], identities: [] });
	});

	it("a record that does not decrypt is skipped, and counted", async () => {
		const parsed = JSON.parse(text);
		const name = Object.keys(parsed.records).find(entry => entry.startsWith("identities/"))!;
		parsed.records[name].ct = parsed.records[Object.keys(parsed.records).find(entry => entry.startsWith("keys/"))!].ct;
		const target = await keychain(OTHER_SCOPE, "the new passphrase");
		const { result } = await target.importBackup(JSON.stringify(parsed), "the old passphrase");
		expect(result.skipped).toBe(1);
	});

	it("refuses what is not a valid backup before deriving anything", async () => {
		const target = await keychain(OTHER_SCOPE, "the new passphrase");
		const parsed = JSON.parse(text);
		const bad = [
			"not json",
			"[]",
			JSON.stringify({ ...parsed, format: "something-else" }),
			JSON.stringify({ ...parsed, version: 2 }),
			JSON.stringify({ ...parsed, scope: "../other" }),
			JSON.stringify({ ...parsed, header: { ...parsed.header, kdf: { memoryKiB: 4 * 1024 * 1024, passes: 3 } } }),
			JSON.stringify({ ...parsed, header: { ...parsed.header, kdf: { memoryKiB: 65536, passes: 10_000 } } }),
			JSON.stringify({ ...parsed, header: { ...parsed.header, salt: "AAAA" } }),
			JSON.stringify({ ...parsed, records: { ...parsed.records, "../escape": parsed.records.index } }),
			JSON.stringify({ ...parsed, records: { ...parsed.records, index: { iv: "x", ct: "y" } } }),
			JSON.stringify({ ...parsed, records: {} }),
			JSON.stringify({ ...parsed, records: Object.fromEntries(Array.from({ length: 400 }, (_, n) => [`keys/${String(n).padStart(20, "0")}`, parsed.records.index])) }),
			" ".repeat(MAX_BACKUP_BYTES + 1),
		];
		for (const file of bad) {
			kdfCalls.length = 0;
			await expect(target.importBackup(file, "the old passphrase")).rejects.toMatchObject({ reason: "invalid" });
			expect(kdfCalls).toEqual([]);
		}
		expect(() => parseBackup(text)).not.toThrow();
	});

	it("that would overfill the keychain is refused whole", async () => {
		const target = await keychain(OTHER_SCOPE, "the new passphrase");
		for (let n = 0; n < 199; n++) await target.putIdentity({ label: `Identity ${n}`, user: "root", password: PASSWORD });
		await expect(target.importBackup(text, "the old passphrase")).rejects.toMatchObject({ reason: "invalid" });
		expect((await target.list()).index.keys).toEqual([]);
	});
});
