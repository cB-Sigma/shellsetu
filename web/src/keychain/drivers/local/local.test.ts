import { beforeEach, describe, expect, it } from "vitest";
import { KeychainError } from "../../errors";
import { MemoryBackend } from "./backend";
import { base64, fromBase64, KDF_BOUNDS, KDF_DEFAULT, passphraseProblem, recordAad, sanitizeHeader, seal, unseal, type Header, type Sealed } from "./crypto";
import { LocalDriver } from "./local";
import { kdfCalls, testKdf } from "./testKdf";

const PASSPHRASE = "a long passphrase";
const PASSWORD = "correct horse battery staple";
const PARAMS = { memoryKiB: KDF_BOUNDS.memoryKiB.min, passes: KDF_BOUNDS.passes.min };

let backend: MemoryBackend;
let driver: LocalDriver;
const make = (scope = "local", on: MemoryBackend = backend) => new LocalDriver({ scope, backend: on, kdf: testKdf, params: PARAMS });

beforeEach(async () => {
	backend = new MemoryBackend();
	driver = make();
	await driver.setup(PASSPHRASE);
});

/** The header as stored, to change. */
const header = () => backend.header as Header;

async function rejectsWith(promise: Promise<unknown>, reason: string): Promise<void> {
	await expect(promise).rejects.toBeInstanceOf(KeychainError);
	await expect(promise).rejects.toMatchObject({ reason });
}

describe("what is stored", () => {
	it("is ciphertext only: no label, user name or password, and the data key only wrapped", async () => {
		await driver.putIdentity({ label: "Root on stage", user: "rootuser", password: PASSWORD });
		const everything = JSON.stringify([...backend.records].map(([name, sealed]) => [name, base64((sealed as Sealed).ct)])) + JSON.stringify(header().kdf);
		const plain = new TextDecoder("latin1").decode(Uint8Array.from([...backend.records.values()].flatMap(sealed => [...(sealed as Sealed).ct])));
		for (const secret of [PASSWORD, "Root on stage", "rootuser"]) {
			expect(everything).not.toContain(secret);
			expect(plain).not.toContain(secret);
		}
		expect(sanitizeHeader(backend.header)).not.toBeNull();
		expect(header().dek.ct).toHaveLength(48);
	});

	it("uses a fresh IV for every write", async () => {
		await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
		const first = base64((backend.records.get("index") as Sealed).iv);
		await driver.putIdentity({ label: "Two", user: "root", password: PASSWORD });
		expect(base64((backend.records.get("index") as Sealed).iv)).not.toBe(first);
	});

	it("makes a new keychain with Argon2id at 64 MiB and 3 passes unless told otherwise", async () => {
		const other = new MemoryBackend();
		kdfCalls.length = 0;
		await new LocalDriver({ scope: "local", backend: other, kdf: testKdf }).setup(PASSPHRASE);
		expect(kdfCalls).toEqual([KDF_DEFAULT]);
		expect((other.header as Header).kdf).toEqual({ memoryKiB: 65536, passes: 3 });
	});

	it("refuses a short passphrase, and a second setup", async () => {
		await rejectsWith(make("local", new MemoryBackend()).setup("short"), "invalid");
		expect(passphraseProblem("x".repeat(1025))).toMatch(/at most/);
		await rejectsWith(make().setup(PASSPHRASE), "invalid");
	});
});

describe("unlocking", () => {
	it("opens with the passphrase, and a wrong one leaves it locked with nothing read", async () => {
		await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		const fresh = make();
		expect((await fresh.probe()).status).toBe("locked");
		await rejectsWith(fresh.list(), "locked");
		await rejectsWith(fresh.unlock({ passphrase: "a wrong passphrase" }), "locked");
		expect(fresh.unlocked).toBe(false);
		await rejectsWith(fresh.get("whatever"), "locked");
		await fresh.unlock({ passphrase: PASSPHRASE });
		expect((await fresh.list()).index.identities.map(identity => identity.label)).toEqual(["Root"]);
	});

	it("locking drops the key: every operation says locked, and one under way does not return what it read", async () => {
		const { identity } = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		const pending = driver.get(identity.id);
		driver.lock();
		await rejectsWith(pending, "locked");
		await rejectsWith(driver.get(identity.id), "locked");
		await rejectsWith(driver.putIdentity({ label: "Other", user: "root", password: PASSWORD }), "locked");
		expect((await driver.probe()).status).toBe("locked");
	});

	it("an unlock that finishes after a lock does not unlock", async () => {
		const fresh = make();
		const pending = fresh.unlock({ passphrase: PASSPHRASE });
		fresh.lock();
		await rejectsWith(pending, "locked");
		expect(fresh.unlocked).toBe(false);
	});
});

describe("a stored header that was changed", () => {
	it("with other parameters inside the bounds: does not open (they are part of the wrapped key's additional data)", async () => {
		backend.header = { ...header(), kdf: { memoryKiB: PARAMS.memoryKiB + 1024, passes: PARAMS.passes } };
		await rejectsWith(make().unlock({ passphrase: PASSPHRASE }), "locked");
		backend.header = { ...header(), kdf: PARAMS, salt: new Uint8Array(16) };
		await rejectsWith(make().unlock({ passphrase: PASSPHRASE }), "locked");
	});

	it("with parameters out of bounds or a broken shape: refused before anything is derived", async () => {
		const good = header();
		const bad: unknown[] = [
			{ ...good, kdf: { memoryKiB: 4 * 1024 * 1024, passes: 3 } },
			{ ...good, kdf: { memoryKiB: 65536, passes: 1_000_000 } },
			{ ...good, kdf: { memoryKiB: 1024, passes: 3 } },
			{ ...good, kdf: { memoryKiB: 65536, passes: 1 } },
			{ ...good, kdf: { memoryKiB: 65536.5, passes: 3 } },
			{ ...good, format: 2 },
			{ ...good, salt: new Uint8Array(8) },
			{ ...good, dek: { iv: new Uint8Array(12), ct: new Uint8Array(1000) } },
			{ ...good, dek: { iv: new Uint8Array(4), ct: good.dek.ct } },
			"not a header",
		];
		for (const raw of bad) {
			backend.header = raw;
			kdfCalls.length = 0;
			await rejectsWith(make().unlock({ passphrase: PASSPHRASE }), "refused");
			expect(kdfCalls).toEqual([]);
		}
	});
});

describe("stored records that were changed", () => {
	let id: string;
	beforeEach(async () => {
		id = (await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD })).identity.id;
	});
	const name = () => `identities/${id}`;
	const record = () => backend.records.get(name()) as Sealed;

	it("a flipped bit in the ciphertext or the IV does not decrypt", async () => {
		const ct = record().ct.slice();
		ct[0] ^= 1;
		backend.records.set(name(), { ...record(), ct });
		await rejectsWith(driver.get(id), "refused");
		const iv = record().iv.slice();
		iv[0] ^= 1;
		backend.records.set(name(), { iv, ct: ct.map((byte, at) => (at === 0 ? byte ^ 1 : byte)) });
		await rejectsWith(driver.get(id), "refused");
	});

	it("a record moved to another entry's name does not decrypt", async () => {
		const other = (await driver.putIdentity({ label: "Admin", user: "admin", password: "another password" })).identity.id;
		backend.records.set(`identities/${other}`, record());
		await rejectsWith(driver.get(other), "refused");
		// The index is bound to its own name too.
		backend.records.set("index", record());
		await rejectsWith(driver.list(), "refused");
	});

	it("another person's keychain copied in whole does not open under this person's scope", async () => {
		const theirs = new MemoryBackend();
		theirs.header = backend.header;
		for (const [key, value] of backend.records) theirs.records.set(key, value);
		await rejectsWith(make("b".repeat(64), theirs).unlock({ passphrase: PASSPHRASE }), "locked");
	});

	it("a record of the wrong shape is refused, not decrypted", async () => {
		backend.records.set(name(), { iv: "nope", ct: new Uint8Array(100) });
		await rejectsWith(driver.get(id), "refused");
	});
});

describe("what counts as use", () => {
	it("a read for the person counts; a read in the background only checks, and a write always counts", async () => {
		const uses: boolean[] = [];
		const counted = new LocalDriver({ scope: "local", backend, kdf: testKdf, params: PARAMS, onUse: () => uses.push(true), onBackgroundRead: () => uses.push(false) });
		await counted.unlock({ passphrase: PASSPHRASE });
		const { identity } = await counted.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		uses.length = 0;
		await counted.list({ background: true });
		await counted.get(identity.id, { background: true });
		expect(uses).toEqual([false, false]);
		await counted.list();
		await counted.get(identity.id);
		await counted.rename("identities", identity.id, "Admin");
		expect(uses).toEqual([false, false, true, true, true]);
	});
});

describe("two tabs", () => {
	it("a write that meets another tab's is done again on top of it: neither is lost", async () => {
		const second = make();
		await second.unlock({ passphrase: PASSPHRASE });
		let once = true;
		backend.beforeCommit = () => {
			if (!once) return;
			once = false;
			// The other tab writes between this one's read and its commit.
			backend.rev++;
		};
		await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
		backend.beforeCommit = () => undefined;
		await second.putIdentity({ label: "Two", user: "root", password: PASSWORD });
		expect((await driver.list()).index.identities.map(identity => identity.label)).toEqual(["One", "Two"]);
	});
});

describe("a keychain deleted or replaced while another tab has it unlocked", () => {
	it("a write after another tab deleted it fails, writes nothing, and locks this tab", async () => {
		const other = make();
		await other.unlock({ passphrase: PASSPHRASE });
		await other.destroy();
		await rejectsWith(driver.putIdentity({ label: "Lost", user: "root", password: PASSWORD }), "locked");
		expect(backend.header).toBeNull();
		expect([...backend.records.keys()]).toEqual([]);
		expect(driver.unlocked).toBe(false);
		expect((await driver.probe()).status).toBe("uninitialized");
	});

	it("deleted and set up again (the revision counts from 0 again): the old tab's write is refused, never mixed in", async () => {
		const other = make();
		await other.destroy();
		await other.setup("another passphrase");
		expect(backend.rev).toBe(1);
		await rejectsWith(driver.putIdentity({ label: "Stale", user: "root", password: PASSWORD }), "locked");
		expect((await other.list()).index.identities).toEqual([]);
		expect([...backend.records.keys()]).toEqual(["index"]);
		// This tab now sees a keychain it has to unlock, with the new passphrase; the old key is gone.
		expect((await driver.probe()).status).toBe("locked");
		await rejectsWith(driver.unlock({ passphrase: PASSPHRASE }), "locked");
		await driver.unlock({ passphrase: "another passphrase" });
	});

	it("deleted and set up again between the check and the commit: the commit itself refuses", async () => {
		let once = true;
		backend.beforeCommit = () => {
			if (!once) return;
			once = false;
			// Another tab deletes and sets up again at the same revision this tab read.
			const rev = backend.rev;
			backend.header = { ...header(), salt: new Uint8Array(16).fill(7) };
			backend.records.clear();
			backend.rev = rev;
		};
		await rejectsWith(driver.putIdentity({ label: "Stale", user: "root", password: PASSWORD }), "locked");
		expect([...backend.records.keys()]).toEqual([]);
		expect(driver.unlocked).toBe(false);
	});

	it("replaced in the commit of the last attempt, after other tabs' writes: this tab locks too, not a mere conflict", async () => {
		let commits = 0;
		backend.beforeCommit = () => {
			commits++;
			// Four writes of other tabs in a row, then a keychain set up again at the revision this tab read.
			const rev = backend.rev;
			if (commits < 5) backend.rev++;
			else backend.header = { ...header(), salt: new Uint8Array(16).fill(7) };
			if (commits === 5) backend.rev = rev;
		};
		await rejectsWith(driver.putIdentity({ label: "Stale", user: "root", password: PASSWORD }), "locked");
		expect(commits).toBe(5);
		expect(driver.unlocked).toBe(false);
	});

	it("five writes of other tabs in a row on the same keychain: a conflict, and this tab stays unlocked", async () => {
		backend.beforeCommit = () => {
			backend.rev++;
		};
		await rejectsWith(driver.putIdentity({ label: "Busy", user: "root", password: PASSWORD }), "conflict");
		expect(driver.unlocked).toBe(true);
	});

	it("a probe after another tab deleted it drops the key: this tab does not stay unlocked on a keychain that is gone", async () => {
		await make().destroy();
		expect((await driver.probe()).status).toBe("uninitialized");
		expect(driver.unlocked).toBe(false);
		await driver.setup("a new passphrase here");
		expect((await driver.list()).index).toEqual({ keys: [], identities: [] });
	});

	it("a header swapped while unlocked: writes, reads and the export are refused and this tab locks", async () => {
		const other = new MemoryBackend();
		await make("local", other).setup("someone else's passphrase");
		const { identity } = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		backend.header = other.header;
		await rejectsWith(driver.exportBackup(), "locked");
		expect(driver.unlocked).toBe(false);
		await rejectsWith(driver.get(identity.id), "locked");
		// The owner's passphrase does not open the swapped header: the export was refused rather than made useless.
		await rejectsWith(driver.unlock({ passphrase: PASSPHRASE }), "locked");
	});

	it("the export carries the header that was unlocked, and opens with that passphrase", async () => {
		const { identity } = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		const unlocked = sanitizeHeader(backend.header)!;
		const backup = JSON.parse(await driver.exportBackup()) as { header: { salt: string } };
		expect(backup.header.salt).toBe(base64(unlocked.salt));
		const elsewhere = make("local", new MemoryBackend());
		await elsewhere.setup("another long passphrase");
		const { result } = await elsewhere.importBackup(JSON.stringify(backup), PASSPHRASE);
		expect(result).toMatchObject({ identities: 1, skipped: 0 });
		expect((await elsewhere.list()).index.identities[0]).toMatchObject({ label: "Root" });
		expect(identity.label).toBe("Root");
	});

	it("the export leaves out records the index does not name", async () => {
		await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		backend.records.set("identities/leftoverleftoverleft", backend.records.get("index"));
		const backup = JSON.parse(await driver.exportBackup()) as { records: Record<string, unknown> };
		expect(Object.keys(backup.records)).not.toContain("identities/leftoverleftoverleft");
	});

	it("a keychain planted under this person's scope before they made one cannot be set up over, nor opened with their passphrase", async () => {
		const planted = new MemoryBackend();
		await make("a".repeat(64), planted).setup("the planter's passphrase");
		const victim = make("a".repeat(64), planted);
		expect((await victim.probe()).status).toBe("locked");
		await rejectsWith(victim.setup(PASSPHRASE), "invalid");
		await rejectsWith(victim.unlock({ passphrase: PASSPHRASE }), "locked");
	});
});

describe("the primitives", () => {
	it("round-trip, and the additional data must match", async () => {
		const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
		const sealed = await seal(key, recordAad("local", "keys", "a"), { hello: "world" });
		expect(await unseal(key, recordAad("local", "keys", "a"), sealed)).toEqual({ hello: "world" });
		await expect(unseal(key, recordAad("local", "keys", "b"), sealed)).rejects.toMatchObject({ reason: "refused" });
		await expect(unseal(key, recordAad("other", "keys", "a"), sealed)).rejects.toMatchObject({ reason: "refused" });
	});

	it("base64 both ways, and nothing else taken for it", () => {
		const bytes = Uint8Array.from([0, 1, 254, 255, 128]);
		expect(fromBase64(base64(bytes))).toEqual(bytes);
		expect(fromBase64("not base64!")).toBeNull();
		expect(fromBase64(42)).toBeNull();
	});
});
