import { beforeEach, describe, expect, it } from "vitest";
import { AwsDriver, sessionNameOf, storedMemory, tabMemory, writeLock, type AwsOptions } from "./aws";
import { ADA_SUB, ADA_TOKEN, FAKE_AWS, FakeAws, fakeIdToken, GRACE_SUB, GRACE_TOKEN } from "./fakeAws";

const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const FINGERPRINT = `SHA256:${"a".repeat(43)}`;
const PASSWORD = "correct horse battery staple";
const NAME = `${FAKE_AWS.secretPrefix}${ADA_SUB}/keychain`;
const newKey = (label: string, privateKey = KEY) => ({ label, privateKey, type: "ssh-rsa", fingerprint: FINGERPRINT, encrypted: false });
/** A private key of about 15 KB, as big as the keychain takes one. */
const bigKey = () => `-----BEGIN OPENSSH PRIVATE KEY-----\n${"QUFB".repeat(3800).replace(/(.{70})/g, "$1\n")}\n-----END OPENSSH PRIVATE KEY-----\n`;

describe("the AWS keychain", () => {
	let aws: FakeAws;
	let token: string | null;
	let sleeps: number[];
	const make = (more: Partial<AwsOptions> = {}) => new AwsDriver({ settings: FAKE_AWS, idToken: async () => token, fetcher: aws.fetcher, now: () => aws.now, sleep: async ms => {
			sleeps.push(ms);
		}, ...more });

	beforeEach(() => {
		aws = new FakeAws();
		token = ADA_TOKEN;
		sleeps = [];
	});

	it("sends nothing anywhere when told a test endpoint outside a loopback page: no keychain, never another address", async () => {
		for (const testEndpoint of ["http://127.0.0.1:4566", "https://attacker.example"]) {
			const driver = make({ settings: { ...FAKE_AWS, testEndpoint } });
			expect(await driver.probe()).toEqual({ status: "absent" });
			await expect(driver.putIdentity({ label: "Root", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "refused" });
		}
		expect(aws.sent).toHaveLength(0);
	});

	it("exchanges the ID token at STS unsigned, in the body, and signs every Secrets Manager call with the credentials", async () => {
		const driver = make();
		await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		const [sts, ...calls] = aws.sent;
		expect(sts.service).toBe("sts");
		expect(sts.headers.has("authorization")).toBe(false);
		expect(new URLSearchParams(sts.body).get("WebIdentityToken")).toBe(ADA_TOKEN);
		expect(new URLSearchParams(sts.body).get("RoleSessionName")).toBe(`shellsetu-${ADA_SUB}`);
		expect(calls.map(call => call.operation)).toEqual(["GetSecretValue", "CreateSecret"]);
		for (const call of calls) {
			expect(call.headers.get("authorization")).toMatch(/^AWS4-HMAC-SHA256 Credential=ASIAFAKE/);
			expect(call.headers.get("x-amz-security-token")).toBeTruthy();
			expect(call.body).not.toContain(ADA_TOKEN);
		}
		expect(aws.sent.every(request => request.credentials === "omit")).toBe(true);
		expect(JSON.parse(aws.secretOf(ADA_SUB) ?? "{}").index.identities).toHaveLength(1);
	});

	it("keeps the credentials in memory until they are about to expire, and drops them when locked", async () => {
		const driver = make();
		await driver.list();
		await driver.list();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(1);
		aws.now += 14.5 * 60_000;
		await driver.list();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
		driver.lock();
		expect(driver.holdsCredentials).toBe(false);
		await driver.list();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(3);
	});

	it("exchanges again, once, when AWS says the credentials expired early", async () => {
		const driver = make();
		await driver.list();
		aws.expireAll();
		expect((await driver.list()).index).toEqual({ keys: [], identities: [] });
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
	});

	it("keeps no credentials that an exchange brings after a lock", async () => {
		let release: () => void = () => undefined;
		const gate = new Promise<void>(resolve => (release = resolve));
		const driver = make({ idToken: async () => (await gate, token) });
		const listing = driver.list();
		driver.lock();
		release();
		await expect(listing).rejects.toMatchObject({ reason: "sign_in" });
		expect(driver.holdsCredentials).toBe(false);
	});

	it("creates the secret on the first write, with the KMS key when one is set, and puts new versions after", async () => {
		const driver = make({ settings: { ...FAKE_AWS, kmsKeyId: "alias/shellsetu" } });
		expect(await driver.probe()).toEqual({ status: "unlocked", index: { keys: [], identities: [] } });
		expect(aws.secrets.size).toBe(0);
		const { identity } = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		await driver.rename("identities", identity.id, "Root on stage");
		expect(aws.secrets.get(NAME)).toMatchObject({ version: 2, kmsKeyId: "alias/shellsetu" });
		expect(aws.count("CreateSecret")).toBe(1);
		expect(aws.count("PutSecretValue")).toBe(1);
		expect(aws.sent.map(request => request.operation)).not.toContain("ListSecrets");
	});

	it("writes on top of a secret another tab or device made between its read and its create", async () => {
		const driver = make();
		const elsewhere = "a".repeat(20);
		aws.beforeAnswer = operation => {
			if (operation !== "CreateSecret") return;
			aws.beforeAnswer = () => undefined;
			const document = { v: 1, index: { v: 1, keys: [], identities: [{ id: elsewhere, label: "Elsewhere", user: "root", kind: "password" }] }, keys: {}, identities: { [elsewhere]: { v: 1, password: PASSWORD } } };
			aws.secrets.set(NAME, { text: JSON.stringify(document), version: 1 });
		};
		await driver.putIdentity({ label: "Here", user: "root", password: PASSWORD });
		expect((await driver.list()).index.identities.map(entry => entry.label)).toEqual(["Elsewhere", "Here"]);
		expect(aws.sent.map(request => request.operation).filter(operation => operation !== "AssumeRoleWithWebIdentity")).toEqual(["GetSecretValue", "CreateSecret", "GetSecretValue", "PutSecretValue", "GetSecretValue"]);
	});

	it("serializes writes: two tabs saving at once both keep their entry", async () => {
		const exclusive = writeLock("test");
		const tab1 = make({ exclusive });
		const tab2 = make({ exclusive });
		await Promise.all([tab1.putIdentity({ label: "One", user: "root", password: PASSWORD }), tab2.putIdentity({ label: "Two", user: "root", password: PASSWORD })]);
		expect((await tab1.list()).index.identities.map(entry => entry.label).sort((a, b) => a.localeCompare(b))).toEqual(["One", "Two"]);
	});

	it("says plainly that a browser refusing Web Locks keeps it from saving, and sends nothing", async () => {
		const locks = { request: () => Promise.reject(new DOMException("Access to the Locks API is denied in this context.", "SecurityError")) } as unknown as LockManager;
		const driver = make({ exclusive: writeLock("n", locks) });
		await expect(driver.putIdentity({ label: "One", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "refused", message: expect.stringContaining("Allow this site's data") });
		expect(aws.count("PutSecretValue") + aws.count("CreateSecret")).toBe(0);
	});

	it("passes on what a write under the Web Lock fails with", async () => {
		const locks = { request: async (_name: string, run: () => Promise<unknown>) => run() } as unknown as LockManager;
		aws.offline = true;
		await expect(make({ exclusive: writeLock("n", locks) }).putIdentity({ label: "One", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "unreachable" });
	});

	it("takes the browser's Web Locks for a write when there are any", async () => {
		const names: string[] = [];
		const locks = { request: async (name: string, run: () => Promise<unknown>) => (names.push(name), run()) } as unknown as LockManager;
		const driver = make({ exclusive: writeLock("shellsetu-keychain-aws-abc", locks) });
		await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		expect(names).toEqual(["shellsetu-keychain-aws-abc"]);
	});

	it("refuses a change that would not fit in one secret (64 KiB), and writes nothing", async () => {
		const driver = make();
		await driver.putKey(newKey("Big 1", bigKey()));
		await driver.putKey(newKey("Big 2", bigKey()));
		await driver.putKey(newKey("Big 3", bigKey()));
		await driver.putKey(newKey("Big 4", bigKey()));
		const before = aws.secrets.get(NAME)?.version;
		await expect(driver.putKey(newKey("Big 5", bigKey()))).rejects.toMatchObject({ reason: "invalid", message: expect.stringContaining("64 KiB") });
		expect(aws.secrets.get(NAME)?.version).toBe(before);
		expect((await driver.list()).index.keys).toHaveLength(4);
	});

	it("waits and tries again when AWS throttles, and says AWS is busy when it keeps on", async () => {
		const driver = make();
		aws.throttle = 2;
		await driver.list();
		expect(sleeps).toHaveLength(2);
		aws.throttle = 100;
		await expect(driver.list()).rejects.toMatchObject({ reason: "unreachable", message: expect.stringContaining("busy") });
	});

	it("says what AWS refused, in its own words, without AWS's message", async () => {
		token = fakeIdToken({ sub: "stranger" });
		expect(await make().probe()).toEqual({ status: "absent" });
		await expect(make().list()).rejects.toMatchObject({ reason: "refused", message: expect.stringContaining("did not accept your sign-in") });
		token = ADA_TOKEN;
		aws.mayCreate = false;
		await expect(make().putIdentity({ label: "Root", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "refused", message: expect.not.stringContaining("fake") });
		aws.offline = true;
		await expect(make().list()).rejects.toMatchObject({ reason: "unreachable" });
	});

	it("leaves a secret it does not recognise as it is", async () => {
		aws.secrets.set(NAME, { text: "not json", version: 1 });
		const driver = make();
		await expect(driver.list()).rejects.toMatchObject({ reason: "refused" });
		await expect(driver.putIdentity({ label: "Root", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "refused" });
		expect(aws.secrets.get(NAME)).toEqual({ text: "not json", version: 1 });
	});

	it("refuses a subject that cannot name a secret, before asking AWS", async () => {
		for (const sub of ["", "a/b", "*", "x".repeat(256), "a b", "${aws:username}"]) {
			token = fakeIdToken({ sub });
			await expect(make().list()).rejects.toMatchObject({ reason: "refused" });
		}
		token = null;
		await expect(make().list()).rejects.toMatchObject({ reason: "sign_in" });
		expect(aws.sent).toHaveLength(0);
	});

	it("reaches only the person's own secret", async () => {
		await make().putIdentity({ label: "Root", user: "root", password: PASSWORD });
		token = GRACE_TOKEN;
		expect((await make().list()).index.identities).toEqual([]);
		expect(aws.secrets.size).toBe(1);
	});

	it("names the role session after the subject where it fits, else after its hash", async () => {
		expect(await sessionNameOf("ada")).toBe("shellsetu-ada");
		const long = await sessionNameOf("x".repeat(60));
		expect(long).toMatch(/^shellsetu-[0-9a-f]{40}$/);
	});

	describe("eventually consistent reads", () => {
		const labels = async (driver: AwsDriver) => (await driver.list()).index.identities.map(entry => entry.label).sort((a, b) => a.localeCompare(b));

		it("never applies a change to a version older than the last write: it reads again until AWS shows it", async () => {
			const driver = make();
			await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await driver.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			// AWS answers the version before "Two" three more times: a write on top of it would lose "Two".
			aws.staleReads = 3;
			await driver.putIdentity({ label: "Three", user: "root", password: PASSWORD });
			expect(sleeps.filter(ms => ms >= 250)).toHaveLength(3);
			expect(await labels(driver)).toEqual(["One", "Three", "Two"]);
		});

		it("shares the last write between tabs, so a tab that did not make it waits for it too", async () => {
			const written = tabMemory();
			const exclusive = writeLock("test");
			const tab1 = make({ written, exclusive });
			const tab2 = make({ written, exclusive });
			await tab1.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await tab1.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			aws.staleReads = 2;
			await tab2.putIdentity({ label: "Three", user: "root", password: PASSWORD });
			expect(await labels(tab1)).toEqual(["One", "Three", "Two"]);
		});

		it("writes nothing when AWS does not catch up, and says to try again", async () => {
			const driver = make();
			await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await driver.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			const version = aws.secrets.get(NAME)?.version;
			aws.staleReads = 100;
			await expect(driver.putIdentity({ label: "Three", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "unreachable", message: expect.stringContaining("try again") });
			expect(aws.secrets.get(NAME)?.version).toBe(version);
			aws.staleReads = 0;
			expect(await labels(driver)).toEqual(["One", "Two"]);
		});

		it("waits for the last write for minutes, not for ever: a version put back on purpose is said to have replaced it, once", async () => {
			const driver = make();
			await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await driver.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			const restored = aws.secrets.get(NAME)?.previous;
			aws.secrets.set(NAME, { text: restored?.text ?? "", version: 3, versionId: "restored" });
			await expect(driver.putIdentity({ label: "Three", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "unreachable" });
			aws.now += 5 * 60_000;
			await expect(driver.putIdentity({ label: "Three", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "conflict", message: expect.stringContaining("administrator put back") });
			await driver.putIdentity({ label: "Three", user: "root", password: PASSWORD });
			expect(await labels(driver)).toEqual(["One", "Three"]);
		});

		it("remembers the last write in storage that every tab reads, and ignores what is not one", () => {
			const items = new Map<string, string>();
			const storage = { getItem: (key: string) => items.get(key) ?? null, setItem: (key: string, value: string) => {
					items.set(key, value);
				},
			};
			storedMemory("k", storage).set({ seq: 3, versionId: "a-1", at: 5 });
			expect(storedMemory("k", storage).get()).toEqual({ seq: 3, versionId: "a-1", at: 5 });
			for (const bad of ["nope", "{}", '{"seq":0,"versionId":"a","at":1}', '{"seq":1,"versionId":"a b","at":1}', '{"seq":1,"versionId":"a"}']) {
				items.set("k", bad);
				expect(storedMemory("k", storage).get()).toBeNull();
			}
			// This tab's own write is used only while no later one is stored.
			const shared = storedMemory("k", storage);
			items.set("k", JSON.stringify({ seq: 2, versionId: "stored", at: 20 }));
			shared.set({ seq: 9, versionId: "own", at: 10 });
			items.set("k", JSON.stringify({ seq: 3, versionId: "later", at: 30 }));
			expect(shared.get()).toEqual({ seq: 3, versionId: "later", at: 30 });
			const blocked = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); } };
			const memory = storedMemory("k", blocked);
			memory.set({ seq: 2, versionId: "b", at: 1 });
			expect(memory.get()).toEqual({ seq: 2, versionId: "b", at: 1 });
		});

		it("tells the person when another device's save replaced theirs, instead of saving on top in silence", async () => {
			const device1 = make({ written: tabMemory() });
			const device2 = make({ written: tabMemory() });
			await device1.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await device1.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			// Device 2's read does not show "Two" yet: its save replaces it.
			aws.staleReads = 1;
			await device2.putIdentity({ label: "Three", user: "root", password: PASSWORD });
			const version = aws.secrets.get(NAME)?.version;
			await expect(device1.putIdentity({ label: "Four", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "conflict", message: expect.stringContaining("replaced by another save") });
			expect(aws.secrets.get(NAME)?.version).toBe(version);
			// Said once: the next save starts from what AWS has.
			await device1.putIdentity({ label: "Four", user: "root", password: PASSWORD });
			expect(await labels(device1)).toEqual(["Four", "One", "Three"]);
		});

		it("notices the replaced save when the other device saved again since", async () => {
			const device1 = make({ written: tabMemory() });
			const device2 = make({ written: tabMemory() });
			await device1.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await device1.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			aws.staleReads = 1;
			await device2.putIdentity({ label: "Three", user: "root", password: PASSWORD });
			await device2.putIdentity({ label: "Five", user: "root", password: PASSWORD });
			const version = aws.secrets.get(NAME)?.version;
			await expect(device1.putIdentity({ label: "Four", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "conflict", message: expect.stringContaining("replaced by another save") });
			expect(aws.secrets.get(NAME)?.version).toBe(version);
			await device1.putIdentity({ label: "Four", user: "root", password: PASSWORD });
			expect(await labels(device1)).toEqual(["Five", "Four", "One", "Three"]);
		});

		it("takes a later version as it is when its history no longer reaches back to this browser's save", async () => {
			const device1 = make({ written: tabMemory() });
			const device2 = make({ written: tabMemory() });
			await device1.putIdentity({ label: "One", user: "root", password: PASSWORD });
			for (let n = 0; n < 16; n++) await device2.rename("identities", (await device2.list()).index.identities[0].id, `One ${n}`);
			await device1.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			expect(await labels(device1)).toEqual(["One 15", "Two"]);
		});

		it("a save that is not lost is never called replaced: retried after a lost answer, or many saves later elsewhere", async () => {
			const device1 = make({ written: tabMemory() });
			const device2 = make({ written: tabMemory() });
			await device1.putIdentity({ label: "One", user: "root", password: PASSWORD });
			aws.lostAnswers.add("PutSecretValue");
			await device1.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			for (const label of ["Three", "Four"]) await device2.putIdentity({ label, user: "root", password: PASSWORD });
			await device1.putIdentity({ label: "Five", user: "root", password: PASSWORD });
			expect(await labels(device1)).toEqual(["Five", "Four", "One", "Three", "Two"]);
		});

		it("an administrator putting back an older version makes each device whose last save is gone refuse one save", async () => {
			const device1 = make({ written: tabMemory() });
			const device2 = make({ written: tabMemory() });
			await device1.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await device2.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			const before = aws.secrets.get(NAME)?.previous;
			await device1.putIdentity({ label: "Three", user: "root", password: PASSWORD });
			// The administrator puts back the version with "One" only.
			aws.secrets.set(NAME, { text: before?.text ?? "", version: 9, versionId: "restored" });
			aws.now += 5 * 60_000;
			for (const device of [device1, device2]) await expect(device.putIdentity({ label: "X", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "conflict", message: expect.stringContaining("administrator put back") });
			await device1.putIdentity({ label: "Four", user: "root", password: PASSWORD });
			await device2.putIdentity({ label: "Five", user: "root", password: PASSWORD });
			expect(await labels(device1)).toEqual(["Five", "Four", "One"]);
		});

		it("remembers the version ID AWS answers a write with", async () => {
			const written = tabMemory();
			const driver = make({ written });
			await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
			expect(written.get()?.versionId).toBe(aws.secrets.get(NAME)?.versionId);
			expect(JSON.parse(aws.secretOf(ADA_SUB) ?? "{}").history).toEqual([[1, written.get()?.versionId]]);
		});

		it("takes a remembered write dated in the future for nothing (a clock that was ahead)", async () => {
			const items = new Map<string, string>();
			const storage = { getItem: (key: string) => items.get(key) ?? null, setItem: (key: string, value: string) => { items.set(key, value); } };
			const driver = make({ written: storedMemory("k", storage) });
			await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
			items.set("k", JSON.stringify({ seq: 50, versionId: "abc", at: aws.now + 24 * 3600_000 }));
			aws.now += 60 * 60_000;
			await driver.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			expect(await labels(driver)).toEqual(["One", "Two"]);
		});

		it("a first save that is told the secret exists, though the read did not see it, waits for it and writes on top", async () => {
			const elsewhere = make({ written: tabMemory() });
			await elsewhere.putIdentity({ label: "Elsewhere", user: "root", password: PASSWORD });
			// A new tab knows no write; its reads do not see the secret yet.
			aws.staleReads = 2;
			const fresh = make({ written: tabMemory() });
			await fresh.putIdentity({ label: "Here", user: "root", password: PASSWORD });
			expect(await labels(fresh)).toEqual(["Elsewhere", "Here"]);
			expect(aws.count("CreateSecret")).toBe(2);
		});

		it("a first save whose answer was lost, sent again and told the secret exists, finds it is its own and is done", async () => {
			const driver = make();
			aws.lostAnswers.add("CreateSecret");
			await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
			expect(aws.count("CreateSecret")).toBe(2);
			expect(aws.count("PutSecretValue")).toBe(0);
			expect(await labels(driver)).toEqual(["Root"]);
		});

		it("a read for the panel waits for the last write too, and shows what it has when AWS stays behind", async () => {
			const driver = make();
			await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
			await driver.putIdentity({ label: "Two", user: "root", password: PASSWORD });
			aws.staleReads = 1;
			expect(await labels(driver)).toEqual(["One", "Two"]);
			aws.staleReads = 100;
			expect(await labels(driver)).toEqual(["One"]);
		});
	});

	describe("another person signing in during an operation", () => {
		const switchDuring = (driver: AwsDriver, operation: string, lock: boolean) => {
			let switched = false;
			aws.beforeAnswer = answered => {
				if (answered !== operation || switched) return;
				switched = true;
				token = GRACE_TOKEN;
				if (lock) driver.lock();
			};
		};

		beforeEach(async () => {
			await make().putIdentity({ label: "Ada prod", user: "root", password: "ADA-SECRET" });
			token = GRACE_TOKEN;
			await make().putIdentity({ label: "Grace prod", user: "root", password: "GRACE-SECRET" });
			token = ADA_TOKEN;
		});

		for (const lock of [true, false]) {
			it(`never writes the first person's keychain into the second person's secret (${lock ? "the page closed the keychain" : "only the ID token changed"})`, async () => {
				const driver = make();
				switchDuring(driver, "GetSecretValue", lock);
				const grace = aws.secretOf(GRACE_SUB);
				await expect(driver.putIdentity({ label: "x", user: "u", password: "pw" })).rejects.toMatchObject({ reason: "sign_in" });
				expect(aws.secretOf(GRACE_SUB)).toBe(grace);
				expect(aws.secretOf(GRACE_SUB)).not.toContain("ADA-SECRET");
				expect(aws.secretOf(ADA_SUB)).not.toContain('"x"');
			});
		}

		it("sends nothing more once the keychain was closed, not even to STS", async () => {
			const driver = make();
			switchDuring(driver, "GetSecretValue", true);
			const before = aws.sent.length;
			await expect(driver.putIdentity({ label: "x", user: "u", password: "pw" })).rejects.toMatchObject({ reason: "sign_in" });
			expect(aws.sent.slice(before).map(request => request.operation)).toEqual(["AssumeRoleWithWebIdentity", "GetSecretValue"]);
		});
	});

	it("signs for AWS's time, as STS's answer shows it, when this device's clock is off", async () => {
		const driver = make({ now: () => aws.now - 10 * 60_000 });
		await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
		const stamps = aws.sent.filter(request => request.service === "secretsmanager").map(request => request.headers.get("x-amz-date"));
		expect(stamps).toEqual(["20261205T100000Z", "20261205T100000Z"]);
		aws.now += 14.5 * 60_000;
		await driver.list();
		expect(aws.count("AssumeRoleWithWebIdentity")).toBe(2);
	});

	it("says plainly that about 100 saves in a day block saving for up to 24 hours", async () => {
		const driver = make();
		await driver.putIdentity({ label: "One", user: "root", password: PASSWORD });
		aws.failWith.set("PutSecretValue", "LimitExceededException");
		await expect(driver.putIdentity({ label: "Two", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "refused", message: expect.stringContaining("up to 24 hours") });
	});
});
