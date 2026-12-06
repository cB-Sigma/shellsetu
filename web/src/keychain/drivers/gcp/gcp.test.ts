import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { tabMemory } from "../cloud/written";
import { crc32c } from "./crc32c";
import { ADA_SUB, ADA_TOKEN, FAKE_GCP, FakeGcp, fakeIdToken, GRACE_SUB, GRACE_TOKEN, PROJECT_NUMBER } from "./fakeGcp";
import { GcpDriver, secretIdOf, type GcpOptions } from "./gcp";
import { payloadText, versionOf } from "./secrets";
import { readToken } from "./sts";

const PASSWORD = "correct horse battery staple";
const identity = (label: string) => ({ label, user: "root", password: PASSWORD });
/** A private key of about 15 KB, as big as the keychain takes one. */
const bigKey = (label: string) => ({ label, privateKey: `-----BEGIN OPENSSH PRIVATE KEY-----\n${"QUFB".repeat(3800).replace(/(.{70})/g, "$1\n")}\n-----END OPENSSH PRIVATE KEY-----\n`, type: "ssh-rsa", fingerprint: `SHA256:${"a".repeat(43)}`, encrypted: false });
/** How an addVersion request's address ends. */
const ADD_VERSION = ":addVersion";
/** The address a fetch is sent to. */
const urlOf = (input: RequestInfo | URL) => (input instanceof Request ? input.url : input.toString());
const labels = (text: string | undefined) => (JSON.parse(text ?? "{}") as { index: { identities: { label: string }[] } }).index.identities.map(entry => entry.label);

let ADA_SECRET = "";
let GRACE_SECRET = "";
beforeAll(async () => {
	ADA_SECRET = await secretIdOf(FAKE_GCP.secretPrefix, ADA_SUB);
	GRACE_SECRET = await secretIdOf(FAKE_GCP.secretPrefix, GRACE_SUB);
});

describe("the GCP keychain", () => {
	let gcp: FakeGcp;
	let token: string | null;
	const make = (more: Partial<GcpOptions> = {}) => new GcpDriver({ settings: FAKE_GCP, idToken: async () => token, fetcher: gcp.fetcher, now: () => gcp.now, sleep: async () => undefined, ...more });

	beforeEach(() => {
		gcp = new FakeGcp();
		token = ADA_TOKEN;
		gcp.provision(ADA_SUB, ADA_SECRET);
		gcp.provision(GRACE_SUB, GRACE_SECRET);
	});

	it("names the secret after the SHA-256 of the subject, as the administrator's script does", async () => {
		expect(await secretIdOf("shellsetu-kc-", "abc")).toBe("shellsetu-kc-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
		expect(crc32c(new TextEncoder().encode("123456789"))).toBe(0xe3069283);
	});

	it("sends nothing anywhere when told a test endpoint outside a loopback page: no keychain, never another address", async () => {
		for (const testEndpoint of ["http://127.0.0.1:4566", "https://attacker.example"]) {
			const driver = make({ settings: { ...FAKE_GCP, testEndpoint } });
			expect(await driver.probe()).toEqual({ status: "absent" });
			await expect(driver.putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "refused" });
		}
		expect(gcp.sent).toHaveLength(0);
	});

	it("exchanges the ID token at STS in a form's body, then calls Secret Manager with the access token only", async () => {
		await make().putIdentity(identity("Root"));
		const [sts, ...calls] = gcp.sent;
		expect(sts.kind).toBe("sts");
		expect(sts.headers.has("authorization")).toBe(false);
		const form = new URLSearchParams(sts.body);
		expect(form.get("subject_token")).toBe(ADA_TOKEN);
		expect(form.get("audience")).toBe("//iam.googleapis.com/locations/global/workforcePools/shellsetu-people/providers/entra");
		expect(JSON.parse(form.get("options") ?? "{}")).toEqual({ userProject: "shellsetu-test" });
		expect(calls.map(call => call.kind)).toEqual(["access", "access", "add"]);
		for (const call of calls) {
			expect(call.url).toContain(`/v1/projects/shellsetu-test/secrets/${ADA_SECRET}`);
			expect(call.headers.get("authorization")).toMatch(/^Bearer ya29\.fake-1-/);
			expect(call.headers.get("x-goog-user-project")).toBe("shellsetu-test");
			expect(call.url + call.body).not.toContain(ADA_TOKEN);
		}
		expect(gcp.sent.every(request => request.credentials === "omit")).toBe(true);
		const added = JSON.parse(calls[2].body) as { payload: { data: string; dataCrc32c: string } };
		expect(Number(added.payload.dataCrc32c)).toBe(crc32c(Uint8Array.from(atob(added.payload.data), char => char.codePointAt(0) ?? 0)));
		expect(labels(gcp.newest(ADA_SECRET))).toEqual(["Root"]);
	});

	it("keeps the access token until a minute before it expires, drops it when locked, and exchanges again once on 401", async () => {
		const driver = make();
		await driver.list();
		await driver.list();
		expect(gcp.count("sts")).toBe(1);
		gcp.now += 14.5 * 60_000;
		await driver.list();
		expect(gcp.count("sts")).toBe(2);
		driver.lock();
		expect(driver.holdsCredentials).toBe(false);
		await driver.list();
		expect(gcp.count("sts")).toBe(3);
		gcp.expireAll();
		expect((await driver.list()).index).toEqual({ keys: [], identities: [] });
		expect(gcp.count("sts")).toBe(4);
	});

	it("reaches regional secrets at the region's own endpoint", async () => {
		gcp = new FakeGcp({ ...FAKE_GCP, location: "europe-west3" });
		gcp.provision(ADA_SUB, ADA_SECRET);
		await make({ settings: { ...FAKE_GCP, location: "europe-west3" } }).putIdentity(identity("Root"));
		const calls = gcp.sent.filter(request => request.kind !== "sts");
		expect(calls.length).toBeGreaterThan(0);
		expect(calls.every(call => call.url.startsWith(`https://secretmanager.europe-west3.rep.googleapis.com/v1/projects/shellsetu-test/locations/europe-west3/secrets/${ADA_SECRET}`))).toBe(true);
	});

	it("names the person by the configured claim, and refuses a subject that could name anything else, before asking Google", async () => {
		const oid = "6f1c2a9e-0b7d-4e55-9a10-2c3d4e5f6a7b";
		const entra = { ...FAKE_GCP, subjectClaim: "oid" };
		const entraToken = fakeIdToken({ sub: "pairwise", oid });
		gcp = new FakeGcp(entra);
		gcp.people.set(entraToken, oid);
		gcp.provision(oid, await secretIdOf(entra.secretPrefix, oid));
		token = entraToken;
		await make({ settings: entra }).putIdentity(identity("Root"));
		expect(labels(gcp.newest(await secretIdOf(entra.secretPrefix, oid)))).toEqual(["Root"]);
		const sent = gcp.sent.length;
		for (const sub of ["", "a/b", "*", "x/*", "%2F", "a b", "é", "a\nb", "x".repeat(128)]) {
			token = fakeIdToken({ sub });
			const driver = make();
			expect(await driver.probe()).toEqual({ status: "absent" });
			await expect(driver.putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "refused" });
		}
		token = fakeIdToken({ oid });
		await expect(make().list()).rejects.toMatchObject({ reason: "refused" });
		expect(gcp.sent).toHaveLength(sent);
	});

	it("is no keychain for someone not granted, and saves nothing for them", async () => {
		gcp.secrets.delete(ADA_SECRET);
		const driver = make();
		expect(await driver.probe()).toEqual({ status: "absent" });
		await expect(driver.putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "refused", message: expect.stringContaining("not set up for you") });
		expect(gcp.count("add")).toBe(0);
	});

	it("reaches only the person's own secret: another person's token is refused on it", async () => {
		await make().putIdentity(identity("Ada's"));
		token = GRACE_TOKEN;
		const grace = make();
		expect((await grace.list()).index.identities).toEqual([]);
		await grace.putIdentity(identity("Grace's"));
		expect(labels(gcp.newest(ADA_SECRET))).toEqual(["Ada's"]);
		expect(labels(gcp.newest(GRACE_SECRET))).toEqual(["Grace's"]);
		expect(gcp.sent.filter(request => request.url.includes(ADA_SECRET)).every(request => request.sub === ADA_SUB)).toBe(true);
	});

	it("takes a secret without versions for an empty keychain, and makes version 1", async () => {
		gcp.provision(ADA_SUB, ADA_SECRET, false);
		const driver = make();
		expect(await driver.probe()).toEqual({ status: "unlocked", index: { keys: [], identities: [] } });
		await driver.putIdentity(identity("Root"));
		expect(gcp.secrets.get(ADA_SECRET)?.versions).toHaveLength(1);
	});

	it("refuses a change that would not fit in one version (64 KiB), and adds nothing", async () => {
		const driver = make();
		for (const label of ["One", "Two", "Three", "Four"]) await driver.putKey(bigKey(label));
		const versions = gcp.secrets.get(ADA_SECRET)?.versions.length;
		const adds = gcp.count("add");
		await expect(driver.putKey(bigKey("Five"))).rejects.toMatchObject({ reason: "invalid", message: expect.stringMatching(/^This does not fit: Google Cloud Secret Manager keeps at most 64 KiB in your keychain's secret, and with this change it would be 7\d KiB/) });
		expect(gcp.secrets.get(ADA_SECRET)?.versions.length).toBe(versions);
		expect(gcp.count("add")).toBe(adds);
	});

	it("leaves a version it does not recognise, or that was changed on the way, as it is", async () => {
		gcp.secrets.get(ADA_SECRET)?.versions.push({ text: "not a keychain", state: "ENABLED" });
		await expect(make().putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "refused" });
		gcp.secrets.get(ADA_SECRET)?.versions.pop();
		gcp.tamper = body => ({ ...body, payload: { ...(body.payload as object), dataCrc32c: "1" } });
		await expect(make().putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "refused" });
		gcp.tamper = body => ({ ...body, name: `projects/${PROJECT_NUMBER}/secrets/${GRACE_SECRET}/versions/1` });
		await expect(make().list()).rejects.toMatchObject({ reason: "refused" });
		expect(gcp.count("add")).toBe(0);
	});

	it("neither reads nor writes a keychain whose latest version an administrator disabled", async () => {
		const secret = gcp.secrets.get(ADA_SECRET);
		secret?.versions.push({ text: secret.versions[0].text, state: "DISABLED" });
		const driver = make();
		expect(await driver.probe()).toEqual({ status: "absent" });
		await expect(driver.putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "refused", message: expect.stringContaining("disabled") });
		expect(gcp.count("add")).toBe(0);
	});

	it("waits and tries again while Google is busy, and says Google is busy when it keeps on", async () => {
		const driver = make();
		gcp.throttle = 2;
		await driver.putIdentity(identity("Root"));
		gcp.throttle = 100;
		await expect(driver.list()).rejects.toMatchObject({ reason: "unreachable", message: expect.stringContaining("busy") });
	});

	it("says what STS refused in its own words, never Google's", async () => {
		token = fakeIdToken({ sub: "stranger" });
		const failure = await make().list().catch((error: unknown) => error);
		expect(failure).toMatchObject({ reason: "refused", message: expect.stringContaining("did not accept your sign-in") });
		expect(String((failure as Error).message)).not.toContain("fake");
	});

	describe("reads that lag and saves from elsewhere", () => {
		it("reads past a `latest` that lags: a save never starts from an older version", async () => {
			const driver = make();
			await driver.putIdentity(identity("One"));
			await driver.putIdentity(identity("Two"));
			gcp.latestLag = 2;
			expect((await make().list()).index.identities.map(entry => entry.label)).toEqual(["One", "Two"]);
			await make({ written: tabMemory() }).putIdentity(identity("Three"));
			expect(labels(gcp.newest(ADA_SECRET))).toEqual(["One", "Two", "Three"]);
		});

		it("starts from this browser's last save when `latest` has not caught up with it", async () => {
			const written = tabMemory();
			const driver = make({ written });
			await driver.putIdentity(identity("One"));
			expect(written.get()?.version).toBe(2);
			gcp.latestLag = 1;
			await driver.putIdentity(identity("Two"));
			expect(labels(gcp.newest(ADA_SECRET))).toEqual(["One", "Two"]);
			expect(gcp.sent.filter(request => request.kind === "access").at(-2)?.url).toMatch(/\/versions\/2:access$/);
		});

		it("applies the change again on top of a version another device added between its read and its write", async () => {
			const driver = make();
			await driver.putIdentity(identity("Mine"));
			const elsewhere = make({ written: tabMemory() });
			let once = true;
			gcp.beforeAdd = () => {
				if (!once) return;
				once = false;
				// Another device's save, made on the same version this one read.
				const secret = gcp.secrets.get(ADA_SECRET);
				const theirs = JSON.parse(secret?.versions.at(-1)?.text ?? "{}") as { seq: number; history: [number, string][]; index: { identities: unknown[] }; identities: Record<string, unknown> };
				theirs.index.identities.push({ id: "otherdevice000000000", label: "Theirs", user: "root", kind: "password" });
				theirs.identities.otherdevice000000000 = { v: 1, password: "theirs" };
				theirs.seq += 1;
				theirs.history = [...theirs.history, [theirs.seq, "otherdevice"]];
				secret?.versions.push({ text: JSON.stringify(theirs), state: "ENABLED" });
			};
			await elsewhere.putIdentity(identity("Second"));
			expect(labels(gcp.newest(ADA_SECRET))).toEqual(["Mine", "Theirs", "Second"]);
			expect(gcp.count("add")).toBe(3);
		});

		it("tells the person when another device's save replaced their last one, instead of saving on top in silence", async () => {
			const written = tabMemory();
			const driver = make({ written });
			await driver.putIdentity(identity("Mine"));
			// Another device saved on the version before this one's save, and did not notice (three devices at once).
			const secret = gcp.secrets.get(ADA_SECRET);
			secret?.versions.push({ text: secret.versions[0].text.replace('"v":1,', '"v":1,"seq":1,"history":[[1,"otherdevice"]],'), state: "ENABLED" });
			await expect(driver.putIdentity(identity("Next"))).rejects.toMatchObject({ reason: "conflict", message: expect.stringContaining("replaced") });
			expect(gcp.count("add")).toBe(1);
			// Said once: the next save starts from what Google has now.
			await driver.putIdentity(identity("Next"));
			expect(labels(gcp.newest(ADA_SECRET))).toEqual(["Next"]);
		});

		it("reads a disabled version that a lagging `latest` points to as no reason to stop, and walks on to the newest", async () => {
			const secret = gcp.secrets.get(ADA_SECRET);
			await make().putIdentity(identity("One"));
			if (secret) secret.versions[0].state = "DISABLED";
			gcp.latestLag = 1;
			expect((await make().list()).index.identities.map(entry => entry.label)).toEqual(["One"]);
		});

		describe("when this browser remembers a version past the secret's newest (it was deleted and made again)", () => {
			const SECRET_NAME = () => `projects/${FAKE_GCP.project}/secrets/${ADA_SECRET}`;
			/** The labels of every version this browser adds, as sent. */
			const sentLabels = (): string[][] => gcp.sent.filter(request => request.kind === "add").map(request => labels(new TextDecoder().decode(Uint8Array.from(atob((JSON.parse(request.body) as { payload: { data: string } }).payload.data), char => char.codePointAt(0) ?? 0))));

			beforeEach(async () => {
				const seed = make({ written: tabMemory() });
				await seed.putIdentity(identity("One"));
				await seed.putIdentity(identity("Two"));
				gcp.sent.length = 0;
			});

			it("reads what the secret holds and never adds a version without it", async () => {
				const written = tabMemory();
				written.set({ seq: 9, versionId: "old-save", at: gcp.now - 3_600_000, version: 10, secret: SECRET_NAME() });
				const driver = make({ written });
				expect((await driver.list()).index.identities.map(entry => entry.label)).toEqual(["One", "Two"]);
				// Its last save is gone with the old secret: said once, then saved on what is there.
				await expect(driver.putIdentity(identity("Three"))).rejects.toMatchObject({ reason: "conflict" });
				await driver.putIdentity(identity("Three"));
				expect(sentLabels()).toEqual([["One", "Two", "Three"]]);
			});

			it("takes a memory of another secret (other settings) for none", async () => {
				const written = tabMemory();
				written.set({ seq: 9, versionId: "old-save", at: gcp.now - 3_600_000, version: 10, secret: `projects/elsewhere/secrets/${ADA_SECRET}` });
				const driver = make({ written });
				expect((await driver.list()).index.identities.map(entry => entry.label)).toEqual(["One", "Two"]);
				await driver.putIdentity(identity("Three"));
				expect(sentLabels()).toEqual([["One", "Two", "Three"]]);
			});
		});

		describe("an addVersion whose answer failed", () => {
			const googleError = (status: number, code: string) => new Response(JSON.stringify({ error: { code: status, status: code } }), { status });
			/** The first addVersion is carried out, but answered 503 (the answer failed). */
			const addedButFailed = () => {
				let failed = false;
				return async (input: RequestInfo | URL, init?: RequestInit) => {
					const answer = await gcp.fetcher(input, init);
					if (failed || !urlOf(input).endsWith(ADD_VERSION)) return answer;
					failed = true;
					return googleError(503, "UNAVAILABLE");
				};
			};
			/** The first addVersion is refused before anything is done (429). */
			const throttledOnce = () => {
				let failed = false;
				return async (input: RequestInfo | URL, init?: RequestInit) => {
					if (failed || !urlOf(input).endsWith(ADD_VERSION)) return gcp.fetcher(input, init);
					failed = true;
					return googleError(429, "RESOURCE_EXHAUSTED");
				};
			};

			it("is not sent again when Google may have added it, and counts as saved when the newest version holds it", async () => {
				const driver = make({ fetcher: addedButFailed() });
				await driver.putIdentity(identity("Root"));
				expect(gcp.count("add")).toBe(1);
				expect(gcp.secrets.get(ADA_SECRET)?.versions.map(version => labels(version.text))).toEqual([[], ["Root"]]);
				await driver.putIdentity(identity("Other"));
				expect(labels(gcp.newest(ADA_SECRET))).toEqual(["Root", "Other"]);
			});

			it("still applies the change again on another device's save it landed on top of, when the answer to it failed", async () => {
				let once = true;
				gcp.beforeAdd = id => {
					if (!once) return;
					once = false;
					// Another device's save of B1, made on version 1 as this one's was, lands first.
					const secret = gcp.secrets.get(id);
					const theirs = JSON.parse(secret?.versions[0].text ?? "{}") as { seq?: number; history?: [number, string][]; index: { identities: unknown[] }; identities: Record<string, unknown> };
					theirs.seq = 1;
					theirs.history = [[1, "bsave1"]];
					theirs.index.identities.push({ id: "bbbbbbbbbbbbbbbbbbbb", label: "B1", user: "root", kind: "password" });
					theirs.identities.bbbbbbbbbbbbbbbbbbbb = { v: 1, password: "b" };
					secret?.versions.push({ text: JSON.stringify(theirs), state: "ENABLED" });
				};
				await make({ fetcher: addedButFailed(), written: tabMemory() }).putIdentity(identity("A1"));
				expect(labels(gcp.newest(ADA_SECRET)).sort((a, b) => a.localeCompare(b))).toEqual(["A1", "B1"]);
				expect(gcp.count("add")).toBe(2);
			});

			/**
			 * B's save (an identity labelled `theirs`) goes in before this browser's, whose answer is lost after C added
			 * one (labelled `later`) on top of it: the fetcher for this browser's driver.
			 */
			const lostBetween = (theirs: string, later: string) => {
				let once = true;
				gcp.beforeAdd = id => {
					if (!once) return;
					once = false;
					const secret = gcp.secrets.get(id);
					const b = JSON.parse(secret?.versions[0].text ?? "{}") as { seq?: number; history?: [number, string][]; index: { identities: unknown[] }; identities: Record<string, unknown> };
					b.seq = 1;
					b.history = [[1, "bsave1"]];
					b.index.identities.push({ id: "bbbbbbbbbbbbbbbbbbbb", label: theirs, user: "root", kind: "password" });
					b.identities.bbbbbbbbbbbbbbbbbbbb = { v: 1, password: "b" };
					secret?.versions.push({ text: JSON.stringify(b), state: "ENABLED" });
				};
				let failed = false;
				return async (input: RequestInfo | URL, init?: RequestInit) => {
					const answer = await gcp.fetcher(input, init);
					if (failed || !urlOf(input).endsWith(ADD_VERSION)) return answer;
					failed = true;
					// Device C reads the newest (ours, v3) and adds v4 on top of it, before our recovery read.
					const secret = gcp.secrets.get(ADA_SECRET);
					const c = JSON.parse(secret?.versions.at(-1)?.text ?? "{}") as { seq: number; history: [number, string][]; index: { identities: unknown[] }; identities: Record<string, unknown> };
					c.seq += 1;
					c.history = [...c.history, [c.seq, "csave"]];
					c.index.identities.push({ id: "cccccccccccccccccccc", label: later, user: "root", kind: "password" });
					c.identities.cccccccccccccccccccc = { v: 1, password: "c" };
					secret?.versions.push({ text: JSON.stringify(c), state: "ENABLED" });
					return googleError(503, "UNAVAILABLE");
				};
			};
			const historyOf = (text: string | undefined) => (JSON.parse(text ?? "{}") as { history: [number, string][] }).history;

			it("carries another device's save in between onto the versions added on top of this one's, when its answer was lost", async () => {
				await make({ fetcher: lostBetween("B1", "C1"), written: tabMemory() }).putIdentity(identity("A1"));
				expect(labels(gcp.newest(ADA_SECRET)).sort((a, b) => a.localeCompare(b))).toEqual(["A1", "B1", "C1"]);
				// B's device finds its save kept: the newest version's history lists it.
				expect(historyOf(gcp.newest(ADA_SECRET))).toContainEqual([1, "bsave1"]);
			});

			it("leaves the save in between replaced, and adds nothing, when carrying it would list a label twice", async () => {
				await make({ fetcher: lostBetween("Same", "same"), written: tabMemory() }).putIdentity(identity("A1"));
				// C's version stays the newest, as C saved it: no version holds both, nor one of them renamed.
				expect(gcp.secrets.get(ADA_SECRET)?.versions).toHaveLength(4);
				expect(labels(gcp.newest(ADA_SECRET))).toEqual(["A1", "same"]);
				// B's device is told its save was replaced: the newest version's history does not list it.
				expect(historyOf(gcp.newest(ADA_SECRET))).not.toContainEqual([1, "bsave1"]);
			});

			it("answers with the newest version, its own carry, when the carry cannot go onto a save that landed before it", async () => {
				const fetcher = lostBetween("B1", "C1");
				const lost = gcp.beforeAdd;
				let adds = 0;
				gcp.beforeAdd = id => {
					lost(id);
					adds += 1;
					if (adds !== 2) return;
					// Device E, which read version 1, saves "b1" just before the carry of B's "B1" lands: B's cannot go on E's.
					const secret = gcp.secrets.get(id);
					const e = JSON.parse(secret?.versions[0].text ?? "{}") as { seq?: number; history?: [number, string][]; index: { identities: unknown[] }; identities: Record<string, unknown> };
					e.seq = 1;
					e.history = [[1, "esave1"]];
					e.index.identities.push({ id: "eeeeeeeeeeeeeeeeeeee", label: "b1", user: "root", kind: "password" });
					e.identities.eeeeeeeeeeeeeeeeeeee = { v: 1, password: "e" };
					secret?.versions.push({ text: JSON.stringify(e), state: "ENABLED" });
				};
				const { index } = await make({ fetcher, written: tabMemory() }).putIdentity(identity("A1"));
				expect(gcp.secrets.get(ADA_SECRET)?.versions).toHaveLength(6);
				expect(labels(gcp.newest(ADA_SECRET)).sort((a, b) => a.localeCompare(b))).toEqual(["A1", "B1", "C1"]);
				expect(index.identities.map(entry => entry.label)).toEqual(labels(gcp.newest(ADA_SECRET)));
			});

			it("fails, saying Google is busy, when the version was not added", async () => {
				const flaky = async (input: RequestInfo | URL, init?: RequestInit) => {
					if (urlOf(input).endsWith(ADD_VERSION)) {
						gcp.sent.push({ kind: "add", url: urlOf(input), headers: new Headers(), body: "", credentials: undefined, sub: "" });
						return new Response(JSON.stringify({ error: { code: 504, status: "DEADLINE_EXCEEDED" } }), { status: 504 });
					}
					return gcp.fetcher(input, init);
				};
				await expect(make({ fetcher: flaky }).putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "unreachable", message: expect.stringContaining("busy") });
				expect(gcp.count("add")).toBe(1);
				expect(gcp.secrets.get(ADA_SECRET)?.versions).toHaveLength(1);
			});

			it("is sent again when Google refused it before doing anything (429)", async () => {
				await make({ fetcher: throttledOnce() }).putIdentity(identity("Root"));
				expect(gcp.count("add")).toBe(1);
				expect(gcp.secrets.get(ADA_SECRET)?.versions.map(version => labels(version.text))).toEqual([[], ["Root"]]);
			});
		});

		describe("another device's save made on the same version, before its repair lands", () => {
			/** Device A saves A1 (version 2); device B's save of B1 on version 1 lands as version 3, unrepaired. */
			const race = async () => {
				const written = tabMemory();
				const a = make({ written });
				await a.putIdentity(identity("A1"));
				const secret = gcp.secrets.get(ADA_SECRET);
				const theirs = JSON.parse(secret?.versions[0].text ?? "{}") as { seq?: number; history?: [number, string][]; index: { identities: unknown[] }; identities: Record<string, unknown> };
				theirs.seq = 1;
				theirs.history = [[1, "bsave1"]];
				theirs.index.identities.push({ id: "bbbbbbbbbbbbbbbbbbbb", label: "B1", user: "root", kind: "password" });
				theirs.identities.bbbbbbbbbbbbbbbbbbbb = { v: 1, password: "b" };
				secret?.versions.push({ text: JSON.stringify(theirs), state: "ENABLED" });
				// B's repair: B1 applied again on top of A's version 2.
				const repair = () => {
					const mine = JSON.parse(secret?.versions[1].text ?? "{}") as typeof theirs & { seq: number; history: [number, string][] };
					mine.index.identities.push(theirs.index.identities[0]);
					mine.identities = { ...mine.identities, ...theirs.identities };
					mine.history = [...mine.history, [mine.seq + 1, "bsave2"]];
					mine.seq += 1;
					secret?.versions.push({ text: JSON.stringify(mine), state: "ENABLED" });
				};
				return { a, written, repair };
			};

			it("reads again after a moment, and saves on B's repair without telling anyone of a replacement", async () => {
				const { written, repair } = await race();
				let waited = 0;
				const a = make({ written, sleep: async () => {
					waited++;
					repair();
				} });
				await a.putIdentity(identity("A2"));
				expect(waited).toBe(1);
				expect(labels(gcp.newest(ADA_SECRET))).toEqual(["A1", "B1", "A2"]);
			});

			it("tells the person once, not again when B's repair lands", async () => {
				const { a, repair } = await race();
				await expect(a.putIdentity(identity("A2"))).rejects.toMatchObject({ reason: "conflict", message: expect.stringContaining("replaced") });
				repair();
				await a.putIdentity(identity("A2"));
				expect(labels(gcp.newest(ADA_SECRET))).toEqual(["A1", "B1", "A2"]);
			});
		});

		it("gives up, saying so, when its keychain keeps being changed elsewhere", async () => {
			// Another device saves the empty keychain again just before every save of this one.
			gcp.beforeAdd = id => gcp.secrets.get(id)?.versions.push({ text: gcp.secrets.get(id)?.versions[0].text ?? "", state: "ENABLED" });
			await expect(make().putIdentity(identity("Root"))).rejects.toMatchObject({ reason: "conflict" });
			expect(gcp.count("add")).toBe(5);
		});
	});

	describe("another person signing in during an operation", () => {
		for (const lock of [false, true]) {
			it(`never writes the first person's keychain into the second person's secret (${lock ? "the page closed the keychain" : "only the ID token changed"})`, async () => {
				const driver = make();
				await driver.putIdentity(identity("Ada's"));
				gcp.beforeAdd = () => undefined;
				let swapped = false;
				const original = gcp.fetcher;
				const swapping = make({
					fetcher: async (input, init) => {
						const answer = await original(input, init);
						if (!swapped && urlOf(input).endsWith(":access")) {
							swapped = true;
							token = GRACE_TOKEN;
							if (lock) swapping.lock();
						}
						return answer;
					},
				});
				await expect(swapping.putIdentity(identity("Ada's second"))).rejects.toMatchObject({ reason: "sign_in" });
				expect(labels(gcp.newest(GRACE_SECRET))).toEqual([]);
				expect(labels(gcp.newest(ADA_SECRET))).toEqual(["Ada's"]);
				expect(gcp.sent.filter(request => request.sub === GRACE_SUB || new URLSearchParams(request.body).get("subject_token") === GRACE_TOKEN)).toHaveLength(0);
			});
		}

		it("sends nothing more once the keychain was closed, not even to STS", async () => {
			let release: () => void = () => undefined;
			const gate = new Promise<void>(resolve => (release = resolve));
			const driver = make({ idToken: async () => (await gate, token) });
			const listing = driver.list();
			driver.lock();
			release();
			await expect(listing).rejects.toMatchObject({ reason: "sign_in" });
			expect(gcp.sent).toHaveLength(0);
		});
	});
});

const STS_TOKEN = "ya29.abcdefghijklmnop";

/** Another device's save of `label`, made by a driver of its own on version 1 of a copy of the secret. */
async function savedOnVersion1(label: string): Promise<string> {
	const copy = new FakeGcp();
	copy.provision(ADA_SUB, ADA_SECRET);
	await new GcpDriver({ settings: FAKE_GCP, idToken: async () => ADA_TOKEN, fetcher: copy.fetcher, now: () => copy.now, sleep: async () => undefined, written: tabMemory() }).putIdentity(identity(label));
	return copy.newest(ADA_SECRET) ?? "";
}

describe("saves another device made on the same version (review round 2)", () => {
	let gcp: FakeGcp;
	let theirs = "";
	const make = (more: Partial<GcpOptions> = {}) => new GcpDriver({ settings: FAKE_GCP, idToken: async () => ADA_TOKEN, fetcher: gcp.fetcher, now: () => gcp.now, sleep: async () => undefined, ...more });
	const landTheirs = () => gcp.secrets.get(ADA_SECRET)?.versions.push({ text: theirs, state: "ENABLED" });
	beforeEach(async () => {
		theirs = await savedOnVersion1("B1");
		gcp = new FakeGcp();
		gcp.provision(ADA_SUB, ADA_SECRET);
	});

	it("an addVersion answered 503 that did not land: busy, nothing added", async () => {
		const flaky = async (input: RequestInfo | URL, init?: RequestInit) => {
			if (urlOf(input).endsWith(ADD_VERSION)) return new Response(JSON.stringify({ error: { status: "UNAVAILABLE" } }), { status: 503 });
			return gcp.fetcher(input, init);
		};
		await expect(make({ written: tabMemory(), fetcher: flaky }).putIdentity(identity("A1"))).rejects.toMatchObject({ message: expect.stringContaining("busy") });
		expect(gcp.secrets.get(ADA_SECRET)?.versions).toHaveLength(1);
	});

	it("memory of a secret under another prefix counts for nothing when the prefix is changed back", async () => {
		const written = tabMemory();
		await make({ written }).putIdentity(identity("A1"));
		const otherSecret = await secretIdOf("other-", ADA_SUB);
		gcp.provision(ADA_SUB, otherSecret);
		const other = make({ written, settings: { ...FAKE_GCP, secretPrefix: "other-" } });
		expect((await other.list()).index.identities).toHaveLength(0);
		await other.putIdentity(identity("O1"));
		expect(labels(gcp.newest(otherSecret))).toEqual(["O1"]);
		const back = make({ written });
		expect((await back.list()).index.identities.map(entry => entry.label)).toEqual(["A1"]);
		await back.putIdentity(identity("A2"));
		expect(labels(gcp.newest(ADA_SECRET))).toEqual(["A1", "A2"]);
	});

	it("a replacement is told once, then saves go on", async () => {
		const a = make({ written: tabMemory() });
		await a.putIdentity(identity("A1"));
		landTheirs();
		await expect(a.putIdentity(identity("A2"))).rejects.toMatchObject({ message: expect.stringContaining("replaced") });
		await a.putIdentity(identity("A2"));
		expect(labels(gcp.newest(ADA_SECRET))).toEqual(["B1", "A2"]);
	});
});

describe("what Google answers", () => {
	it("takes STS's bearer token and lifetime only", () => {
		expect(readToken(200, JSON.stringify({ access_token: STS_TOKEN, token_type: "Bearer", expires_in: 900 }))).toEqual({ accessToken: STS_TOKEN, lifetimeMs: 900_000 });
		for (const body of [{ access_token: STS_TOKEN, token_type: "MAC", expires_in: 900 }, { access_token: "short", token_type: "Bearer", expires_in: 900 }, { access_token: "ya29 abcdefghijklmnop", token_type: "Bearer", expires_in: 900 }, { access_token: STS_TOKEN, token_type: "Bearer", expires_in: -1 }]) {
			expect(() => readToken(200, JSON.stringify(body))).toThrow(/cannot read/);
		}
		expect(() => readToken(400, JSON.stringify({ error: "invalid_target", error_description: "secret details" }))).toThrow(/^invalid_target \(400\)$/);
	});

	it("takes a version of this secret only, answered by project ID or number", () => {
		const secret = "projects/shellsetu-test/secrets/kc-1";
		expect(versionOf("projects/123456789012/secrets/kc-1/versions/7", secret)).toBe(7);
		expect(versionOf("projects/shellsetu-test/secrets/kc-1/versions/1", secret)).toBe(1);
		for (const name of ["projects/1/secrets/kc-2/versions/7", "projects/1/secrets/kc-1/versions/0", "projects/1/secrets/kc-1/versions/9007199254740993", "projects/1/secrets/kc-1/versions/1234567890123456", "projects/1/secrets/kc-1/versions/latest", "projects/1/locations/x/secrets/kc-1/versions/1", 7]) {
			expect(() => versionOf(name, secret)).toThrow(/another secret/);
		}
	});

	it("checks a payload's size, encoding and CRC32C", () => {
		const encode = (bytes: Uint8Array) => btoa(String.fromCodePoint(...bytes));
		const text = new TextEncoder().encode('{"v":1}');
		expect(payloadText({ data: encode(text), dataCrc32c: String(crc32c(text)) })).toBe('{"v":1}');
		expect(payloadText({ data: encode(text) })).toBe('{"v":1}');
		for (const payload of [{ data: encode(text), dataCrc32c: "12" }, { data: "!!" }, { data: "QUJDR" }, { data: "Q===" }, { data: encode(new Uint8Array([0xff, 0xfe])) }, { data: btoa("x".repeat(65537)) }, null]) {
			expect(() => payloadText(payload)).toThrow(/does not recognise/);
		}
	});
});
