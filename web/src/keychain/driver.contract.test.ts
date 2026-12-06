/**
 * One suite, every driver: what the interface promises (driver.ts) holds the same for the Vault adapter (against the
 * in-memory Vault), the browser keychain (against an in-memory backend, unlocked), the AWS keychain (against an
 * in-memory STS and Secrets Manager) and the GCP keychain (against an in-memory Google STS and Secret Manager). Only how a stray secret is planted differs between them.
 */
import { beforeEach, describe, expect, it } from "vitest";
import type { KeychainDriver } from "./driver";
import { AwsDriver } from "./drivers/aws/aws";
import { ADA_SUB, ADA_TOKEN, FAKE_AWS, FakeAws } from "./drivers/aws/fakeAws";
import { ADA_SUB as GCP_ADA, ADA_TOKEN as GCP_TOKEN, FAKE_GCP, FakeGcp } from "./drivers/gcp/fakeGcp";
import { GcpDriver, secretIdOf } from "./drivers/gcp/gcp";
import { MemoryBackend } from "./drivers/local/backend";
import { recordAad, seal } from "./drivers/local/crypto";
import { LocalDriver } from "./drivers/local/local";
import { testKdf } from "./drivers/local/testKdf";
import { vaultDriver } from "./drivers/vault";
import { FakeVault, FAKE_SETTINGS } from "./fakeVault";
import { KeychainError } from "./errors";
import { LIMITS } from "./model";

const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const CERTIFICATE = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ example\n";
const FINGERPRINT = `SHA256:${"a".repeat(43)}`;
const PASSWORD = "correct horse battery staple";
const STRAY = "abcdefghij0123456789";
const newKey = (label = "Laptop", certificate?: string) => ({ label, privateKey: KEY, certificate, type: "ssh-ed25519", fingerprint: FINGERPRINT, encrypted: false });

interface Subject {
	driver: KeychainDriver;
	/** Puts a secret into storage that the index does not name. */
	plantStray(): Promise<void>;
}

const subjects: Record<string, () => Promise<Subject>> = {
	async vault() {
		const vault = new FakeVault();
		const driver = vaultDriver(() => ({ settings: FAKE_SETTINGS, fetcher: vault.fetcher, token: async () => "ada-jwt" }));
		return {
			driver,
			plantStray: async () => {
				vault.secrets.set(`shellsetu/${"11111111-2222-3333-4444-555555555555"}/identities/${STRAY}`, { version: 1, data: { v: 1, password: PASSWORD } });
			},
		};
	},
	async aws() {
		const aws = new FakeAws();
		const driver = new AwsDriver({ settings: FAKE_AWS, idToken: async () => ADA_TOKEN, fetcher: aws.fetcher, now: () => aws.now, sleep: async () => undefined });
		return {
			driver,
			plantStray: async () => {
				const name = `${FAKE_AWS.secretPrefix}${ADA_SUB}/keychain`;
				const stored = aws.secrets.get(name);
				const empty = { v: 1, index: { v: 1, keys: [], identities: [] }, keys: {}, identities: {} as Record<string, unknown> };
				const document = stored ? (JSON.parse(stored.text) as typeof empty) : empty;
				document.identities[STRAY] = { v: 1, password: PASSWORD };
				aws.secrets.set(name, { text: JSON.stringify(document), version: (stored?.version ?? 0) + 1 });
			},
		};
	},
	async gcp() {
		const gcp = new FakeGcp();
		const secretId = await secretIdOf(FAKE_GCP.secretPrefix, GCP_ADA);
		const secret = gcp.provision(GCP_ADA, secretId);
		const driver = new GcpDriver({ settings: FAKE_GCP, idToken: async () => GCP_TOKEN, fetcher: gcp.fetcher, now: () => gcp.now, sleep: async () => undefined });
		return {
			driver,
			plantStray: async () => {
				const document = JSON.parse(secret.versions.at(-1)?.text ?? "{}") as { identities: Record<string, unknown> };
				document.identities[STRAY] = { v: 1, password: PASSWORD };
				secret.versions.push({ text: JSON.stringify(document), state: "ENABLED" });
			},
		};
	},
	async local() {
		const backend = new MemoryBackend();
		const driver = new LocalDriver({ scope: "local", backend, kdf: testKdf, params: { memoryKiB: 19 * 1024, passes: 2 } });
		await driver.setup("a long passphrase");
		return {
			driver,
			plantStray: async () => {
				// A record sealed with a key of its own: listing never decrypts what the index does not name.
				const other = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
				backend.records.set(`identities/${STRAY}`, await seal(other, recordAad("local", "identities", STRAY), { password: PASSWORD }));
			},
		};
	},
};

for (const [name, make] of Object.entries(subjects)) {
	describe(`the ${name} driver`, () => {
		let subject: Subject;
		let driver: KeychainDriver;
		beforeEach(async () => {
			subject = await make();
			driver = subject.driver;
		});

		it("probes as unlocked, and starts empty", async () => {
			expect((await driver.probe()).status).toBe("unlocked");
			expect(await driver.list()).toEqual({ index: { keys: [], identities: [] }, orphans: [] });
		});

		it("saves a key and identities, lists them without a secret, and gives each credential back", async () => {
			const { key } = await driver.putKey(newKey("Laptop", CERTIFICATE));
			const withKey = await driver.putIdentity({ label: "Deploy", user: "deploy", key: key.id });
			const withPassword = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
			const { index } = await driver.list();
			expect(index.keys).toEqual([key]);
			expect(index.identities.map(identity => identity.label)).toEqual(["Deploy", "Root"]);
			expect(JSON.stringify(index)).not.toContain(PASSWORD);
			expect(JSON.stringify(index)).not.toContain("PRIVATE KEY");
			expect(await driver.get(withPassword.identity.id)).toEqual({ kind: "password", label: "Root", user: "root", password: PASSWORD });
			expect(await driver.get(withKey.identity.id)).toEqual({ kind: "key", label: "Deploy", user: "deploy", keyLabel: "Laptop", privateKey: KEY, certificate: CERTIFICATE, encrypted: false });
		});

		it("refuses what the keychain does not keep, before storing anything", async () => {
			await expect(driver.putKey({ ...newKey(), privateKey: "not a key" })).rejects.toMatchObject({ reason: "invalid" });
			await expect(driver.putKey({ ...newKey(), fingerprint: "MD5:xx" })).rejects.toMatchObject({ reason: "invalid" });
			await expect(driver.putIdentity({ label: "Bad", user: "no spaces allowed", password: PASSWORD })).rejects.toMatchObject({ reason: "invalid" });
			await expect(driver.putIdentity({ label: "Bad", user: "root", password: "two\nlines" })).rejects.toMatchObject({ reason: "invalid" });
			await expect(driver.putIdentity({ label: " padded", user: "root", password: PASSWORD })).rejects.toMatchObject({ reason: "invalid" });
			await expect(driver.putIdentity({ label: "Orphan key", user: "root", key: STRAY })).rejects.toMatchObject({ reason: "key_missing" });
			expect((await driver.list()).index).toEqual({ keys: [], identities: [] });
		});

		it("keeps labels unique, regardless of case, and renames", async () => {
			const { identity } = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
			await expect(driver.putIdentity({ label: "root", user: "admin", password: PASSWORD })).rejects.toMatchObject({ reason: "invalid" });
			const index = await driver.rename("identities", identity.id, "Root on stage");
			expect(index.identities[0].label).toBe("Root on stage");
			await expect(driver.rename("identities", STRAY, "Gone")).rejects.toMatchObject({ reason: "missing" });
		});

		it("holds as many entries as the limits allow, and no more", async () => {
			for (let n = 0; n < LIMITS.keys; n++) await driver.putKey(newKey(`Key ${n}`));
			await expect(driver.putKey(newKey("One too many"))).rejects.toMatchObject({ reason: "invalid" });
			expect((await driver.list()).index.keys).toHaveLength(LIMITS.keys);
		});

		it("deletes: the line and the secret; identities that used a deleted key say so", async () => {
			const { key } = await driver.putKey(newKey());
			const { identity } = await driver.putIdentity({ label: "Deploy", user: "deploy", key: key.id });
			const password = await driver.putIdentity({ label: "Root", user: "root", password: PASSWORD });
			await driver.remove("keys", key.id);
			await expect(driver.get(identity.id)).rejects.toMatchObject({ reason: "key_missing" });
			const index = await driver.remove("identities", password.identity.id);
			expect(index.identities.map(entry => entry.id)).toEqual([identity.id]);
			await expect(driver.get(password.identity.id)).rejects.toBeInstanceOf(KeychainError);
			expect((await driver.list()).orphans).toEqual([]);
		});

		it("finds a stored secret the index does not name, and removes it when asked", async () => {
			await subject.plantStray();
			const { orphans } = await driver.list();
			expect(orphans).toEqual([{ kind: "identities", id: STRAY }]);
			await driver.removeOrphans(orphans);
			expect((await driver.list()).orphans).toEqual([]);
		});
	});
}
