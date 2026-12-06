import { describe, expect, it } from "vitest";
import { sanitizeIdentityRef, isLabel } from "../lib/identityRef";
import { identitiesUsing, isStorablePassword, keyOf, keyTextProblem, labelTaken, LIMITS, listedIds, newId, sanitizeIndex, sanitizeKeySecret, sanitizePassword, storedIndex, type IdentitySummary, type KeychainIndex, type KeySummary } from "./model";
import { identityDeleteQuestion, keyDeleteQuestion } from "./questions";

const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const CERTIFICATE = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ example\n";
const FINGERPRINT = `SHA256:${"B".repeat(43)}`;
const id = (letter: string) => letter.repeat(20);
const key = (letter: string, label: string): KeySummary => ({ id: id(letter), label, type: "ssh-ed25519", fingerprint: FINGERPRINT, certificate: false, encrypted: false });

describe("a reference to an identity, as the browser stores it", () => {
	it("is an ID and a label, and nothing else that was stored with them", () => {
		expect(sanitizeIdentityRef({ id: id("a"), label: "Database servers", user: "root", password: "x" })).toEqual({ id: id("a"), label: "Database servers" });
	});

	it("is nothing when either is not what the keychain makes", () => {
		for (const raw of [null, "text", [], { id: id("a") }, { id: "short", label: "x" }, { id: "../../index0000000000", label: "x" }, { id: id("A"), label: "x" }, { id: id("a"), label: "" }, { id: id("a"), label: "x".repeat(65) }, { id: id("a"), label: "two\nlines" }, { id: id("a"), label: 5 }]) {
			expect(sanitizeIdentityRef(raw), JSON.stringify(raw)).toBeNull();
		}
	});

	it("a label is one line of 1 to 64 characters without surrounding spaces", () => {
		expect(isLabel("Web servers (prod)")).toBe(true);
		expect(isLabel("x".repeat(64))).toBe(true);
		for (const bad of ["", " padded", "padded ", "tab\there", "x".repeat(65), undefined, 3]) expect(isLabel(bad)).toBe(false);
	});
});

describe("IDs", () => {
	it("are 20 characters that are safe as a path segment, and do not repeat", () => {
		const made = new Set(Array.from({ length: 200 }, newId));
		expect(made.size).toBe(200);
		for (const one of made) expect(one).toMatch(/^[a-z0-9]{20}$/);
	});

	it("of a listing are only what is an ID: folders and other names are left out, and the count is bounded", () => {
		expect(listedIds([id("a"), "sub/", "index", 7, null, id("b"), "../x"], 10)).toEqual([id("a"), id("b")]);
		expect(listedIds(Array.from({ length: 50 }, () => id("c")), 5)).toHaveLength(5);
	});
});

describe("the index", () => {
	it("keeps only the known fields of valid entries, each ID once, up to the limits", () => {
		const raw = {
			v: 1,
			extra: "ignored",
			keys: [{ ...key("a", "Laptop"), certificate: "yes", note: "dropped" }, key("a", "Again"), { ...key("b", "Bad type"), type: "RSA KEY" }, { ...key("c", "Bad fp"), fingerprint: "SHA256:short" }],
			identities: [
				{ id: id("d"), label: "Pw", user: "root", kind: "password", password: "must not be kept" },
				{ id: id("e"), label: "Key", user: "deploy", kind: "key", key: id("a") },
				{ id: id("f"), label: "Unknown kind", user: "root", kind: "token" },
			],
		};
		expect(sanitizeIndex(raw)).toEqual({
			keys: [{ id: id("a"), label: "Laptop", type: "ssh-ed25519", fingerprint: FINGERPRINT, certificate: false, encrypted: false }],
			identities: [
				{ id: id("d"), label: "Pw", user: "root", kind: "password" },
				{ id: id("e"), label: "Key", user: "deploy", kind: "key", key: id("a") },
			],
		});
		const many = Array.from({ length: LIMITS.identities + 50 }, (_, n) => ({ id: String(n).padStart(20, "0"), label: `Identity ${n}`, user: "root", kind: "password" }));
		expect(sanitizeIndex({ identities: many }).identities).toHaveLength(LIMITS.identities);
		expect(sanitizeIndex({ keys: Array.from({ length: 5000 }, () => "junk") }).keys).toEqual([]);
	});

	it("is stored with a format number and nothing that is not a line", () => {
		const index: KeychainIndex = { keys: [key("a", "Laptop")], identities: [{ id: id("d"), label: "Pw", user: "root", kind: "password" }] };
		expect(storedIndex(index)).toEqual({ v: 1, ...index });
		expect(storedIndex({ keys: [], identities: [{ id: id("d"), label: "Pw", user: "root", kind: "password", password: "leaked" } as IdentitySummary] })).toEqual({ v: 1, keys: [], identities: [{ id: id("d"), label: "Pw", user: "root", kind: "password" }] });
	});
});

describe("what is stored as a secret", () => {
	it("a key is a private key's text within the size limit, with a certificate or without", () => {
		expect(sanitizeKeySecret({ v: 1, privateKey: KEY })).toEqual({ privateKey: KEY });
		expect(sanitizeKeySecret({ v: 1, privateKey: KEY, certificate: CERTIFICATE, passphrase: "never kept" })).toEqual({ privateKey: KEY, certificate: CERTIFICATE });
		expect(sanitizeKeySecret({ privateKey: KEY, certificate: "" })).toEqual({ privateKey: KEY });
		for (const raw of [null, "key", { privateKey: 5 }, { privateKey: "ssh-ed25519 AAAA" }, { privateKey: KEY, certificate: 1 }, { privateKey: KEY, certificate: KEY }, { privateKey: `${KEY}${"A".repeat(LIMITS.keyText)}` }]) {
			expect(sanitizeKeySecret(raw), JSON.stringify(raw).slice(0, 60)).toBeNull();
		}
	});

	it("says what is wrong with a key that cannot be kept", () => {
		expect(keyTextProblem(KEY)).toBeNull();
		expect(keyTextProblem(KEY, CERTIFICATE)).toBeNull();
		expect(keyTextProblem(CERTIFICATE)).toBe("That is not a private key.");
		expect(keyTextProblem(KEY, "ssh-ed25519 AAAA public")).toBe("That is not an SSH certificate.");
		expect(keyTextProblem(KEY, `${CERTIFICATE.trim()}${"A".repeat(LIMITS.keyText)}`)).toMatch(/certificate is too large/);
		// The limit is in bytes, not characters.
		expect(keyTextProblem(`${KEY}${"é".repeat(LIMITS.keyText / 2)}`)).toMatch(/too large/);
	});

	it("a password is one line of 1 to 1024 characters", () => {
		expect(sanitizePassword({ v: 1, password: "p4ss word" })).toBe("p4ss word");
		expect(isStorablePassword("x".repeat(LIMITS.password))).toBe(true);
		for (const bad of ["", "x".repeat(LIMITS.password + 1), "a\nb", "a\rb", "a\0b", 7, null]) expect(isStorablePassword(bad)).toBe(false);
		for (const raw of [null, [], "p", { password: ["p"] }, {}]) expect(sanitizePassword(raw)).toBeNull();
	});
});

describe("what depends on what", () => {
	const index: KeychainIndex = {
		keys: [key("a", "Laptop")],
		identities: [
			{ id: id("d"), label: "Web", user: "root", kind: "key", key: id("a") },
			{ id: id("e"), label: "Db", user: "deploy", kind: "key", key: id("a") },
			{ id: id("f"), label: "Pw", user: "root", kind: "password" },
			{ id: id("g"), label: "Orphaned", user: "root", kind: "key", key: id("z") },
		],
	};

	it("finds the identities that log in with a key, and the key of an identity", () => {
		expect(identitiesUsing(index, id("a")).map(identity => identity.label)).toEqual(["Web", "Db"]);
		expect(identitiesUsing(index, id("z")).map(identity => identity.label)).toEqual(["Orphaned"]);
		expect(keyOf(index, index.identities[0])?.label).toBe("Laptop");
		expect(keyOf(index, index.identities[2])).toBeNull();
		expect(keyOf(index, index.identities[3])).toBeNull();
	});

	it("labels are compared without regard to case, and an entry does not clash with itself", () => {
		expect(labelTaken(index.identities, "web")).toBe(true);
		expect(labelTaken(index.identities, "web", id("d"))).toBe(false);
		expect(labelTaken(index.identities, "Other")).toBe(false);
	});

	it("deleting a key that identities use says which, and asks", () => {
		expect(keyDeleteQuestion(index.keys[0], [])).toEqual({ title: "Delete the key “Laptop”?", body: "No identity uses it. The key is removed from Vault with every earlier version; this cannot be undone." });
		const one = keyDeleteQuestion(index.keys[0], [index.identities[0]]);
		expect(one.title).toBe("Delete the key “Laptop”, which an identity uses?");
		expect(one.body).toContain("The identity “Web” logs in with it and will stop working.");
		const two = keyDeleteQuestion(index.keys[0], identitiesUsing(index, id("a")));
		expect(two.title).toBe("Delete the key “Laptop”, which 2 identities use?");
		expect(two.body).toContain("“Web”, “Db”");
	});

	it("deleting an identity says which saved connections log in with it", () => {
		expect(identityDeleteQuestion(index.identities[2], []).body).toBe("Its password is removed from Vault with every earlier version.");
		expect(identityDeleteQuestion(index.identities[0], []).body).toBe("The key it uses stays in the keychain.");
		expect(identityDeleteQuestion(index.identities[2], ["dev"]).body).toContain("Your saved connection to dev logs in with it: the next click on that server will say that it is gone");
		expect(identityDeleteQuestion(index.identities[2], ["dev", "pw"]).body).toContain("Your saved connections to dev, pw log in with it");
	});
});
