import { describe, expect, it } from "vitest";
import { hostsFrom, MAX_HOSTS, merged, nameProblem, PersonalError, renamed, sanitizeHost, sanitizeHosts, storedHosts, targetOf, withHost, without, type PersonalHost } from "./model";

const host = (address: string, name = address, more: Partial<PersonalHost> = {}): PersonalHost => ({ address, name, at: 1, ...more });
const ID = "abcdefghij0123456789";

describe("a stored connection", () => {
	it("keeps only the known fields, and never anything secret", () => {
		const raw = { address: "192.0.2.10", name: "lab", user: "deploy", login: "password", identity: { id: ID, label: "Lab", password: "hunter2" }, at: 5, password: "hunter2", privateKey: "-----BEGIN", token: "t", note: "x" };
		expect(sanitizeHost(raw)).toEqual({ address: "192.0.2.10", name: "lab", user: "deploy", login: "password", identity: { id: ID, label: "Lab" }, at: 5 });
		expect(JSON.stringify(storedHosts([raw as unknown as PersonalHost]))).not.toMatch(/hunter2|BEGIN|token/);
	});

	it("is written with its address in the one form, and is nothing without a usable address or name", () => {
		expect(sanitizeHost({ address: "2001:DB8:0:0::7", name: "six", at: 1 })?.address).toBe("2001:db8::7");
		expect(sanitizeHost({ address: "::ffff:192.0.2.10", name: "mapped", at: 1 })?.address).toBe("192.0.2.10");
		for (const raw of [null, [], "192.0.2.10", { address: "db.example", name: "n" }, { address: "127.0.0.1", name: "n" }, { address: "192.0.2.10" }, { address: "192.0.2.10", name: "" }, { address: "192.0.2.10", name: "a\nb" }, { address: "192.0.2.10", name: "x".repeat(65) }]) {
			expect(sanitizeHost(raw), JSON.stringify(raw)).toBeNull();
		}
		// What cannot be used is left out, the entry stays.
		expect(sanitizeHost({ address: "192.0.2.10", name: "n", user: "bad user", login: "magic", identity: { id: "short" }, at: -1 })).toEqual({ address: "192.0.2.10", name: "n", at: 0 });
	});
});

describe("a stored list", () => {
	it("holds each address and each name once, at most 200, whatever storage holds", () => {
		expect(sanitizeHosts([host("192.0.2.1", "a"), host("192.0.2.1", "b"), host("192.0.2.2", "A"), host("192.0.2.3", "c"), "junk", null])).toEqual([host("192.0.2.1", "a"), host("192.0.2.3", "c")]);
		const many = Array.from({ length: 300 }, (_, index) => host(`192.0.${Math.floor(index / 250)}.${(index % 250) + 1}`));
		expect(sanitizeHosts(many)).toHaveLength(MAX_HOSTS);
		expect(sanitizeHosts({ length: 3 })).toEqual([]);
		expect(hostsFrom({ v: 1, hosts: [host("192.0.2.1")] })).toEqual([host("192.0.2.1")]);
		for (const raw of [null, "x", [host("192.0.2.1")], { hosts: "x" }, {}]) expect(hostsFrom(raw)).toEqual([]);
		expect(storedHosts([host("192.0.2.1")])).toEqual({ v: 1, hosts: [host("192.0.2.1")] });
	});

	it("takes a new entry, replaces the one with the same address, and says when it is full or the name is taken", () => {
		const list = [host("192.0.2.1", "a")];
		expect(withHost(list, host("192.0.2.2", "b"))).toEqual([host("192.0.2.1", "a"), host("192.0.2.2", "b")]);
		expect(withHost(list, host("192.0.2.1", "again", { user: "deploy" }))).toEqual([host("192.0.2.1", "again", { user: "deploy" })]);
		expect(() => withHost(list, host("192.0.2.2", "A"))).toThrow(PersonalError);
		expect(() => withHost(list, host("localhost", "x"))).toThrow(/not valid/);
		const full = Array.from({ length: MAX_HOSTS }, (_, index) => host(`192.0.2.${index + 1}`.replace(/\.(\d{3})$/, (_all, n) => `.${Number(n) % 250}`), `n${index}`));
		expect(() => withHost(full, host("198.51.100.1", "one more"))).toThrow(/at most/);
	});

	it("renames and removes by address", () => {
		const list = [host("192.0.2.1", "a"), host("192.0.2.2", "b")];
		expect(renamed(list, "192.0.2.2", "c")).toEqual([host("192.0.2.1", "a"), host("192.0.2.2", "c")]);
		expect(() => renamed(list, "192.0.2.2", "A")).toThrow(/already called/);
		expect(() => renamed(list, "192.0.2.9", "z")).toThrow(/not in your list/);
		expect(without(list, "192.0.2.1")).toEqual([host("192.0.2.2", "b")]);
	});

	it("merges what a browser held: new addresses only, a taken name becomes the address", () => {
		const list = [host("192.0.2.1", "a")];
		expect(merged(list, [host("192.0.2.1", "other"), host("192.0.2.2", "A"), host("192.0.2.3", "c")])).toEqual([host("192.0.2.1", "a"), host("192.0.2.2", "192.0.2.2"), host("192.0.2.3", "c")]);
	});
});

describe("a name", () => {
	it("must be a label that neither a listed server nor another connection has", () => {
		const list = [host("192.0.2.1", "lab")];
		expect(nameProblem("mine", "192.0.2.2", list, ["web-1"])).toBeNull();
		expect(nameProblem("lab", "192.0.2.1", list, [])).toBeNull();
		expect(nameProblem("Lab", "192.0.2.2", list, [])).toMatch(/already called/);
		expect(nameProblem("WEB-1", "192.0.2.2", list, ["web-1"])).toMatch(/in your list/);
		expect(nameProblem("", "192.0.2.2", list, [])).toMatch(/1 to 64/);
	});
});

describe("targetOf", () => {
	it("is what the relay is asked for: an ID no listed server has", () => {
		expect(targetOf(host("2001:db8::7", "six"))).toEqual({ name: "six", host: "2001:db8::7", id: "addr:2001:db8::7" });
	});

	it("carries the port, in the ID and apart, when it is not 22", () => {
		expect(targetOf(host("192.0.2.10:2222", "lab"))).toEqual({ name: "lab", host: "192.0.2.10", port: 2222, id: "addr:192.0.2.10:2222" });
		expect(targetOf(host("[2001:db8::7]:2200", "six"))).toEqual({ name: "six", host: "2001:db8::7", port: 2200, id: "addr:[2001:db8::7]:2200" });
	});
});

describe("a connection on another port", () => {
	it("keeps its port, and is another entry than the same address on port 22", () => {
		expect(sanitizeHost({ address: "192.0.2.10:2222", name: "alt", at: 1 })?.address).toBe("192.0.2.10:2222");
		expect(sanitizeHost({ address: "192.0.2.10:22", name: "plain", at: 1 })?.address).toBe("192.0.2.10");
		expect(sanitizeHost({ address: "[2001:DB8::7]:2200", name: "six", at: 1 })?.address).toBe("[2001:db8::7]:2200");
		for (const address of ["192.0.2.10:022", "192.0.2.10:0", "192.0.2.10:70000", "[192.0.2.10]:2222", "127.0.0.1:2222"]) expect(sanitizeHost({ address, name: "n", at: 1 }), address).toBeNull();
		const both = sanitizeHosts([host("192.0.2.10", "plain"), host("192.0.2.10:2222", "alt"), host("192.0.2.10:2222", "again")]);
		expect(both.map(entry => entry.address)).toEqual(["192.0.2.10", "192.0.2.10:2222"]);
		expect(without(both, "192.0.2.10:2222").map(entry => entry.name)).toEqual(["plain"]);
	});
});
