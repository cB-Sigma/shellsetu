import { describe, expect, it } from "vitest";
import { canonicalAddress, canonicalEndpoint, endpointText, isPersonal, knownHostsKey, listedAt, parseAddress, parseEndpoint, parsePort, personalId, shownAddress, splitEndpoint, typedEndpoint } from "./address";

describe("parseAddress", () => {
	it("reads IPv4 and IPv6 addresses into the relay's written form", () => {
		const cases: Record<string, string> = {
			" 192.0.2.10 ": "192.0.2.10",
			"2001:db8::10": "2001:db8::10",
			"2001:DB8:0:0:0:0:0:10": "2001:db8::10",
			"2001:0db8:0000:0000:0001:0000:0000:0001": "2001:db8::1:0:0:1",
			"2001:db8:0:1:1:1:1:1": "2001:db8:0:1:1:1:1:1",
			"2001:db8::": "2001:db8::",
			"64:ff9b::192.0.2.33": "64:ff9b::c000:221",
			"::ffff:192.0.2.10": "192.0.2.10",
			"::ffff:c000:20a": "192.0.2.10",
			"0:0:0:0:0:ffff:c000:020a": "192.0.2.10",
		};
		for (const [typed, address] of Object.entries(cases)) expect(parseAddress(typed), typed).toEqual({ ok: true, address });
	});

	it("refuses what is not an address", () => {
		for (const typed of ["", "db-1.internal.example", "localhost", "192.0.2", "192.0.2.256", "192.0.2.010", "192.0.2.10:22", "[2001:db8::1]", "[2001:db8::1]:22", "192.0.2.0/24", "2001:db8::/32", "3221225994", "0x7f.0.0.1", "1:2:3:4:5:6:7:8:9", "1::2::3", "2001:db8::g", ":::", "x".repeat(46)]) {
			const parsed = parseAddress(typed);
			expect(parsed.ok, typed).toBe(false);
			if (!parsed.ok) expect(parsed.problem, typed).toMatch(/IP address/);
		}
		expect(parseAddress("fe80::1%eth0")).toEqual({ ok: false, problem: "An address with a zone (%…) cannot be used here." });
	});

	it("refuses the addresses the relay never dials, saying why", () => {
		const cases: Record<string, RegExp> = {
			"127.0.0.1": /loopback/,
			"127.9.9.9": /loopback/,
			"::1": /loopback/,
			"::ffff:127.0.0.1": /loopback/,
			"::ffff:7f00:1": /loopback/,
			"169.254.169.254": /link-local/,
			"::ffff:169.254.169.254": /link-local/,
			"fe80::1": /link-local/,
			"febf::1": /link-local/,
			"224.0.0.1": /multicast/,
			"255.255.255.255": /broadcast/,
			"ff02::1": /multicast/,
			"0.0.0.0": /not a server/,
			"::": /not a server/,
		};
		for (const [typed, why] of Object.entries(cases)) {
			const parsed = parseAddress(typed);
			expect(parsed.ok, typed).toBe(false);
			if (!parsed.ok) expect(parsed.problem, typed).toMatch(why);
		}
		expect(parseAddress("fec0::1").ok).toBe(true);
	});
});

describe("personal targets", () => {
	it("are told by their ID", () => {
		expect(personalId("192.0.2.10")).toBe("addr:192.0.2.10");
		expect(isPersonal({ id: "addr:192.0.2.10" })).toBe(true);
		expect(isPersonal({ id: "peer-1" })).toBe(false);
		expect(isPersonal({})).toBe(false);
		expect(canonicalAddress(7)).toBeNull();
	});

	it("find the listed server at an address, however the list writes it", () => {
		const targets = [
			{ name: "named", host: "db.internal.example", id: "a" },
			{ name: "six", host: "2001:DB8:0:0::7", id: "b" },
			{ name: "four", host: "192.0.2.5", id: "c" },
			{ name: "mine", host: "192.0.2.9", id: "addr:192.0.2.9" },
		];
		expect(listedAt(targets, "2001:db8::7")?.id).toBe("b");
		expect(listedAt(targets, "192.0.2.5")?.id).toBe("c");
		expect(listedAt(targets, "192.0.2.6")).toBeNull();
		expect(listedAt(targets, "192.0.2.9")).toBeNull();
	});
});

describe("ports", () => {
	it("are read from a form as 1 to 65535, written without a leading zero", () => {
		const cases: Record<string, number | null> = { "22": 22, " 2222 ": 2222, "1": 1, "65535": 65535, "022": 22, "0": null, "65536": null, "": null, "-1": null, "+22": null, "2e3": null, "22.0": null, "123456": null, "2200-2299": null };
		for (const [typed, port] of Object.entries(cases)) expect(parsePort(typed), typed).toBe(port);
	});

	it("are written after the address only when they are not 22, with IPv6 in brackets", () => {
		expect(endpointText("192.0.2.10")).toBe("192.0.2.10");
		expect(endpointText("192.0.2.10", 22)).toBe("192.0.2.10");
		expect(endpointText("192.0.2.10", 2222)).toBe("192.0.2.10:2222");
		expect(endpointText("2001:db8::1", 2222)).toBe("[2001:db8::1]:2222");
		expect(shownAddress({ host: "db.example", port: 2200 })).toBe("db.example:2200");
		expect(shownAddress({ host: "db.example" })).toBe("db.example");
	});
});

describe("parseEndpoint", () => {
	it("reads an address with an optional port into the relay's one written form", () => {
		const cases: Record<string, [string, number, string]> = {
			"192.0.2.10": ["192.0.2.10", 22, "192.0.2.10"],
			"192.0.2.10:22": ["192.0.2.10", 22, "192.0.2.10"],
			"192.0.2.10:2222": ["192.0.2.10", 2222, "192.0.2.10:2222"],
			" 192.0.2.10:65535 ": ["192.0.2.10", 65535, "192.0.2.10:65535"],
			"2001:db8::1": ["2001:db8::1", 22, "2001:db8::1"],
			"2001:db8::1:2222": ["2001:db8::1:2222", 22, "2001:db8::1:2222"],
			"[2001:DB8::1]:2222": ["2001:db8::1", 2222, "[2001:db8::1]:2222"],
			"[2001:db8::1]:22": ["2001:db8::1", 22, "2001:db8::1"],
			"[::ffff:192.0.2.10]:2222": ["192.0.2.10", 2222, "192.0.2.10:2222"],
		};
		for (const [typed, [address, port, endpoint]] of Object.entries(cases)) expect(parseEndpoint(typed), typed).toEqual({ ok: true, address, port, endpoint });
	});

	it("refuses a port written another way, brackets around IPv4, and the addresses the relay never dials", () => {
		for (const typed of ["192.0.2.10:022", "192.0.2.10:0", "192.0.2.10:65536", "192.0.2.10:", "192.0.2.10: 22", "192.0.2.10:2200-2299", "192.0.2.10:2299-2200", "[192.0.2.10]:2222", "[2001:db8::1]", "[2001:db8::1]2222", "::ffff:192.0.2.10:2222", "db.example:2222", "127.0.0.1:6379", "[::1]:22", "[fe80::1%eth0]:22"]) {
			expect(parseEndpoint(typed).ok, typed).toBe(false);
		}
		expect(canonicalEndpoint(7)).toBeNull();
		expect(canonicalEndpoint("2001:DB8::1")).toBe("2001:db8::1");
		expect(splitEndpoint("[2001:db8::1]:2222")).toEqual({ address: "2001:db8::1", port: 2222 });
		expect(splitEndpoint("192.0.2.10")).toEqual({ address: "192.0.2.10", port: 22 });
	});

	it("takes the port from the form's field or after the address, not two different ones", () => {
		expect(typedEndpoint("192.0.2.10", "2222")).toMatchObject({ ok: true, endpoint: "192.0.2.10:2222" });
		expect(typedEndpoint("192.0.2.10", "22")).toMatchObject({ ok: true, endpoint: "192.0.2.10" });
		expect(typedEndpoint("192.0.2.10", "")).toMatchObject({ ok: true, endpoint: "192.0.2.10" });
		expect(typedEndpoint("192.0.2.10:2222", "22")).toMatchObject({ ok: true, endpoint: "192.0.2.10:2222" });
		expect(typedEndpoint("192.0.2.10:2222", "2222")).toMatchObject({ ok: true, endpoint: "192.0.2.10:2222" });
		expect(typedEndpoint("2001:db8::1", "2200")).toMatchObject({ ok: true, endpoint: "[2001:db8::1]:2200" });
		expect(typedEndpoint("192.0.2.10:2222", "2200")).toMatchObject({ ok: false, problem: expect.stringMatching(/keep one/) });
		expect(typedEndpoint("192.0.2.10", "70000")).toMatchObject({ ok: false, problem: expect.stringMatching(/1 to 65535/) });
		expect(typedEndpoint("127.0.0.1", "2222")).toMatchObject({ ok: false, problem: expect.stringMatching(/loopback/) });
	});
});

describe("listed servers and host keys, by address and port", () => {
	it("find the listed server at an address only on its port", () => {
		const targets = [
			{ name: "plain", host: "192.0.2.5", id: "a" },
			{ name: "alt", host: "192.0.2.6", id: "b", port: 2222 },
			{ name: "six", host: "2001:DB8::7", id: "c", port: 2200 },
		];
		expect(listedAt(targets, "192.0.2.5")?.id).toBe("a");
		expect(listedAt(targets, "192.0.2.5:2222")).toBeNull();
		expect(listedAt(targets, "192.0.2.6:2222")?.id).toBe("b");
		expect(listedAt(targets, "192.0.2.6")).toBeNull();
		expect(listedAt(targets, "[2001:db8::7]:2200")?.id).toBe("c");
	});

	it("keep a host key under the name on port 22, as before ports, under [name]:port elsewhere, and a connection of one's own under its ID", () => {
		expect(knownHostsKey({ name: "web-1" })).toEqual({ key: "web-1" });
		expect(knownHostsKey({ name: "web-1", port: 22 })).toEqual({ key: "web-1" });
		expect(knownHostsKey({ name: "web-1", port: 2222 })).toEqual({ key: "[web-1]:2222" });
		expect(knownHostsKey({ name: "lab", id: "addr:192.0.2.10" })).toEqual({ key: "addr:192.0.2.10", legacy: { name: "lab", thisServer: false } });
		expect(knownHostsKey({ name: "lab", id: "addr:192.0.2.10:2222", port: 2222 })).toEqual({ key: "addr:192.0.2.10:2222" });
		expect(knownHostsKey({ name: "lab6", id: "addr:[2001:db8::1]:2222", port: 2222 })).toEqual({ key: "addr:[2001:db8::1]:2222" });
	});

	it("never let one name stand for another name on another port, or for a connection of one's own", () => {
		expect(knownHostsKey({ name: "[web-1]:2222" })).toEqual({ key: "%5Bweb-1%5D%3A2222", legacy: { name: "[web-1]:2222", thisServer: true } });
		expect(knownHostsKey({ name: "addr:192.0.2.10" })).toEqual({ key: "addr%3A192.0.2.10", legacy: { name: "addr:192.0.2.10", thisServer: true } });
		expect(knownHostsKey({ name: "100%", port: 2200 })).toEqual({ key: "[100%25]:2200" });
	});
});
