import { describe, expect, it } from "vitest";
import { MAX_CANDIDATE_LENGTH, MAX_CANDIDATES, matchTarget, notFoundMessage, parseOpenLink, withoutOpenLink } from "./openLink";

const targets = [
	{ name: "alpha", host: "10.0.0.1", id: "peer-alpha" },
	{ name: "Beta.internal", host: "100.64.0.2", id: "peer-beta" },
	{ name: "gamma", host: "fd00::3" },
];

describe("parseOpenLink", () => {
	it("reads candidates and the kind, a terminal by default", () => {
		expect(parseOpenLink("?open=web-1,10.0.0.5,100.64.1.2")).toEqual({ candidates: ["web-1", "10.0.0.5", "100.64.1.2"], kind: "terminal" });
		expect(parseOpenLink("?open=web-1&kind=files")).toEqual({ candidates: ["web-1"], kind: "files" });
		expect(parseOpenLink("?kind=FILES&open=web-1")?.kind).toBe("files");
		expect(parseOpenLink("?open=web-1&kind=terminal")?.kind).toBe("terminal");
	});

	it("trims, drops empty entries and repeats, and decodes the query", () => {
		expect(parseOpenLink("?open=%20web-1%20,,WEB-1,%2C,fd00%3A%3A3")?.candidates).toEqual(["web-1", "fd00::3"]);
	});

	it("is null when nothing usable is asked for", () => {
		for (const search of ["", "?", "?kind=files", "?open=", "?open=,,%20,", "?opened=web-1", "?debug=1"]) expect(parseOpenLink(search)).toBeNull();
	});

	it("treats an unknown kind as a terminal and ignores every other parameter", () => {
		const link = parseOpenLink("?open=web-1&kind=shell%3Brm&user=root&cmd=id&startWith=reboot%0A&path=/etc");
		expect(link).toEqual({ candidates: ["web-1"], kind: "terminal" });
		expect(Object.keys(link ?? {}).sort((a, b) => a.localeCompare(b))).toEqual(["candidates", "kind"]);
	});

	it("reads only the first of a repeated parameter", () => {
		expect(parseOpenLink("?open=a&open=b&kind=files&kind=terminal")).toEqual({ candidates: ["a"], kind: "files" });
	});

	it("caps the number of candidates and leaves out one that is too long", () => {
		const many = Array.from({ length: 500 }, (_, index) => `h${index}`).join(",");
		expect(parseOpenLink(`?open=${many}`)?.candidates).toHaveLength(MAX_CANDIDATES);
		const long = "x".repeat(MAX_CANDIDATE_LENGTH + 1);
		const fits = "y".repeat(MAX_CANDIDATE_LENGTH);
		expect(parseOpenLink(`?open=${long},${fits}`)?.candidates).toEqual([fits]);
		expect(parseOpenLink(`?open=${long}`)).toBeNull();
		expect(parseOpenLink(`?open=${"z".repeat(5_000_000)}`)).toBeNull();
	});

	it("leaves out candidates with control or invisible characters", () => {
		const hostile = ["a%0Ab", "a%00", "%1B%5B2J", "a%E2%80%AEb", "a%E2%80%8Bb", "a%7F", "%C2%85x"];
		expect(parseOpenLink(`?open=${hostile.join(",")}`)).toBeNull();
		expect(parseOpenLink(`?open=${hostile.join(",")},ok`)?.candidates).toEqual(["ok"]);
	});

	it("keeps markup and addresses as plain text that can only be compared", () => {
		const link = parseOpenLink(`?open=${encodeURIComponent("<img src=x onerror=alert(1)>")},${encodeURIComponent("evil.example:22")},${encodeURIComponent("javascript:alert(1)")}`);
		expect(link?.candidates).toEqual(["<img src=x onerror=alert(1)>", "evil.example:22", "javascript:alert(1)"]);
		expect(matchTarget(targets, link?.candidates ?? [])).toBeNull();
	});
});

describe("matchTarget", () => {
	it("matches a name, an address or an ID, whatever the letter case", () => {
		expect(matchTarget(targets, ["ALPHA"])).toBe(targets[0]);
		expect(matchTarget(targets, ["nothing", "100.64.0.2"])).toBe(targets[1]);
		expect(matchTarget(targets, ["beta.INTERNAL "])).toBe(targets[1]);
		expect(matchTarget(targets, ["Peer-Beta"])).toBe(targets[1]);
		expect(matchTarget(targets, ["FD00::3"])).toBe(targets[2]);
	});

	it("answers the first server of the list that matches, and only a server of the list", () => {
		expect(matchTarget(targets, ["gamma", "alpha"])).toBe(targets[0]);
		const found = matchTarget(targets, ["10.0.0.1"]);
		expect(found).toBe(targets[0]);
		expect(targets).toContain(found);
	});

	it("needs the whole value: no prefixes, no patterns, no empty match", () => {
		for (const candidate of ["alph", "alpha.evil.example", "10.0.0.10", "*", ".*", "", "  ", "undefined", "null", "__proto__", "constructor"]) {
			expect(matchTarget(targets, [candidate])).toBeNull();
		}
		expect(matchTarget(targets, [])).toBeNull();
		expect(matchTarget([], ["alpha"])).toBeNull();
		expect(matchTarget([{ name: "", host: "" }], ["", " "])).toBeNull();
		// A server on another port is named with its port; its host alone, or another port, is not it.
		const ported = [{ name: "alt", host: "10.0.0.9", port: 2222 }, { name: "six", host: "fd00::9", port: 2200 }];
		expect(matchTarget(ported, ["10.0.0.9:2222"])?.name).toBe("alt");
		expect(matchTarget(ported, ["[fd00::9]:2200"])?.name).toBe("six");
		expect(matchTarget(ported, ["10.0.0.9"])).toBeNull();
		expect(matchTarget(ported, ["10.0.0.9:22", "10.0.0.9:2200"])).toBeNull();
	});
});

describe("withoutOpenLink", () => {
	it("removes the link's parameters and keeps the rest of the address", () => {
		expect(withoutOpenLink("https://ssh.example/?open=a,b&kind=files")).toBe("/");
		expect(withoutOpenLink("https://ssh.example/?debug=1&open=a&kind=files&open=b#top")).toBe("/?debug=1#top");
		expect(withoutOpenLink("https://ssh.example/?mock=1")).toBe("/?mock=1");
	});
});

describe("notFoundMessage", () => {
	it("names what was asked for and says nothing was opened", () => {
		const message = notFoundMessage({ candidates: ["web-1", "10.0.0.5"], kind: "terminal" });
		expect(message).toBe("This link asked for a terminal on “web-1” (also tried: 10.0.0.5), which is not among the servers you can reach from this device. Nothing was opened.");
		expect(notFoundMessage({ candidates: ["web-1"], kind: "files" })).toContain("the files of “web-1”, which is not among");
	});

	it("stays short however much was asked for", () => {
		const link = parseOpenLink(`?open=${Array.from({ length: 20 }, (_, index) => `${index}${"n".repeat(250)}`).join(",")}`);
		expect(link?.candidates).toHaveLength(20);
		const message = notFoundMessage(link!);
		expect(message.length).toBeLessThan(500);
		expect(message).toContain("16 more");
	});
});

// The examples of docs/DEEP_LINKS.md, the contract other portals build their links against. A change that breaks one
// of these breaks links already out there: change the document and the version note with it.
describe("the documented deep-link contract (docs/DEEP_LINKS.md)", () => {
	const list = [
		{ id: "srv-0042", name: "web-1", host: "10.20.0.14" },
		{ id: "srv-0043", name: "db-1", host: "db-1.example.com" },
	];
	const open = (href: string) => {
		const link = parseOpenLink(new URL(href).search);
		return link && { target: matchTarget(list, link.candidates), kind: link.kind };
	};

	it("opens by name, by address or by ID, a terminal unless files are asked for", () => {
		expect(open("https://ssh.example.com/?open=web-1")).toEqual({ target: list[0], kind: "terminal" });
		expect(open("https://ssh.example.com/?open=10.20.0.14&kind=files")).toEqual({ target: list[0], kind: "files" });
		expect(open("https://ssh.example.com/?open=SRV-0043")).toEqual({ target: list[1], kind: "terminal" });
		expect(open("https://ssh.example.com/?open=db-1.example.com&kind=Terminal")).toEqual({ target: list[1], kind: "terminal" });
	});

	it("takes the first server of the person's list that any candidate names, not the first candidate", () => {
		expect(open("https://ssh.example.com/?open=db-1,web-1")?.target).toBe(list[0]);
		expect(open("https://ssh.example.com/?open=unknown,10.0.0.99,db-1.example.com")?.target).toBe(list[1]);
	});

	it("builds the portal button's link with URLSearchParams and reads it back", () => {
		const href = `https://ssh.example.com/?${new URLSearchParams({ open: ["web-1", "10.20.0.14", "srv-0042"].join(","), kind: "files" })}`;
		expect(href).toBe("https://ssh.example.com/?open=web-1%2C10.20.0.14%2Csrv-0042&kind=files");
		expect(open(href)).toEqual({ target: list[0], kind: "files" });
	});

	it("never opens an address that is not in the list, a personal connection, or a port", () => {
		for (const candidate of ["192.0.2.10", "addr:192.0.2.10", "web-1:22", "10.20.0.14:2222", "ssh://web-1", "root@web-1"]) {
			expect(open(`https://ssh.example.com/?open=${encodeURIComponent(candidate)}`)?.target).toBeNull();
		}
	});

	it("carries no credentials or commands: every other parameter is ignored", () => {
		const link = parseOpenLink("?open=web-1&user=root&password=hunter2&identity=key&cmd=reboot&token=abc");
		expect(link).toEqual({ candidates: ["web-1"], kind: "terminal" });
	});

	it("cannot name a server whose name holds a comma: the comma separates candidates", () => {
		expect(parseOpenLink("?open=a%2Cb")?.candidates).toEqual(["a", "b"]);
	});
});
