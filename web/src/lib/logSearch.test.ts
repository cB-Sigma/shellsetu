import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { logSearchURL, usableTemplate } from "./logSearch";

const start = Date.UTC(2026, 11, 4, 9, 58, 3, 511);
const end = Date.UTC(2026, 11, 4, 10, 15, 42, 120);

describe("logSearchURL", () => {
	it("fills every placeholder, URL-encoded, with RFC 3339 times", () => {
		const url = logSearchURL("https://logs.example.com/search?q=serial%3D{serial}%20host%3D{host}%20user%3D{user}%20s%3D{session}&from={start}&to={end}", {
			serial: "4242",
			host: "10.20.0.14",
			user: "ada+ops@example.com",
			session: "",
			start,
			end,
		});
		expect(url).toBe("https://logs.example.com/search?q=serial%3D4242%20host%3D10.20.0.14%20user%3Dada%2Bops%40example.com%20s%3D&from=2026-12-04T09%3A58%3A03.511Z&to=2026-12-04T10%3A15%3A42.120Z");
	});

	it("leaves unknown values empty and repeats a placeholder", () => {
		expect(logSearchURL("https://logs.example.com/?a={serial}&b={serial}&t={start}", { serial: null, start: null })).toBe("https://logs.example.com/?a=&b=&t=");
	});

	it("encodes the characters encodeURIComponent leaves alone", () => {
		expect(logSearchURL("https://logs.example.com/?u={user}", { user: "o'neil(!)*" })).toBe("https://logs.example.com/?u=o%27neil%28%21%29%2A");
	});

	it("cannot be steered by a value: braces, quotes and slashes are encoded", () => {
		expect(logSearchURL("https://logs.example.com/?h={host}", { host: "a}&x={user}/\"<" })).toBe("https://logs.example.com/?h=a%7D%26x%3D%7Buser%7D%2F%22%3C");
	});
});

describe("usableTemplate", () => {
	it("takes https, and http only for this machine", () => {
		expect(usableTemplate("https://grafana.example.com/explore?x={serial}")).toBe(true);
		expect(usableTemplate("http://localhost:3000/?x={serial}")).toBe(true);
		expect(usableTemplate("http://127.0.0.1/?x={host}")).toBe(true);
		expect(usableTemplate("http://logs.example.com/?x={serial}")).toBe(false);
		expect(usableTemplate("javascript:alert(1)//{serial}")).toBe(false);
		expect(usableTemplate("https://user:pw@logs.example.com/")).toBe(false);
	});

	it("takes only the fixed placeholders and no stray brace", () => {
		for (const template of ["", "https://l.example.com/{password}", "https://l.example.com/{Serial}", "https://l.example.com/{}", "https://l.example.com/{serial", "https://l.example.com/{{serial}}", "https://l.example.com/ {serial}"]) {
			expect(usableTemplate(template)).toBe(false);
		}
		expect(logSearchURL("https://l.example.com/{token}", {})).toBeNull();
	});

	it("refuses a placeholder in the scheme or host: where the link goes cannot depend on the session", () => {
		for (const template of ["https://logs.example.com{host}/", "https://{host}/search", "https://logs.example.com:{serial}/", "https://{user}@logs.example.com/"]) {
			expect(usableTemplate(template)).toBe(false);
		}
		expect(usableTemplate("https://logs.example.com/{host}/x?h={host}#{host}")).toBe(true);
	});
});

describe("the documented examples (docs/LOGS.md)", () => {
	it("are templates the page makes a link of", () => {
		const doc = readFileSync(new URL("../../../docs/LOGS.md", import.meta.url), "utf8");
		const examples = (doc.split("## Show logs")[1] ?? "").split("\n").filter(line => line.startsWith("https://"));
		expect(examples).toHaveLength(3);
		for (const template of examples) expect(logSearchURL(template, { serial: "4242", host: "10.20.0.14", start, end })).toContain("4242");
	});
});
