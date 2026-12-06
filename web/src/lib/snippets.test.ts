import { describe, expect, it } from "vitest";
import { exportSnippets, importSnippets, loadSnippets, MAX_SNIPPETS, sanitizeSnippets, snippetProblem } from "./snippets";

describe("snippetProblem", () => {
	it("accepts a name and a one-line command", () => {
		expect(snippetProblem("Disk", "df -h")).toBeNull();
		expect(snippetProblem("Disk", "  df -h\n")).toBeNull();
	});

	it("refuses empty fields, several lines and oversized text", () => {
		expect(snippetProblem(" ", "df -h")).toMatch(/name/);
		expect(snippetProblem("Disk", "  ")).toMatch(/command/);
		expect(snippetProblem("Two", "cd /tmp\nls")).toMatch(/one line/);
		expect(snippetProblem("x".repeat(61), "ls")).toMatch(/at most 60/);
		expect(snippetProblem("Long", "x".repeat(2001))).toMatch(/at most 2000/);
	});
});

describe("control characters", () => {
	const CONTROLS = ["\x00", "\x03", "\x15", "\x1b", "\t", "\x7f", "\x9b"];

	it("are refused when a snippet is added or edited", () => {
		for (const control of CONTROLS) expect(snippetProblem("Bad", `ls${control}id`), JSON.stringify(control)).toMatch(/control character/);
		expect(snippetProblem("Bad", "x\x15touch /tmp/pwned\rid")).not.toBeNull();
		expect(snippetProblem("Fine", "echo 'naïve $HOME' `id`; ls | wc")).toBeNull();
	});

	it("are left out of stored and imported snippets", () => {
		expect(sanitizeSnippets(CONTROLS.map(control => ({ name: "Bad", command: `ls${control}id` })))).toEqual([]);
		const result = importSnippets([], JSON.stringify([{ name: "ok", command: "ls" }, { name: "esc", command: "ls\u001b[201~id" }, { name: "kill", command: "x\u0015reboot" }]));
		expect(result.snippets.map(snippet => snippet.name)).toEqual(["ok"]);
		expect(result.skipped).toBe(2);
	});
});

describe("sanitizeSnippets", () => {
	it("keeps valid entries, trims them and leaves out the rest", () => {
		const snippets = sanitizeSnippets([{ id: "a", name: " Disk ", command: " df -h " }, { name: "", command: "x" }, { name: "No command" }, null, "text", { id: "a", name: "Same id", command: "ls" }]);
		expect(snippets.map(({ name, command }) => ({ name, command }))).toEqual([
			{ name: "Disk", command: "df -h" },
			{ name: "Same id", command: "ls" },
		]);
		expect(snippets[0].id).toBe("a");
		expect(snippets[1].id).not.toBe("a");
	});

	it("is empty for anything that is not a list", () => {
		for (const raw of [null, {}, "[]", 4]) expect(sanitizeSnippets(raw)).toEqual([]);
	});

	it("stops at the limit", () => {
		const many = Array.from({ length: MAX_SNIPPETS + 20 }, (_, i) => ({ name: `n${i}`, command: "ls" }));
		expect(sanitizeSnippets(many)).toHaveLength(MAX_SNIPPETS);
	});
});

describe("export and import", () => {
	const existing = sanitizeSnippets([{ name: "Disk", command: "df -h" }]);

	it("exports names and commands only", () => {
		expect(JSON.parse(exportSnippets(existing))).toEqual([{ name: "Disk", command: "df -h" }]);
	});

	it("round-trips, adding what is new and skipping what is already there", () => {
		const text = exportSnippets(sanitizeSnippets([{ name: "Disk", command: "df -h" }, { name: "Logs", command: "journalctl -f" }]));
		const result = importSnippets(existing, text);
		expect(result.added).toBe(1);
		expect(result.skipped).toBe(1);
		expect(result.snippets.map(snippet => snippet.name)).toEqual(["Disk", "Logs"]);
	});

	it("counts malformed entries as skipped", () => {
		const result = importSnippets([], '[{"name":"ok","command":"ls"},{"name":"two lines","command":"a\\nb"},7]');
		expect(result.added).toBe(1);
		expect(result.skipped).toBe(2);
	});

	it("explains text that is not a snippet list", () => {
		expect(() => importSnippets([], "df -h")).toThrow(/not JSON/);
		expect(() => importSnippets([], '{"name":"x"}')).toThrow(/list of snippets/);
	});
});

describe("loadSnippets", () => {
	it("reads storage and survives garbage", () => {
		const storage = (value: string | null) => ({ getItem: () => value, setItem: () => undefined });
		expect(loadSnippets(storage('[{"id":"1","name":"Disk","command":"df -h"}]'))).toEqual([{ id: "1", name: "Disk", command: "df -h" }]);
		expect(loadSnippets(storage("{broken"))).toEqual([]);
		expect(loadSnippets(storage(null))).toEqual([]);
		expect(loadSnippets(null)).toEqual([]);
	});
});
