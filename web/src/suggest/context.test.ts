import { describe, expect, it } from "vitest";
import { commandPayload, explainPayload, payloadBytes } from "./context";

const source = { selection: "", line: null, alternate: false, folder: null };

describe("explainPayload", () => {
	it("sends the selection only, with secrets taken out", () => {
		const prepared = explainPayload({ ...source, selection: "export API_TOKEN=s3cr3tvalue123\nls", line: "typed" }, 8192);
		expect(prepared).toEqual({ payload: { kind: "explain", input: "export API_TOKEN=«redacted»\nls", context: {} }, redacted: 1 });
	});

	it("falls back to the command line, but never one that starts with a space", () => {
		expect(explainPayload({ ...source, line: "tar xzf a.tgz" }, 8192)).toMatchObject({ payload: { input: "tar xzf a.tgz" } });
		expect(explainPayload({ ...source, line: " mysql -p hunter2" }, 8192)).toMatchObject({ problem: expect.stringMatching(/space/) });
		expect(explainPayload(source, 8192)).toMatchObject({ problem: expect.stringMatching(/Select/) });
	});

	it("sends nothing of a full-screen program", () => {
		expect(explainPayload({ ...source, selection: "in vim", alternate: true }, 8192)).toMatchObject({ problem: expect.stringMatching(/full-screen/) });
	});

	it("refuses too much text", () => {
		expect(explainPayload({ ...source, selection: "x".repeat(101) }, 100)).toEqual({ problem: "Too much text: select less." });
		expect(explainPayload({ ...source, selection: "x".repeat(100) }, 100)).toMatchObject({ payload: {} });
	});
});

describe("text too long to send", () => {
	it("is refused before it is redacted: a selection of a megabyte answers at once", () => {
		const selection = "-eyJ".repeat(256 * 1024);
		const started = performance.now();
		expect(explainPayload({ ...source, selection }, 65536)).toEqual({ problem: "Too much text: select less." });
		expect(commandPayload(selection, source, 65536)).toMatchObject({ problem: expect.stringMatching(/fewer words/) });
		expect(performance.now() - started).toBeLessThan(100);
	});

	it("up to twice the limit is redacted first, since a replaced secret may make it fit", () => {
		const key = `-----BEGIN PRIVATE KEY-----\n${"A".repeat(300)}\n-----END PRIVATE KEY-----`;
		expect(explainPayload({ ...source, selection: key }, 256)).toMatchObject({ payload: { input: "«redacted»" }, redacted: 1 });
	});
});

describe("commandPayload", () => {
	it("sends the words and the folder, nothing else", () => {
		expect(commandPayload("  biggest files here ", { folder: "/srv/app" }, 8192)).toEqual({ payload: { kind: "command", input: "biggest files here", context: { cwd: "/srv/app" } }, redacted: 0 });
		expect(commandPayload("list files", { folder: null }, 8192)).toEqual({ payload: { kind: "command", input: "list files", context: {} }, redacted: 0 });
	});

	it("redacts the words too", () => {
		expect(commandPayload("log in with password=hunter2", { folder: null }, 8192)).toMatchObject({ payload: { input: "log in with password=«redacted»" }, redacted: 1 });
	});

	it("needs words", () => {
		expect(commandPayload(" ", { folder: null }, 8192)).toMatchObject({ problem: expect.any(String) });
	});

	it("counts bytes", () => {
		expect(payloadBytes({ kind: "command", input: "é", context: { cwd: "/a" } })).toBe(4);
	});
});
