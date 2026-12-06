import { describe, expect, it, vi } from "vitest";

// title.ts follows the session list, which needs a browser; only the pure function is under test here.
vi.mock("./ssh/sessions", () => ({ sessionLabels: () => new Map(), sessionsStore: { get: () => ({ sessions: [], activeId: null }), subscribe: () => () => undefined }, statusTick: { subscribe: () => () => undefined } }));

const { pageTitle } = await import("./title");

describe("pageTitle", () => {
	const base = { appName: "ShellSetu", active: "dev", lost: false, unread: false };

	it("names the active host", () => {
		expect(pageTitle(base)).toBe("dev — ShellSetu");
		expect(pageTitle({ ...base, active: null })).toBe("ShellSetu");
	});

	it("marks new output in a background tab", () => {
		expect(pageTitle({ ...base, unread: true })).toBe("● dev — ShellSetu");
	});

	it("a lost connection outranks new output", () => {
		expect(pageTitle({ ...base, lost: true, unread: true })).toBe("⚠ dev — ShellSetu");
	});
});
