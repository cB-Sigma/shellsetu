import { describe, expect, it } from "vitest";
import { loadSavedTabs, MAX_SAVED_TABS, restorable, sanitizeSavedTabs, saveTabs } from "./tabs";

describe("sanitizeSavedTabs", () => {
	it("keeps the port chosen for a listed server's tab, when it is a port", () => {
		const saved = sanitizeSavedTabs({
			tabs: [
				{ host: "a", user: "root", port: 2222 },
				{ host: "b", user: "root", port: 0 },
				{ host: "c", user: "root", port: "2222" },
				{ host: "lab", user: "root", address: "192.0.2.10:2200", port: 2222 },
			],
			active: 0,
		});
		expect(saved.tabs).toEqual([
			{ host: "a", user: "root", port: 2222 },
			{ host: "b", user: "root" },
			{ host: "c", user: "root" },
			{ host: "lab", user: "root", address: "192.0.2.10:2200" },
		]);
	});

	it("keeps valid tabs and the active index", () => {
		const saved = sanitizeSavedTabs({ tabs: [{ host: "a", user: "root" }, { host: "b", user: "deploy" }], active: 1 });
		expect(saved).toEqual({ tabs: [{ host: "a", user: "root" }, { host: "b", user: "deploy" }], active: 1 });
	});

	it("drops malformed tabs and moves the active index with the rest", () => {
		const saved = sanitizeSavedTabs({ tabs: [{ host: "", user: "root" }, { host: "a", user: "bad user" }, null, { host: "b", user: "root" }, { host: "c", user: "root" }], active: 4 });
		expect(saved).toEqual({ tabs: [{ host: "b", user: "root" }, { host: "c", user: "root" }], active: 1 });
	});

	it("falls back to the first tab when the active one is gone or out of range", () => {
		expect(sanitizeSavedTabs({ tabs: [{ host: "a", user: "root" }], active: 9 }).active).toBe(0);
		expect(sanitizeSavedTabs({ tabs: [{ host: "a", user: "root" }] }).active).toBe(0);
	});

	it("keeps a Files tab a Files tab, and reads a tab saved without a kind as a terminal", () => {
		const saved = sanitizeSavedTabs({ tabs: [{ host: "a", user: "root", kind: "files" }, { host: "a", user: "root" }, { host: "b", user: "root", kind: "terminal" }, { host: "c", user: "root", kind: 7 }], active: 0 });
		expect(saved).toEqual({ tabs: [{ host: "a", user: "root", kind: "files" }, { host: "a", user: "root" }, { host: "b", user: "root" }, { host: "c", user: "root" }], active: 0 });
	});

	it("is empty for garbage", () => {
		for (const raw of [null, 1, "x", {}, { tabs: "a" }, { tabs: [] }]) expect(sanitizeSavedTabs(raw)).toEqual({ tabs: [], active: -1 });
	});

	it("stops at the limit", () => {
		const tabs = Array.from({ length: MAX_SAVED_TABS + 5 }, () => ({ host: "a", user: "root" }));
		expect(sanitizeSavedTabs({ tabs, active: 0 }).tabs).toHaveLength(MAX_SAVED_TABS);
	});
});

describe("restorable", () => {
	it("keeps only tabs whose host is still offered", () => {
		const saved = { tabs: [{ host: "gone", user: "root" }, { host: "dev", user: "root" }, { host: "dev", user: "deploy" }], active: 2 };
		expect(restorable(saved, new Set(["dev"]))).toEqual({ tabs: [{ host: "dev", user: "root" }, { host: "dev", user: "deploy" }], active: 1 });
		expect(restorable(saved, new Set())).toEqual({ tabs: [], active: -1 });
		const mixed = { tabs: [{ host: "gone", user: "root", kind: "files" as const }, { host: "dev", user: "root", kind: "files" as const }, { host: "dev", user: "root" }], active: 1 };
		expect(restorable(mixed, new Set(["dev"]))).toEqual({ tabs: [{ host: "dev", user: "root", kind: "files" }, { host: "dev", user: "root" }], active: 0 });
	});
});

describe("a tab on a connection of the person's own", () => {
	it("carries its port with its address when that is not 22", () => {
		const saved = sanitizeSavedTabs({ tabs: [{ host: "alt", user: "root", address: "192.0.2.10:2222" }, { host: "six", user: "root", address: "[2001:DB8::7]:2200" }, { host: "bad", user: "root", address: "192.0.2.10:022" }], active: 0 });
		expect(saved.tabs).toEqual([{ host: "alt", user: "root", address: "192.0.2.10:2222" }, { host: "six", user: "root", address: "[2001:db8::7]:2200" }, { host: "bad", user: "root" }]);
	});

	it("carries its address, in the one written form, and comes back only where the service has such connections", () => {
		const saved = sanitizeSavedTabs({ tabs: [{ host: "lab", user: "root", address: "2001:DB8:0:0::7" }, { host: "dev", user: "root", address: "localhost" }, { host: "x", user: "root", address: "127.0.0.1" }], active: 0 });
		expect(saved.tabs).toEqual([{ host: "lab", user: "root", address: "2001:db8::7" }, { host: "dev", user: "root" }, { host: "x", user: "root" }]);
		expect(restorable(saved, new Set(["dev"]), true).tabs).toEqual([{ host: "lab", user: "root", address: "2001:db8::7" }, { host: "dev", user: "root" }]);
		expect(restorable(saved, new Set(["dev"])).tabs).toEqual([{ host: "dev", user: "root" }]);
		// A listed server of the same name does not bring an address tab back as itself.
		expect(restorable(saved, new Set(["lab"])).tabs).toEqual([]);
	});
});

describe("stored tabs", () => {
	it("round-trips and survives garbage", () => {
		const data = new Map<string, string>();
		const storage = { getItem: (key: string) => data.get(key) ?? null, setItem: (key: string, value: string) => void data.set(key, value) };
		expect(loadSavedTabs(storage)).toEqual({ tabs: [], active: -1 });
		saveTabs({ tabs: [{ host: "dev", user: "root" }], active: 0 }, storage);
		expect(loadSavedTabs(storage)).toEqual({ tabs: [{ host: "dev", user: "root" }], active: 0 });
		saveTabs({ tabs: [{ host: "dev", user: "root" }, { host: "dev", user: "root", kind: "files" }], active: 1 }, storage);
		expect(loadSavedTabs(storage)).toEqual({ tabs: [{ host: "dev", user: "root" }, { host: "dev", user: "root", kind: "files" }], active: 1 });
		data.set("shellsetu.tabs.v1", "{oops");
		expect(loadSavedTabs(storage)).toEqual({ tabs: [], active: -1 });
		expect(loadSavedTabs(null)).toEqual({ tabs: [], active: -1 });
	});
});
