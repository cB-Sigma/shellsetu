import { describe, expect, it } from "vitest";
import { DEFAULT_SETTINGS, FONT_SIZE, loadSettings, resolveTheme, sanitizeSettings, saveSettings, SCROLLBACK } from "./settings";

function memoryStorage(initial: Record<string, string> = {}) {
	const data = new Map(Object.entries(initial));
	return { getItem: (key: string) => data.get(key) ?? null, setItem: (key: string, value: string) => void data.set(key, value), data };
}

describe("sanitizeSettings", () => {
	it("gives the defaults for anything that is not an object", () => {
		for (const raw of [null, undefined, 3, "x", []]) expect(sanitizeSettings(raw)).toEqual(DEFAULT_SETTINGS);
	});

	it("keeps valid values and drops unknown fields", () => {
		const settings = sanitizeSettings({ fontSize: 16, theme: "system", cursorStyle: "block", cursorBlink: false, scrollback: 50_000, copyOnSelect: true, rightClick: "paste", confirmMultilinePaste: false, bell: "none", autocomplete: false, ghostText: false, aiConsent: "x", keyBar: "on", extra: 1 });
		expect(settings).toEqual({ fontSize: 16, theme: "system", cursorStyle: "block", cursorBlink: false, scrollback: 50_000, copyOnSelect: true, rightClick: "paste", confirmMultilinePaste: false, bell: "none", autocomplete: false, ghostText: false, aiConsent: "x", keyBar: "on" });
	});

	it("confirms multi-line pastes unless that was switched off", () => {
		expect(DEFAULT_SETTINGS.confirmMultilinePaste).toBe(true);
		expect(sanitizeSettings({}).confirmMultilinePaste).toBe(true);
		expect(sanitizeSettings({ confirmMultilinePaste: "no" }).confirmMultilinePaste).toBe(true);
		expect(sanitizeSettings({ confirmMultilinePaste: false }).confirmMultilinePaste).toBe(false);
	});

	it("suggests as you type, with ghost text, unless that was switched off", () => {
		expect(DEFAULT_SETTINGS.autocomplete).toBe(true);
		expect(DEFAULT_SETTINGS.ghostText).toBe(true);
		expect(sanitizeSettings({ autocomplete: "off", ghostText: 0 })).toMatchObject({ autocomplete: true, ghostText: true });
		expect(sanitizeSettings({ autocomplete: false, ghostText: false })).toMatchObject({ autocomplete: false, ghostText: false });
	});

	it("has AI suggestions off until the person agrees to a service", () => {
		expect(DEFAULT_SETTINGS.aiConsent).toBe("");
		expect(sanitizeSettings({ aiConsent: true }).aiConsent).toBe("");
		expect(sanitizeSettings({ aiConsent: "Claude (Anthropic)" }).aiConsent).toBe("Claude (Anthropic)");
		expect(sanitizeSettings({ aiConsent: "x".repeat(500) }).aiConsent).toHaveLength(200);
	});

	it("clamps numbers to their range and rounds them", () => {
		expect(sanitizeSettings({ fontSize: 2 }).fontSize).toBe(FONT_SIZE.min);
		expect(sanitizeSettings({ fontSize: 400 }).fontSize).toBe(FONT_SIZE.max);
		expect(sanitizeSettings({ fontSize: 14.6 }).fontSize).toBe(15);
		expect(sanitizeSettings({ scrollback: 1 }).scrollback).toBe(SCROLLBACK.min);
		expect(sanitizeSettings({ scrollback: 1e9 }).scrollback).toBe(SCROLLBACK.max);
	});

	it("replaces values of the wrong type or outside the choices", () => {
		const settings = sanitizeSettings({ fontSize: "14", theme: "sepia", cursorStyle: 1, cursorBlink: "yes", scrollback: NaN, rightClick: "copy", confirmMultilinePaste: 0, bell: "loud" });
		expect(settings).toEqual(DEFAULT_SETTINGS);
	});
});

describe("resolveTheme", () => {
	it("follows the system only for the system setting", () => {
		expect(resolveTheme("system", true)).toBe("dark");
		expect(resolveTheme("system", false)).toBe("light");
		expect(resolveTheme("dark", false)).toBe("dark");
		expect(resolveTheme("light", true)).toBe("light");
	});
});

describe("stored settings", () => {
	it("round-trips through storage", () => {
		const storage = memoryStorage();
		const settings = { ...DEFAULT_SETTINGS, fontSize: 15, copyOnSelect: true };
		saveSettings(settings, storage);
		expect(loadSettings(storage)).toEqual(settings);
	});

	it("survives unreadable JSON and missing storage", () => {
		expect(loadSettings(memoryStorage({ "shellsetu.settings.v1": "{not json" }))).toEqual(DEFAULT_SETTINGS);
		expect(loadSettings(null)).toEqual(DEFAULT_SETTINGS);
	});
});
