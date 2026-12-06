import { describe, expect, it } from "vitest";
import { listedShortcuts, matchShortcut, shortcutKeys, SHORTCUTS, type KeyLike } from "./shortcuts";

const press = (key: string, modifiers: Partial<KeyLike> = {}): KeyLike => ({ key, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, ...modifiers });

describe("matchShortcut", () => {
	it("opens the palette with Cmd+K on macOS and Ctrl+Shift+K elsewhere", () => {
		expect(matchShortcut(press("k", { metaKey: true }), true)?.id).toBe("palette");
		expect(matchShortcut(press("K", { ctrlKey: true, shiftKey: true }), false)?.id).toBe("palette");
	});

	it("leaves the shell its Ctrl keys on Windows and Linux", () => {
		// kill-line, forward-char, interrupt, paste-verbatim, EOF, clear, reverse search, suspend, undo, tmux prefix, vim window prefix
		for (const key of ["k", "f", "c", "v", "d", "l", "r", "z", "/", "b", "w", "a", "e", "u", "n", "p"]) {
			expect(matchShortcut(press(key, { ctrlKey: true }), false), `Ctrl+${key}`).toBeNull();
		}
	});

	it("leaves the shell every plain Ctrl+letter on macOS too", () => {
		for (const key of "abcdefghijklmnopqrstuvwxyz") expect(matchShortcut(press(key, { ctrlKey: true }), true), `Ctrl+${key}`).toBeNull();
	});

	it("never takes an unmodified or Alt-only key (Alt+letter is Meta in the shell)", () => {
		for (const shortcut of SHORTCUTS) {
			for (const chord of [...shortcut.mac, ...shortcut.other]) {
				expect(chord.mod || chord.ctrl || (chord.alt && chord.shift), shortcut.id).toBeTruthy();
			}
		}
	});

	it("needs the exact modifiers", () => {
		expect(matchShortcut(press("k", { ctrlKey: true, shiftKey: true, altKey: true }), false)).toBeNull();
		expect(matchShortcut(press("k", { metaKey: true, shiftKey: true }), true)).toBeNull();
		expect(matchShortcut(press("f", { ctrlKey: true, shiftKey: true }), false)?.id).toBe("find");
		expect(matchShortcut(press("f", { metaKey: true }), true)?.id).toBe("find");
	});

	it("maps the font size keys", () => {
		expect(matchShortcut(press("=", { ctrlKey: true }), false)?.id).toBe("fontBigger");
		expect(matchShortcut(press("+", { ctrlKey: true, shiftKey: true }), false)?.id).toBe("fontBigger");
		expect(matchShortcut(press("-", { metaKey: true }), true)?.id).toBe("fontSmaller");
		expect(matchShortcut(press("0", { ctrlKey: true }), false)?.id).toBe("fontReset");
	});

	it("has no two shortcuts on the same chord", () => {
		for (const mac of [true, false]) {
			const seen = new Map<string, string>();
			for (const shortcut of SHORTCUTS) {
				for (const chord of mac ? shortcut.mac : shortcut.other) {
					const signature = JSON.stringify([chord.key.toLowerCase(), Boolean(chord.mod), Boolean(chord.ctrl), Boolean(chord.shift), Boolean(chord.alt)]);
					expect(seen.get(signature), `${shortcut.id} and ${seen.get(signature)} share ${signature}`).toBeUndefined();
					seen.set(signature, shortcut.id);
				}
			}
		}
	});
});

describe("shortcutKeys", () => {
	it("shows the first chord for the platform", () => {
		expect(shortcutKeys("palette", true)).toEqual(["⌘", "K"]);
		expect(shortcutKeys("palette", false)).toEqual(["Ctrl", "Shift", "K"]);
		expect(shortcutKeys("nextTab", false)).toEqual(["Alt", "Shift", "→"]);
		expect(shortcutKeys("fontBigger", false)).toEqual(["Ctrl", "+"]);
	});
});

describe("listedShortcuts", () => {
	it("lists the keychain's shortcut only where the service has a keychain", () => {
		expect(listedShortcuts({ keychainService: true }).some(shortcut => shortcut.id === "keychainPassword")).toBe(true);
		expect(listedShortcuts({ keychainService: false }).some(shortcut => shortcut.id === "keychainPassword")).toBe(false);
		expect(listedShortcuts({ keychainService: false, ai: true })).toHaveLength(SHORTCUTS.length - 1);
	});

	it("lists the AI shortcut only where AI suggestions are on", () => {
		expect(listedShortcuts({ keychainService: true }).some(shortcut => shortcut.id === "aiAssist")).toBe(false);
		expect(listedShortcuts({ keychainService: true, ai: true }).some(shortcut => shortcut.id === "aiAssist")).toBe(true);
	});
});

describe("the AI shortcut", () => {
	const key = (over: Partial<KeyLike>): KeyLike => ({ key: " ", ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, ...over });

	it("is Ctrl+Shift+Space, or Ctrl+Shift+G, and never plain Ctrl+Space (the shell's set-mark)", () => {
		expect(matchShortcut(key({ ctrlKey: true, shiftKey: true }), false)?.id).toBe("aiAssist");
		expect(matchShortcut(key({ key: "G", ctrlKey: true, shiftKey: true }), false)?.id).toBe("aiAssist");
		expect(matchShortcut(key({ ctrlKey: true }), false)).toBeNull();
		expect(matchShortcut(key({ metaKey: true, shiftKey: true }), true)?.id).toBe("aiAssist");
		expect(shortcutKeys("aiAssist", false)).toEqual(["Ctrl", "Shift", "Space"]);
		expect(shortcutKeys("aiAssist", true)).toEqual(["⇧", "⌘", "Space"]);
	});
});
