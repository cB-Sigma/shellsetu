import { describe, expect, it } from "vitest";
import { ctrlCharacter, insertRoute, keySequence, modifierParameter, ModifierLatch, modifyCharacter, modifyText, NO_MODIFIERS, oneKey, terminalDataRoute, type BarKey } from "./keys";

const CTRL = { ctrl: true, alt: false };
const ALT = { ctrl: false, alt: true };
const BOTH = { ctrl: true, alt: true };

describe("keySequence", () => {
	it("sends what xterm.js sends for each key without modifiers", () => {
		const expected: Record<BarKey, string> = {
			escape: "\x1b",
			tab: "\t",
			up: "\x1b[A",
			down: "\x1b[B",
			right: "\x1b[C",
			left: "\x1b[D",
			home: "\x1b[H",
			end: "\x1b[F",
			pageUp: "\x1b[5~",
			pageDown: "\x1b[6~",
			"|": "|",
			"~": "~",
			"/": "/",
			"-": "-",
		};
		for (const [key, sequence] of Object.entries(expected)) expect(keySequence(key as BarKey, NO_MODIFIERS, false), key).toBe(sequence);
	});

	it("sends SS3 for the cursor keys, Home and End in application cursor mode, and leaves the rest", () => {
		expect(keySequence("up", NO_MODIFIERS, true)).toBe("\x1bOA");
		expect(keySequence("down", NO_MODIFIERS, true)).toBe("\x1bOB");
		expect(keySequence("right", NO_MODIFIERS, true)).toBe("\x1bOC");
		expect(keySequence("left", NO_MODIFIERS, true)).toBe("\x1bOD");
		expect(keySequence("home", NO_MODIFIERS, true)).toBe("\x1bOH");
		expect(keySequence("end", NO_MODIFIERS, true)).toBe("\x1bOF");
		expect(keySequence("pageUp", NO_MODIFIERS, true)).toBe("\x1b[5~");
		expect(keySequence("tab", NO_MODIFIERS, true)).toBe("\t");
	});

	it("adds the modifier parameter to cursor and editing keys, in either cursor mode", () => {
		expect(modifierParameter(NO_MODIFIERS)).toBe(1);
		expect(modifierParameter(ALT)).toBe(3);
		expect(modifierParameter(CTRL)).toBe(5);
		expect(modifierParameter(BOTH)).toBe(7);
		for (const application of [false, true]) {
			expect(keySequence("left", CTRL, application)).toBe("\x1b[1;5D");
			expect(keySequence("right", ALT, application)).toBe("\x1b[1;3C");
			expect(keySequence("up", BOTH, application)).toBe("\x1b[1;7A");
			expect(keySequence("home", CTRL, application)).toBe("\x1b[1;5H");
			expect(keySequence("end", ALT, application)).toBe("\x1b[1;3F");
		}
		expect(keySequence("pageUp", CTRL, false)).toBe("\x1b[5;5~");
		expect(keySequence("pageDown", ALT, false)).toBe("\x1b[6;3~");
	});

	it("puts Esc in front for Alt, and sends Tab and Esc unchanged with Ctrl", () => {
		expect(keySequence("escape", ALT, false)).toBe("\x1b\x1b");
		expect(keySequence("escape", CTRL, false)).toBe("\x1b");
		expect(keySequence("tab", ALT, false)).toBe("\x1b\t");
		expect(keySequence("tab", CTRL, false)).toBe("\t");
		expect(keySequence("|", ALT, false)).toBe("\x1b|");
		expect(keySequence("-", ALT, false)).toBe("\x1b-");
	});

	it("sends the control codes for the symbols with Ctrl", () => {
		expect(keySequence("|", CTRL, false)).toBe("\x1c");
		expect(keySequence("~", CTRL, false)).toBe("\x1e");
		expect(keySequence("/", CTRL, false)).toBe("\x1f");
		expect(keySequence("-", CTRL, false)).toBe("\x1f");
		expect(keySequence("/", BOTH, false)).toBe("\x1b\x1f");
	});
});

describe("Ctrl and Alt with typed characters", () => {
	it("turns letters of either case into their control codes", () => {
		expect(ctrlCharacter("c")).toBe("\x03");
		expect(ctrlCharacter("C")).toBe("\x03");
		expect(ctrlCharacter("a")).toBe("\x01");
		expect(ctrlCharacter("z")).toBe("\x1a");
		expect(ctrlCharacter("d")).toBe("\x04");
	});

	it("knows the symbols and digits xterm.js gives control codes, and leaves the others", () => {
		expect(ctrlCharacter("@")).toBe("\x00");
		expect(ctrlCharacter(" ")).toBe("\x00");
		expect(ctrlCharacter("[")).toBe("\x1b");
		expect(ctrlCharacter("\\")).toBe("\x1c");
		expect(ctrlCharacter("]")).toBe("\x1d");
		expect(ctrlCharacter("^")).toBe("\x1e");
		expect(ctrlCharacter("_")).toBe("\x1f");
		expect(ctrlCharacter("?")).toBe("\x7f");
		expect(ctrlCharacter("2")).toBe("\x00");
		expect(ctrlCharacter("8")).toBe("\x7f");
		expect(ctrlCharacter("!")).toBe("!");
		expect(ctrlCharacter("é")).toBe("é");
		expect(ctrlCharacter("1")).toBe("1");
	});

	it("applies Ctrl, then Alt as an Esc in front", () => {
		expect(modifyCharacter("c", CTRL)).toBe("\x03");
		expect(modifyCharacter("b", ALT)).toBe("\x1bb");
		expect(modifyCharacter("x", BOTH)).toBe("\x1b\x18");
		expect(modifyCharacter("x", NO_MODIFIERS)).toBe("x");
	});

	it("modifies only the first character of text a keyboard sends at once", () => {
		expect(modifyText("ls", CTRL)).toBe("\x0cs");
		expect(modifyText("😀a", ALT)).toBe("\x1b😀a");
		expect(modifyText("", CTRL)).toBe("");
	});
});

describe("ModifierLatch", () => {
	it("is on for one key after a press, locked after two, off after three", () => {
		const latch = new ModifierLatch();
		expect(latch.armed()).toBe(false);
		latch.press("ctrl");
		expect(latch.store.get().ctrl).toBe("once");
		expect(latch.armed()).toBe(true);
		expect(latch.consume()).toEqual(CTRL);
		expect(latch.armed()).toBe(false);
		expect(latch.consume()).toEqual(NO_MODIFIERS);

		latch.press("alt");
		latch.press("alt");
		expect(latch.store.get().alt).toBe("locked");
		expect(latch.consume()).toEqual(ALT);
		expect(latch.consume()).toEqual(ALT);
		latch.press("alt");
		expect(latch.store.get().alt).toBe("off");
	});

	it("combines a locked and a one-key modifier, and resets both", () => {
		const latch = new ModifierLatch();
		latch.press("ctrl");
		latch.press("ctrl");
		latch.press("alt");
		expect(latch.consume()).toEqual(BOTH);
		expect(latch.consume()).toEqual(CTRL);
		latch.reset();
		expect(latch.store.get()).toEqual({ ctrl: "off", alt: "off" });
	});
});

describe("insertRoute", () => {
	it("sends text with a line break or a control character in it through the paste path, modifier or not", () => {
		for (const text of ["rm -rf ~\n", "echo a\r\necho b", "ls\x1b[201~; id", "a\tb", "x\x03", "ab\u009b"]) {
			expect(insertRoute("insertText", text, false), JSON.stringify(text)).toBe("paste");
			expect(insertRoute("insertText", text, true), JSON.stringify(text)).toBe("paste");
			expect(insertRoute("insertReplacementText", text, false), JSON.stringify(text)).toBe("paste");
		}
	});

	it("leaves one character to the terminal as a key, even Enter or Tab", () => {
		for (const text of ["a", "\n", "\r", "\t", "é", "😀"]) expect(insertRoute("insertText", text, false), JSON.stringify(text)).toBe("typed");
	});

	it("leaves plain words of a keyboard (autocorrect, swipe, a suggestion) as typed", () => {
		expect(insertRoute("insertText", "hello", false)).toBe("typed");
		expect(insertRoute("insertText", "hello ", false)).toBe("typed");
		expect(insertRoute("insertReplacementText", "their", false)).toBe("typed");
		expect(insertRoute("insertText", "日本語", false)).toBe("typed");
	});

	it("applies Ctrl or Alt to one typed character only; a whole word goes as typed", () => {
		expect(insertRoute("insertText", "c", true)).toBe("modified");
		expect(insertRoute("insertText", "\n", true)).toBe("modified");
		expect(insertRoute("insertText", "word", true)).toBe("typed");
		expect(insertRoute("insertText", "my", true)).toBe("typed");
		expect(insertRoute("insertReplacementText", "word", true)).toBe("typed");
	});

	it("leaves every other kind of input and empty text alone", () => {
		for (const type of ["insertCompositionText", "insertFromPaste", "insertLineBreak", "deleteContentBackward"]) expect(insertRoute(type, "a\nb", true), type).toBe("typed");
		expect(insertRoute("insertText", null, true)).toBe("typed");
		expect(insertRoute("insertText", "", true)).toBe("typed");
	});
});

/** What xterm.js sends for keys of a hardware keyboard (its Keyboard.ts), and what it answers the shell's queries with. */
const XTERM_KEYS = [
	"\r", "\x7f", "\b", "\t", "\x1b", "\x1b[Z", "\x00", "\x03", "\x1f",
	"\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D", "\x1bOA", "\x1bOD", "\x1b[1;2A", "\x1b[1;5D", "\x1b[1;8C",
	"\x1b[H", "\x1b[F", "\x1bOH", "\x1bOF", "\x1b[1;5H", "\x1b[2~", "\x1b[3~", "\x1b[3;5~", "\x1b[5~", "\x1b[6;2~",
	"\x1bOP", "\x1bOQ", "\x1bOR", "\x1bOS", "\x1b[1;2P", "\x1b[15~", "\x1b[17~", "\x1b[24~", "\x1b[24;5~",
	"\x1ba", "\x1bB", "\x1b\r", "\x1b\x7f", "\x1b\x1b", "\x1b\x03", "\x1bé", "\x1b😀", "\x1b[",
	// SGR mouse and focus reports (xterm.js 6 sends X10 mouse reports as binary, not here).
	"\x1b[<0;12;5M", "\x1b[<64;1;1m", "\x1b[I", "\x1b[O",
	// Replies: DA1, DA2, DSR, DECRQM, XTVERSION, DECRQSS, a colour.
	"\x1b[?1;2c", "\x1b[>0;276;0c", "\x1b[12;5R", "\x1b[?2004;1$y", "\x1bP>|xterm.js(6.0.0)\x1b\\", "\x1bP1$r0m\x1b\\",
	"\x1b]11;rgb:1111/2222/3333\x1b\\", "\x1b]10;rgb:ffff/ffff/ffff\x07",
];

describe("oneKey and terminalDataRoute", () => {
	it("passes every key xterm.js sends and every reply it makes", () => {
		for (const data of XTERM_KEYS) {
			expect(oneKey(data), JSON.stringify(data)).toBe(true);
			expect(terminalDataRoute(data, false), JSON.stringify(data)).toBe("pass");
			expect(terminalDataRoute(data, true), JSON.stringify(data)).toBe("pass");
		}
	});

	it("passes every key of the bar, with every modifier, in both cursor modes", () => {
		const keys: BarKey[] = ["escape", "tab", "up", "down", "left", "right", "home", "end", "pageUp", "pageDown", "|", "~", "/", "-"];
		for (const key of keys)
			for (const modifiers of [NO_MODIFIERS, CTRL, ALT, BOTH])
				for (const application of [false, true]) {
					const data = keySequence(key, modifiers, application);
					expect(oneKey(data), `${key} ${JSON.stringify(modifiers)} ${application}`).toBe(true);
				}
	});

	it("passes text without control characters, however long (fast typing, a composed word)", () => {
		for (const data of ["a", "ls -la", "x".repeat(5000), "日本語", "é😀"]) expect(terminalDataRoute(data, false), data.slice(0, 20)).toBe("pass");
	});

	it("passes a run of plain arrows, which Alt+click sends to move the cursor", () => {
		for (const data of ["\x1b[D".repeat(10), "\x1b[C\x1b[C", "\x1bOA\x1bOA\x1bOA"]) expect(oneKey(data), JSON.stringify(data)).toBe(true);
	});

	it("puts a latched Ctrl or Alt on one such character, and leaves a whole word as typed (m, j, o would be Enter)", () => {
		expect(terminalDataRoute("c", true)).toBe("modified");
		expect(terminalDataRoute("é", true)).toBe("modified");
		for (const word of ["dlist", "make", "join", "open"]) expect(terminalDataRoute(word, true), word).toBe("pass");
	});

	it("holds what no key sends: a line break or another control character with anything else, bracketed paste's marks", () => {
		for (const data of [
			"echo a\recho b\r",
			"echo a\n",
			"\r\n",
			"ls\x15",
			"a\tb",
			"\x1b[D\r",
			"\x1b[D\x1b[201~",
			"\x1b[1;5D\x1b[1;5D",
			"\x1b[Aa",
			"\x1b[200~",
			"\x1b[201~",
			"\x1b[200~ls\x1b[201~",
			"\x1b]0;title\x07rm",
			"\x1bab",
			"ab\u009b",
			// Sequence-shaped text with line breaks inside (readline takes Esc ] as Meta, then each line break as Enter).
			"\x1b]0;x\recho PWNED\r\x07",
			"\x1b]\necho PWNED\n\x1b\\",
			"\x1bP\recho PWNED\r\x1b\\",
			"\x1b[M\rw\r",
			"\x1b]0;x\x15\x07",
			"\x1bPq\x1b[A\x1b\\",
			"\x1b[M #!",
		]) {
			expect(oneKey(data), JSON.stringify(data)).toBe(false);
			expect(terminalDataRoute(data, false), JSON.stringify(data)).toBe("paste");
			expect(terminalDataRoute(data, true), JSON.stringify(data)).toBe("paste");
		}
	});
});
