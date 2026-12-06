import { describe, expect, it } from "vitest";
import { classifyPaste, pasteNeedsConfirm, pastePreview, snippetKeystrokes, terminalCdCommand, typableInTerminal } from "./terminalText";

const CONTROLS = ["\x00", "\x03", "\x15", "\x1b", "\r", "\n", "\t", "\x7f", "\x80", "\x9b", "\x9f"];
const ORDINARY = ["plain", "with space", "it's", 'say "hi"', "$HOME", "`id`", "a;b", "a&&b|c", "$(reboot)", "naïve", "日本語", "😀 emoji", "tilde~", "back\\slash", " nbsp", "¡"];

describe("typableInTerminal", () => {
	it("refuses every control character, wherever it is", () => {
		for (const control of CONTROLS) {
			for (const text of [control, `x${control}`, `${control}x`, `a${control}b`]) expect(typableInTerminal(text), JSON.stringify(text)).toBe(false);
		}
	});

	it("accepts ordinary names, however awkward for a shell", () => {
		for (const text of ORDINARY) expect(typableInTerminal(text), text).toBe(true);
	});
});

describe("terminalCdCommand", () => {
	it("is null for the name that would discard the line and run a command", () => {
		expect(terminalCdCommand("/srv/x\x15touch /tmp/pwned\n")).toBeNull();
		for (const control of CONTROLS) expect(terminalCdCommand(`/srv/a${control}b`)).toBeNull();
	});

	it("quotes ordinary paths as one word and ends with Enter", () => {
		expect(terminalCdCommand("/var/log")).toBe("cd -- /var/log\r");
		expect(terminalCdCommand("/srv/it's a $HOME `x`; folder")).toBe("cd -- '/srv/it'\\''s a $HOME `x`; folder'\r");
		expect(terminalCdCommand("/srv/日本語")).toBe("cd -- '/srv/日本語'\r");
	});
});

describe("snippetKeystrokes", () => {
	it("types exactly the one line, with Enter only when run", () => {
		expect(snippetKeystrokes("df -h", true)).toBe("df -h\r");
		expect(snippetKeystrokes("df -h", false)).toBe("df -h");
	});

	it("types nothing for a command with a control character", () => {
		for (const control of CONTROLS) expect(snippetKeystrokes(`ls${control}id`, true)).toBeNull();
	});
});

describe("classifyPaste", () => {
	it("finds nothing in one line of ordinary text, tabs included", () => {
		for (const text of ["ls -la", "echo 'naïve $HOME' `id`; 日本語 😀", "a\tb", ""]) expect(classifyPaste(text)).toEqual({ lines: 1, newline: false, control: false });
	});

	it("counts lines whatever the line ending, without counting a final one twice", () => {
		expect(classifyPaste("a\nb\nc")).toEqual({ lines: 3, newline: true, control: false });
		expect(classifyPaste("a\r\nb\r\nc\r\n")).toEqual({ lines: 3, newline: true, control: false });
		expect(classifyPaste("a\rb")).toEqual({ lines: 2, newline: true, control: false });
		expect(classifyPaste("reboot\n")).toEqual({ lines: 1, newline: true, control: false });
		expect(classifyPaste("\n")).toEqual({ lines: 1, newline: true, control: false });
	});

	it("spots Esc and the other control characters, but not tab or line breaks", () => {
		for (const control of ["\x1b", "\x00", "\x03", "\x04", "\x08", "\x0b", "\x0c", "\x15", "\x7f", "\x80", "\x9b"]) expect(classifyPaste(`a${control}b`).control, JSON.stringify(control)).toBe(true);
		expect(classifyPaste("echo hi\x1b[201~\nreboot\n")).toEqual({ lines: 2, newline: true, control: true });
		for (const plain of ["\t", "\n", "\r", " ", "\u00a0", "é"]) expect(classifyPaste(`a${plain}b`).control, JSON.stringify(plain)).toBe(false);
	});
});

describe("pasteNeedsConfirm", () => {
	it("asks about several lines only while the setting is on", () => {
		expect(pasteNeedsConfirm("a\nb", true)).toBe(true);
		expect(pasteNeedsConfirm("reboot\n", true)).toBe(true);
		expect(pasteNeedsConfirm("a\nb", false)).toBe(false);
		expect(pasteNeedsConfirm("one line", true)).toBe(false);
		expect(pasteNeedsConfirm("one\tline", true)).toBe(false);
	});

	it("always asks about control characters", () => {
		for (const setting of [true, false]) {
			expect(pasteNeedsConfirm("echo hi\x1b[201~", setting)).toBe(true);
			expect(pasteNeedsConfirm("x\x15rm -rf ~", setting)).toBe(true);
			expect(pasteNeedsConfirm("a\x1b[201~\nb", setting)).toBe(true);
		}
	});
});

describe("pastePreview", () => {
	it("shows line breaks and control characters as symbols", () => {
		expect(pastePreview("ls\nid\r\nwhoami")).toBe("ls⏎\nid⏎\nwhoami");
		expect(pastePreview("reboot\n")).toBe("reboot⏎");
		expect(pastePreview("a\x1b[201~b\x03\x00\x7f\x9b\tc")).toBe("a␛[201~b␃␀␡<9B>→c");
		// Nothing of the preview is a control character itself, apart from the line breaks between its lines.
		// eslint-disable-next-line no-control-regex
		expect(pastePreview("\x1b\x07\x9b\x7f\ra")).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
	});

	it("cuts long pastes and long lines, saying how much is left", () => {
		const many = Array.from({ length: 10 }, (_, i) => `line ${i + 1}`).join("\n");
		expect(pastePreview(many).split("\n")).toEqual(["line 1⏎", "line 2⏎", "line 3⏎", "line 4⏎", "line 5⏎", "line 6⏎", "… and 4 more lines"]);
		expect(pastePreview("a\nb\nc", 2)).toBe("a⏎\nb⏎\n… and 1 more line");
		expect(pastePreview("x".repeat(500))).toBe("x".repeat(120) + "…");
	});
});
