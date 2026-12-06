/**
 * Text the app types into a shell for the user ("Open terminal here", snippets) and text the user pastes.
 *
 * Typed text reaches the tty as keystrokes, and the tty and the shell's line editor act on control bytes before any
 * shell quoting applies: Ctrl-U (\x15) discards the line typed so far and a newline runs what follows. No quoting
 * makes such text safe to type, so text that holds a control character is never typed at all.
 */
import { shellQuote } from "./paths";

/** C0 controls (including tab, CR, LF and ESC), DEL and the C1 controls. */
// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x1f\x7f-\x9f]/;

/** True when `text` can be typed into a terminal as it is: it holds no control character. */
export function typableInTerminal(text: string): boolean {
	return !CONTROL.test(text);
}

/** What to type to change the shell's directory to `path` (with Enter), or null when the path cannot be typed. */
export function terminalCdCommand(path: string): string | null {
	return typableInTerminal(path) ? `cd -- ${shellQuote(path)}\r` : null;
}

/** What to type for a snippet: its one line, with Enter when `run`. Null when it holds a control character. */
export function snippetKeystrokes(command: string, run: boolean): string | null {
	if (!typableInTerminal(command)) return null;
	return run ? `${command}\r` : command;
}

/** What a paste holds that a shell would act on rather than take as text. */
export interface PasteCheck {
	/** Lines of text: line breaks plus one, not counting a line break at the very end. */
	lines: number;
	/** A line break (CR or LF) anywhere: each one is Enter to a shell that has not asked for bracketed paste. */
	newline: boolean;
	/**
	 * A control character other than tab and line breaks: Esc above all, which can end bracketed paste early
	 * (ESC [ 201 ~) and have the rest run as typed, but also Ctrl-C, Ctrl-U, DEL and the C1 controls.
	 */
	control: boolean;
}

// eslint-disable-next-line no-control-regex
const PASTE_CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/;
const LINE_BREAK = /\r\n|\r|\n/g;

export function classifyPaste(text: string): PasteCheck {
	const breaks = text.match(LINE_BREAK)?.length ?? 0;
	const endsWithBreak = /[\r\n]$/.test(text);
	return { lines: breaks + (endsWithBreak ? 0 : 1), newline: breaks > 0, control: PASTE_CONTROL.test(text) };
}

/**
 * Whether to ask before pasting. Control characters always ask; line breaks ask unless the person switched
 * "Confirm multi-line paste" off. Nothing is ever removed from the text either way.
 */
export function pasteNeedsConfirm(text: string, confirmMultiline: boolean): boolean {
	const check = classifyPaste(text);
	return check.control || (check.newline && confirmMultiline);
}

export const PASTE_PREVIEW_LINES = 6;
export const PASTE_PREVIEW_COLUMNS = 120;

/** One character of a paste as the preview shows it: control characters as visible symbols, never as themselves. */
function visible(char: string): string {
	const code = char.codePointAt(0) ?? Number.NaN;
	if (code === 0x09) return "\u2192"; // →
	if (code < 0x20) return String.fromCodePoint(0x2400 + code); // ␀ … ␛ …
	if (code === 0x7f) return "\u2421"; // ␡
	if (code >= 0x80 && code <= 0x9f) return `<${code.toString(16).toUpperCase()}>`;
	return char;
}

/**
 * The beginning of a paste for the confirm question: every line break shown as ⏎ (and kept as a line break), Esc as
 * ␛ and other control characters likewise, long lines cut with …, and a last line saying how much more there is.
 */
export function pastePreview(text: string, maxLines = PASTE_PREVIEW_LINES, maxColumns = PASTE_PREVIEW_COLUMNS): string {
	const { lines: total } = classifyPaste(text);
	const lines: string[] = [];
	let rest = text;
	while (rest !== "" && lines.length < maxLines) {
		const found = /\r\n|\r|\n/.exec(rest);
		const line = found ? rest.slice(0, found.index) : rest;
		rest = found ? rest.slice(found.index + found[0].length) : "";
		const chars = [...line];
		const shown = chars.slice(0, maxColumns).map(visible).join("") + (chars.length > maxColumns ? "\u2026" : "");
		lines.push(shown + (found ? "\u23ce" : ""));
	}
	if (total > lines.length) lines.push(`\u2026 and ${total - lines.length} more ${total - lines.length === 1 ? "line" : "lines"}`);
	return lines.join("\n");
}
