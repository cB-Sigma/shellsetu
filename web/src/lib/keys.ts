/**
 * The on-screen key bar's keys (components/KeyBar.tsx): what each one sends to the shell, as xterm.js itself would
 * send it for the same key on a hardware keyboard, and the sticky Ctrl and Alt that also apply to the next key typed
 * on the phone's own keyboard. Pure, so every sequence is tested (keys.test.ts).
 *
 * Nothing here sends anything: the session hands the result to the terminal's own input path (Session.pressKey), the
 * same one typed keys take.
 */
import { createStore, type Store } from "./store";
import { typableInTerminal } from "./terminalText";

/** Keys a phone keyboard lacks. Characters are sent as themselves (with the modifiers applied). */
export type BarKey = "escape" | "tab" | "up" | "down" | "left" | "right" | "home" | "end" | "pageUp" | "pageDown" | "|" | "~" | "/" | "-";

export interface Modifiers {
	ctrl: boolean;
	alt: boolean;
}

export const NO_MODIFIERS: Modifiers = { ctrl: false, alt: false };

const ESC = "\x1b";

/** The final byte of the cursor keys' sequences (CSI or SS3). */
const CURSOR_FINAL: Partial<Record<BarKey, string>> = { up: "A", down: "B", right: "C", left: "D", home: "H", end: "F" };
/** The number of the editing keys' `CSI n ~` sequences. */
const TILDE_NUMBER: Partial<Record<BarKey, string>> = { pageUp: "5", pageDown: "6" };

/** xterm's modifier parameter: 1, plus 2 for Alt, plus 4 for Ctrl (Shift, 1, is not on the bar). */
export function modifierParameter(modifiers: Modifiers): number {
	return 1 + (modifiers.alt ? 2 : 0) + (modifiers.ctrl ? 4 : 0);
}

/** Ctrl with a character that has no letter: the control code xterm.js sends for it (Ctrl+[ is Esc, Ctrl+/ is 0x1f). */
const CTRL_SYMBOLS = new Map<string, string>(
	(
		[
			[0x00, "@ `2"],
			[0x1b, "[3"],
			[0x1c, String.raw`\|4`],
			[0x1d, "]5"],
			[0x1e, "^~6"],
			[0x1f, "_-/7"],
			[0x7f, "?8"],
		] as const
	).flatMap(([code, characters]) => [...characters].map(character => [character, String.fromCodePoint(code)] as const)),
);

/** Ctrl with one character: a letter becomes its control code (Ctrl+C is 0x03); a character without one is itself. */
export function ctrlCharacter(character: string): string {
	const code = character.codePointAt(0) ?? 0;
	const upper = code & ~0x20;
	if (character.length === 1 && upper >= 0x41 && upper <= 0x5a) return String.fromCodePoint(upper & 0x1f);
	return CTRL_SYMBOLS.get(character) ?? character;
}

/** One character as typed with `modifiers`: Ctrl first, then Alt as an Esc in front (xterm's "meta sends escape"). */
export function modifyCharacter(character: string, modifiers: Modifiers): string {
	const controlled = modifiers.ctrl ? ctrlCharacter(character) : character;
	return modifiers.alt ? ESC + controlled : controlled;
}

/**
 * Text typed on the phone's keyboard while Ctrl or Alt is on: the modifiers apply to its first character (a keyboard
 * that sends a whole word at once still gets Ctrl+W for "w…"), the rest goes as typed.
 */
export function modifyText(text: string, modifiers: Modifiers): string {
	const first = text.codePointAt(0);
	if (first === undefined) return "";
	const head = String.fromCodePoint(first);
	return modifyCharacter(head, modifiers) + text.slice(head.length);
}

/**
 * What happens to text a keyboard is about to insert into the terminal (its beforeinput event):
 * - "paste": more than one character with a line break or another control character in it. No key types that: it is
 *   a keyboard's clipboard or a text expansion, and it goes through the paste path, which asks first.
 * - "modified": one character typed (insertText) while the key bar's Ctrl or Alt is on. A whole word goes as typed
 *   and leaves the modifier on (see terminalDataRoute).
 * - "typed": the rest, left to the terminal as typed.
 *
 * One character is always a key, even a control character (a keyboard's Enter can arrive as "\n"). Plain words of
 * more than one character (autocorrect, a swipe, a suggestion of the keyboard) go as typed too: the paste path would
 * neither ask about them nor change them, and only wrap them in bracketed-paste marks, which would make every word
 * typed that way a paste to the program reading it.
 */
export function insertRoute(inputType: string, text: string | null, modified: boolean): "paste" | "modified" | "typed" {
	if (!text || (inputType !== "insertText" && inputType !== "insertReplacementText")) return "typed";
	if (insertIsPaste(text)) return "paste";
	return modified && inputType === "insertText" && [...text].length === 1 ? "modified" : "typed";
}

/** More than one character with a line break or another control character in it: no key types that. */
export function insertIsPaste(text: string): boolean {
	return [...text].length > 1 && !typableInTerminal(text);
}

/** A key's sequence: CSI (never bracketed paste's marks), SS3, or Esc and one character. */
// eslint-disable-next-line no-control-regex
const KEY_SEQUENCE = /^\x1b(?:\[(?!20[01]~)[0-?]*[ -/]*[@-~]|O[ -~]|[\s\S])$/u;
/**
 * A reply to the shell's query that is an OSC or a DCS string: printable ASCII between its start and its end, never a
 * line break or another control character (readline would take Esc ] as Meta and each line break after it as Enter).
 */
// eslint-disable-next-line no-control-regex
const REPLY_SEQUENCE = /^\x1b[\]P][ -~]*(?:\x07|\x1b\\)$/u;
/** A run of plain arrow keys (CSI or SS3 A-D): xterm.js sends one when Alt+click moves the cursor. Arrows run nothing. */
function arrowRun(data: string): boolean {
	if (data.length === 0 || data.length % 3 !== 0) return false;
	for (let at = 0; at < data.length; at += 3) {
		if (data[at] !== ESC || (data[at + 1] !== "[" && data[at + 1] !== "O") || !"ABCD".includes(data[at + 2])) return false;
	}
	return true;
}

/**
 * One key's worth of terminal input as xterm.js produces it from the keyboard (or as it answers the shell): a single
 * character, or exactly one escape sequence: CSI (arrows, Home/End, PgUp/PgDn, Insert/Delete, F5 and up, every one
 * with modifiers, Shift+Tab, SGR mouse and focus reports, replies to the shell's queries), SS3 (arrows and Home/End
 * in application mode, F1-F4), OSC and DCS with a printable payload (replies to queries), or Esc and one character
 * (Alt with a key, Alt+Enter, Alt+Backspace, Alt+Esc); also a run of plain arrows, which Alt+click sends. Esc and one
 * character takes in Alt+Enter (Esc CR) and Ctrl+Alt+letter (Esc and a control character), which are real keys: in
 * readline's vi mode they act on the line already typed, as Enter would, but cannot bring text of their own, since
 * every other sequence here is printable. Bracketed paste's start and end marks are never a key: only
 * the paste path sends them. xterm.js 6 sends the X10 mouse report (ESC [ M and three bytes) as binary (onBinary),
 * never here, so it is not one either.
 */
export function oneKey(data: string): boolean {
	return [...data].length === 1 || KEY_SEQUENCE.test(data) || REPLY_SEQUENCE.test(data) || arrowRun(data);
}

/**
 * What happens to input xterm.js produced that the page did not send itself (Session's gate on onData): keys, text a
 * keyboard typed or composed, the terminal's replies to the shell.
 * - "pass": one key's worth (oneKey), or text with no control character, however long (fast typing, a composed word).
 * - "modified": one such character while the key bar's Ctrl or Alt is on. A word a keyboard commits whole (a swipe,
 *   a suggestion) goes as typed and leaves the modifier on: Ctrl on its first letter would turn m, j or o into Enter.
 * - "paste": anything else, which no key produces: text with a line break or another control character in it that
 *   reached the terminal from its textarea (a keyboard's clipboard or a text expansion, committed by a composition or
 *   by xterm's own textarea handling). It is not sent: it goes to the paste path, which asks first.
 */
export function terminalDataRoute(data: string, modified: boolean): "pass" | "modified" | "paste" {
	if (typableInTerminal(data)) return modified && [...data].length === 1 ? "modified" : "pass";
	return oneKey(data) ? "pass" : "paste";
}

/**
 * What a key of the bar sends. `applicationCursor`: the program asked for the cursor keys' application mode (DECCKM,
 * as less, vim and readline do), where the unmodified arrows, Home and End are SS3 sequences instead of CSI.
 */
export function keySequence(key: BarKey, modifiers: Modifiers, applicationCursor: boolean): string {
	const parameter = modifierParameter(modifiers);
	const cursor = CURSOR_FINAL[key];
	if (cursor) {
		if (parameter > 1) return `${ESC}[1;${parameter}${cursor}`;
		return applicationCursor ? `${ESC}O${cursor}` : `${ESC}[${cursor}`;
	}
	const tilde = TILDE_NUMBER[key];
	if (tilde) return parameter > 1 ? `${ESC}[${tilde};${parameter}~` : `${ESC}[${tilde}~`;
	if (key === "escape") return modifiers.alt ? ESC + ESC : ESC;
	// Ctrl+Tab has no sequence of its own in a terminal: it is Tab.
	if (key === "tab") return modifiers.alt ? `${ESC}\t` : "\t";
	return modifyCharacter(key, modifiers);
}

/** A sticky modifier: off, on for the next key only, or locked on until pressed again. */
export type Latch = "off" | "once" | "locked";

export interface LatchState {
	ctrl: Latch;
	alt: Latch;
}

const OFF: Latch = "off";
const NEXT: Record<Latch, Latch> = { off: "once", once: "locked", locked: OFF };

/**
 * Ctrl and Alt of the key bar. A press turns one on for the next key, a second press locks it, a third turns it off.
 * The next key (from the bar or the phone's keyboard) takes the modifiers that are on with `consume`, which turns the
 * one-key ones off again.
 */
export class ModifierLatch {
	readonly store: Store<LatchState> = createStore<LatchState>({ ctrl: OFF, alt: OFF });

	press(modifier: keyof LatchState): void {
		this.store.set(state => ({ ...state, [modifier]: NEXT[state[modifier]] }));
	}

	/** Whether a key typed now would be modified. */
	armed(): boolean {
		const { ctrl, alt } = this.store.get();
		return ctrl !== OFF || alt !== OFF;
	}

	/** The modifiers for the key being sent; the one-key ones go off. */
	consume(): Modifiers {
		const { ctrl, alt } = this.store.get();
		const release = (latch: Latch): Latch => (latch === "once" ? OFF : latch);
		this.store.set({ ctrl: release(ctrl), alt: release(alt) });
		return { ctrl: ctrl !== OFF, alt: alt !== OFF };
	}

	reset(): void {
		this.store.set({ ctrl: OFF, alt: OFF });
	}
}
