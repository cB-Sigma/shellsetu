/**
 * What the page checks of a command the AI service suggested, by itself and never by asking a model: whether it may be
 * typed at all. Suggestions carry no rating of what they do: the person reads them before pressing Enter.
 */

/** Code points that draw nothing but are not format characters (Cf), refused all the same. */
const INVISIBLE = new Set([0x34f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x2800, 0x3164, 0xffa0, 0xfffd]);

/**
 * Characters a suggested command may not hold: C0 and C1 controls and DEL (a line break would run it, Esc could end
 * bracketed paste), every format character (Unicode category Cf: zero-width and bidi controls, the BOM, soft hyphen,
 * tag characters, U+061C, U+FFF9 to U+FFFB, U+1D173 to U+1D17A), line and paragraph separators, and the other
 * characters that draw nothing: variation selectors, the combining grapheme joiner, Hangul fillers, the braille
 * blank, U+17B4 and U+17B5, the Mongolian free variation selectors. The relay refuses the same
 * (internal/assist/answer.go, Unsafe); this is the page's own check.
 */
export function unsafeChar(code: number): boolean {
	if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) return true;
	// Lone surrogates: what the relay sees as invalid UTF-8.
	if (code >= 0xd800 && code <= 0xdfff) return true;
	if (/[\p{Cf}\p{Zl}\p{Zp}]/u.test(String.fromCodePoint(code))) return true;
	if ((code >= 0xfe00 && code <= 0xfe0f) || (code >= 0xe0100 && code <= 0xe01ef) || (code >= 0x180b && code <= 0x180f)) return true;
	return INVISIBLE.has(code);
}

/** The most a suggested command may be, in characters, as on the relay (1000 bytes). */
export const MAX_COMMAND = 1000;

/** The longest run of spaces a command may hold, as on the relay: more could push its end out of sight. */
export const MAX_SPACE_RUN = 8;

/** Why a suggested command may not be typed, or null when it may (it still needs an empty command line). */
export function commandProblem(command: string): string | null {
	if (command.trim() === "") return "The suggestion is empty.";
	if (new TextEncoder().encode(command).length > MAX_COMMAND) return "The suggestion is too long to type.";
	for (const char of command) {
		// for…of yields lone surrogates as themselves, so they are checked too.
		if (unsafeChar(char.codePointAt(0) ?? 0)) return "The suggestion holds a line break, a control character or an invisible one: it can only be copied.";
	}
	if (/\p{Zs}/u.test(command.replaceAll(" ", ""))) return "The suggestion holds a space other than a plain one: it can only be copied.";
	if (command.includes(" ".repeat(MAX_SPACE_RUN + 1))) return "The suggestion holds a long run of spaces that could hide its end: it can only be copied.";
	return null;
}
