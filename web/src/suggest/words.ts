/** The words of a command line, as far as autocomplete needs them, and how a completed name is typed safely. */

/** Where a pipe or a list starts another command: what follows is matched as a command of its own. */
const SEPARATORS = /(?:\|\|?|&&|;)/g;

export interface LineWords {
	/** The complete words of the last command on the line (the command name first). */
	words: string[];
	/** The word being typed, at the end of the line; "" right after a space. */
	partial: string;
}

/** Splits the last command of `line` into its words. Quotes are not interpreted: a quoted word is a plain one. */
export function lineWords(line: string): LineWords {
	const parts = line.split(SEPARATORS);
	const command = parts.at(-1) ?? "";
	const words = command.trimStart().split(/[ \t]+/);
	const partial = words.pop() ?? "";
	return { words: words.filter(Boolean), partial };
}

/** What a shell would treat as more than a letter of a word: escaped with a backslash when a name is typed. */
const SPECIAL: ReadonlySet<string> = new Set(" \t!\"#$&'()*,;<=>?[\\]^`{|}~");

/** A name as it is typed into a shell: every special character after a backslash. */
export function escapeWord(name: string): string {
	let typed = "";
	for (const ch of name) typed += SPECIAL.has(ch) ? `\\${ch}` : ch;
	return typed;
}

/** A word whose letters are all literal to a shell (no quotes, escapes, variables or patterns), with `~` only first. */
const LITERAL_WORD = /^~?[\w./+@%:,=-]*$/;

export function isLiteralWord(word: string): boolean {
	return LITERAL_WORD.test(word);
}
