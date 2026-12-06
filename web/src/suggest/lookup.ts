/**
 * What autocomplete asks the server, and how the answers are read. Each lookup is one SSH "exec" request on the tab's
 * own connection (api.ts SSHConnection.exec), named by its ID: "history" or "paths". The SSH client runs the fixed
 * command of that ID (internal/sshclient/lookups.go), byte for byte the same on every request, and runs nothing else:
 * nothing the person typed, no folder and no limit is ever part of a command. Those values travel on the command's
 * standard input, one per line, each line starting with "#" (stripped by the script): should the server's login
 * shell end up reading stdin as commands (an rc file or BASH_ENV that execs another shell), every line is a comment.
 *
 * sshd runs an exec request through the user's login shell (`bash -c '<command>'`). The commands use only the
 * shell's builtins, so in a plain setup the login shell is the one process a lookup starts; what the shell's own
 * startup files (BASH_ENV, .zshenv, a .bashrc that sshd's bash reads) do is the server's. Each command ends with the
 * comment `# webssh-suggest`. The guide (docs/GUIDE.md) gives the exact strings and how to hide them in an audit view.
 *
 * A login shell that cannot run them (fish, csh) answers with a non-zero status, and autocomplete turns itself off
 * for the tab.
 */

/** History lines read from the end of the history file, at most. */
export const HISTORY_LINES = 2000;
/** Names one path lookup returns at most (fixed in the command); more are cut off and said to be. */
export const PATH_ENTRIES = 500;

export type LookupId = "history" | "paths";

/** One lookup: which fixed command, and the values it reads from stdin. */
export interface Lookup {
	id: LookupId;
	stdin: string;
}

/** Values as the commands read them: one per line, each after a "#". */
function stdinOf(values: readonly string[]): string {
	return values.map(value => `#${value}\n`).join("");
}

export function historyLookup(): Lookup {
	return { id: "history", stdin: stdinOf([String(HISTORY_LINES)]) };
}

/** Where a path lookup looks: an absolute folder, or one under the home directory. Both end with "/". */
export interface PathPlace {
	/** True: `dir` is under the home directory ("" is the home directory itself). */
	home: boolean;
	dir: string;
}

/**
 * The most bytes of stdin a lookup may have: the SSH client refuses more (maxLookupStdin in
 * internal/sshclient/lookups.go), and a refusal turns autocomplete off for the tab.
 */
export const MAX_LOOKUP_STDIN = 8192;

/**
 * The lookup of the names in a folder that start with `prefix`; null when either holds a control character, or when
 * together they are too long for the SSH client to take (then there is only no suggestion, and autocomplete stays on).
 */
export function pathsLookup(place: PathPlace, prefix: string): Lookup | null {
	if (hasControl(place.dir) || hasControl(prefix)) return null;
	const stdin = stdinOf([place.home ? "home" : "abs", place.dir, prefix]);
	return new TextEncoder().encode(stdin).length > MAX_LOOKUP_STDIN ? null : { id: "paths", stdin };
}

/** True for text with a control character (a line break, Esc, NUL...): never typed into a shell by autocomplete. */
export function hasControl(text: string): boolean {
	for (const ch of text) {
		const code = ch.codePointAt(0) ?? 0;
		if (code < 0x20 || code === 0x7f || (code >= 0x80 && code < 0xa0)) return true;
	}
	return false;
}

/**
 * Text with a character that changes how the text around it is displayed (bidirectional embeddings, overrides and
 * isolates, left-to-right and right-to-left marks): a history line or name with one could read differently in the
 * list from what accepting it types, so it is left out.
 */
export function hasFormatting(text: string): boolean {
	return /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(text);
}

/** zsh's extended history line `: <start>:<elapsed>;<command>`. */
const ZSH_EXTENDED = /^: \d{1,12}:\d{1,9};/;
/** bash's timestamp line `#<seconds>` (HISTTIMEFORMAT). */
const BASH_TIMESTAMP = /^#\d{1,12}$/;

/** History output → commands, most recent first, each once, without timestamps, blank lines or control characters. */
export function parseHistory(stdout: string): string[] {
	const seen = new Set<string>();
	const commands: string[] = [];
	const lines = stdout.split("\n");
	for (let i = lines.length - 1; i >= 0; i--) {
		if (BASH_TIMESTAMP.test(lines[i])) continue;
		const command = lines[i].replace(ZSH_EXTENDED, "").trim();
		// A run of spaces could push the rest of a line past the edge of the grey suggestion, out of sight.
		if (!command || command.length > 1000 || hasControl(command) || hasFormatting(command) || command.includes("    ") || seen.has(command)) continue;
		seen.add(command);
		commands.push(command);
	}
	return commands;
}

/** Path output → names (folders end with "/") and whether there were more. Names with control characters are left out. */
export function parsePaths(stdout: string): { names: string[]; truncated: boolean } {
	const parts = stdout.split("\0");
	// The output ends with a NUL, so the last part is empty.
	parts.pop();
	let truncated = false;
	const names: string[] = [];
	for (const part of parts) {
		if (part === "") truncated = true;
		else if (!hasControl(part) && !hasFormatting(part) && part !== "./" && part !== "../") names.push(part);
	}
	return { names, truncated };
}

/** What a lookup asks for, read back from its ID and stdin (the mock client answers it; tests check it). */
export type ParsedLookup = { kind: "history"; lines: number } | ({ kind: "paths"; prefix: string } & PathPlace);

export function parseLookup(id: string, stdin = ""): ParsedLookup | null {
	const lines = stdin.split("\n");
	lines.pop();
	if (lines.some(line => !line.startsWith("#"))) return null;
	const values = lines.map(line => line.slice(1));
	if (id === "history") return { kind: "history", lines: Number(values[0]) || HISTORY_LINES };
	if (id !== "paths" || values.length !== 3) return null;
	return { kind: "paths", home: values[0] === "home", dir: values[1], prefix: values[2] };
}
