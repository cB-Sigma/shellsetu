/**
 * Recognising the line a terminal shows: a program asking for a password (to offer the keychain), and a shell
 * waiting for a command (where autocomplete may help). Both only look at text: they decide what is offered, and
 * nothing is ever sent because of them.
 */

/** How much of the end of a line the patterns look at. */
const TAIL = 200;

/**
 * A password or passphrase prompt at the end of a line, case aside. Each is anchored at the end and has at most one
 * bounded repetition, so none can backtrack beyond the TAIL characters it is given.
 */
const PASSWORD_PROMPTS: readonly RegExp[] = [
	// sudo: "[sudo] password for alice:"
	/\[sudo\] password for [^\s:]{1,64}:$/i,
	// su, login, passwd ("Password:", "New password:", "alice@host's password:")
	/(?:^|[\s'(])password:$/i,
	// "Password for alice@example.com:", "password for 'https://git.example.com':"
	/password for [^\n]{1,160}:$/i,
	// ssh-add and ssh: "Enter passphrase for key '/home/alice/.ssh/id_ed25519':"
	/enter passphrase for [^\n]{1,160}:$/i,
	// openssl: "Enter PEM pass phrase:", "Enter pass phrase for server.key:"
	/pass phrase[^\n]{0,160}:$/i,
	// "Passphrase:", "Enter passphrase:", "Key passphrase:"
	/(?:^|\s)passphrase:$/i,
];

/**
 * The prompt text when `beforeCursor` (the cursor's line up to the cursor) ends with a password prompt and nothing
 * follows it; null otherwise. Trailing spaces belong to the prompt.
 */
export function detectPasswordPrompt(beforeCursor: string, afterCursor = ""): string | null {
	if (afterCursor.trim() !== "") return null;
	const prompt = beforeCursor.trimEnd();
	const tail = prompt.slice(-TAIL);
	if (!PASSWORD_PROMPTS.some(pattern => pattern.test(tail))) return null;
	// What is shown is the prompt itself: from the start of the line, without leading spaces.
	return prompt.trimStart();
}

/** The characters a shell prompt commonly ends with. */
const PROMPT_ENDS: ReadonlySet<string> = new Set(["$", "#", "%", ">", "❯", "➜", "λ", "»", "→"]);

/** Prompts of programs that are not a shell, though they end like one: Python, a SQL client, redis-cli, irb... */
const NOT_A_SHELL: readonly RegExp[] = [
	/^>>>$/,
	// A shell's own continuation prompt (PS2), and REPLs that end with ">" after a word: sqlite>, mongo>, ftp>...
	/^>$/,
	/^\w{1,32}>$/,
	/^\.\.\.$/,
	/^(?:mysql|MariaDB \[[^\]]{0,64}\])>$/,
	/^[\w.-]{1,64}[=(-][#>]$/,
	/^\S{1,64}:\d{1,5}(?:\[\d{1,3}\])?>$/,
	/^irb\([^)]{0,64}\)[^>]{0,16}>$/,
	/^In \[\d{1,6}\]:$/,
	/^(?:sftp|ftp|gdb|\(gdb\)|lftp \S{0,64})>$/,
];

/** True when `prompt` (the text in front of what is typed) looks like a shell's prompt. */
export function isShellPrompt(prompt: string): boolean {
	const text = prompt.trim();
	if (text === "") return false;
	const last = [...text].at(-1) ?? "";
	// oh-my-zsh's default theme starts with the arrow and ends with the folder's name.
	if (!PROMPT_ENDS.has(last) && !text.startsWith("➜")) return false;
	return !NOT_A_SHELL.some(pattern => pattern.test(text));
}

/** The current folder as a common prompt shows it, "user@host:~/src$ " or "host:/var/log# "; null when it does not. */
export function folderFromPrompt(prompt: string): string | null {
	// Only the end of the line can hold the folder: the pattern never looks at more than that, however long the line.
	const match = /:([~/][^\s$#%>]{0,1024})[$#%>]$/.exec(prompt.trim().slice(-1100));
	return match ? match[1] : null;
}
