/**
 * Every keyboard shortcut of the app, in one table: the key handler matches against it and the shortcuts sheet lists
 * it, so the two cannot drift apart.
 *
 * The app shares the keyboard with a shell, so on Windows and Linux no shortcut may be a key the shell, tmux or vim
 * uses: plain Ctrl+letter belongs to the terminal (Ctrl+K is readline's kill-line, Ctrl+F moves forward, Ctrl+/ is
 * undo). App shortcuts there are Ctrl+Shift+letter, which terminals cannot even send distinctly, or keys with no
 * terminal meaning (Ctrl+comma, Ctrl+plus). On macOS the Command key is free, so shortcuts use it.
 */

export type ShortcutId =
	| "palette"
	| "find"
	| "copy"
	| "paste"
	| "files"
	| "settings"
	| "shortcuts"
	| "fontBigger"
	| "fontSmaller"
	| "fontReset"
	| "nextTab"
	| "previousTab"
	| "keychainPassword"
	| "aiAssist";

/** A key with its modifiers. `mod` is Command on macOS and Ctrl elsewhere. */
export interface Chord {
	key: string;
	mod?: boolean;
	ctrl?: boolean;
	shift?: boolean;
	alt?: boolean;
}

export interface Shortcut {
	id: ShortcutId;
	label: string;
	group: "General" | "Terminal" | "Sessions";
	/** Chords on macOS and on Windows/Linux; any of them triggers the shortcut, the first is the one shown. */
	mac: Chord[];
	other: Chord[];
	/** Only acts while a terminal has the keyboard (elsewhere the browser's own meaning stays). */
	terminalOnly?: boolean;
	/** Handled by the browser's own paste once the terminal lets the key through; listed for the sheet only. */
	native?: boolean;
}

export const SHORTCUTS: readonly Shortcut[] = [
	{ id: "palette", label: "Command palette: jump to a host, session or action", group: "General", mac: [{ key: "k", mod: true }], other: [{ key: "k", ctrl: true, shift: true }] },
	{ id: "settings", label: "Settings", group: "General", mac: [{ key: ",", mod: true }], other: [{ key: ",", ctrl: true }] },
	{ id: "shortcuts", label: "Keyboard shortcuts", group: "General", mac: [{ key: "/", mod: true }], other: [{ key: "/", ctrl: true, shift: true }, { key: "?", ctrl: true, shift: true }] },
	{ id: "files", label: "Open the files of the current tab's host (no tab: pick a host)", group: "Sessions", mac: [{ key: "e", mod: true, shift: true }], other: [{ key: "e", ctrl: true, shift: true }] },
	{ id: "nextTab", label: "Next tab", group: "Sessions", mac: [{ key: "ArrowRight", alt: true, shift: true }], other: [{ key: "ArrowRight", alt: true, shift: true }] },
	{ id: "previousTab", label: "Previous tab", group: "Sessions", mac: [{ key: "ArrowLeft", alt: true, shift: true }], other: [{ key: "ArrowLeft", alt: true, shift: true }] },
	{ id: "copy", label: "Copy the selection", group: "Terminal", terminalOnly: true, mac: [{ key: "c", mod: true }, { key: "c", ctrl: true, shift: true }], other: [{ key: "c", ctrl: true, shift: true }] },
	{ id: "paste", label: "Paste", group: "Terminal", terminalOnly: true, native: true, mac: [{ key: "v", mod: true }, { key: "v", ctrl: true, shift: true }], other: [{ key: "v", ctrl: true, shift: true }] },
	{ id: "find", label: "Find in the terminal's scrollback", group: "Terminal", mac: [{ key: "f", mod: true }, { key: "f", ctrl: true, shift: true }], other: [{ key: "f", ctrl: true, shift: true }] },
	{ id: "fontBigger", label: "Larger terminal text", group: "Terminal", terminalOnly: true, mac: [{ key: "=", mod: true }, { key: "+", mod: true, shift: true }], other: [{ key: "=", ctrl: true }, { key: "+", ctrl: true, shift: true }] },
	{ id: "fontSmaller", label: "Smaller terminal text", group: "Terminal", terminalOnly: true, mac: [{ key: "-", mod: true }], other: [{ key: "-", ctrl: true }] },
	{ id: "keychainPassword", label: "Provide a password from the Keychain (at a password prompt; typed without Enter)", group: "Terminal", terminalOnly: true, mac: [{ key: "l", mod: true, shift: true }], other: [{ key: "l", ctrl: true, shift: true }] },
	// Ctrl+Shift+Space would reach the shell as NUL: the terminal's key handler takes it first, and Ctrl+Shift+G is the
	// second chord for keyboards and systems that keep Ctrl+Shift+Space for themselves (input method switching).
	{
		id: "aiAssist",
		label: "AI: explain the selection, or suggest a command (typed at your prompt, never run)",
		group: "Terminal",
		terminalOnly: true,
		mac: [{ key: " ", mod: true, shift: true }, { key: "g", mod: true, shift: true }],
		other: [{ key: " ", ctrl: true, shift: true }, { key: "g", ctrl: true, shift: true }],
	},
	{ id: "fontReset", label: "Default terminal text size", group: "Terminal", terminalOnly: true, mac: [{ key: "0", mod: true }], other: [{ key: "0", ctrl: true }] },
];

/**
 * The shortcuts the sheet lists: the keychain's only where the service has a keychain set up, the AI's only where AI
 * suggestions are on (the server offers them and the person turned them on).
 */
export function listedShortcuts({ keychainService, ai = false }: Readonly<{ keychainService: boolean; ai?: boolean }>): readonly Shortcut[] {
	return SHORTCUTS.filter(shortcut => (keychainService || shortcut.id !== "keychainPassword") && (ai || shortcut.id !== "aiAssist"));
}

/** The part of a KeyboardEvent the matcher reads. */
export type KeyLike = Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "shiftKey" | "altKey">;

function chordMatches(chord: Chord, event: KeyLike, mac: boolean): boolean {
	const wantsCtrl = Boolean(chord.ctrl) || (!mac && Boolean(chord.mod));
	const wantsMeta = mac && Boolean(chord.mod);
	return (
		event.key.toLowerCase() === chord.key.toLowerCase() &&
		event.ctrlKey === wantsCtrl &&
		event.metaKey === wantsMeta &&
		event.shiftKey === Boolean(chord.shift) &&
		event.altKey === Boolean(chord.alt)
	);
}

/** The shortcut a key event triggers on this platform, if any. */
export function matchShortcut(event: KeyLike, mac: boolean): Shortcut | null {
	for (const shortcut of SHORTCUTS) {
		if ((mac ? shortcut.mac : shortcut.other).some(chord => chordMatches(chord, event, mac))) return shortcut;
	}
	return null;
}

const KEY_LABELS: Record<string, string> = { ArrowRight: "→", ArrowLeft: "←", "=": "+", ",": ",", " ": "Space" };

/** The keys of a shortcut for display, e.g. ["⌘", "K"] or ["Ctrl", "Shift", "K"]. */
export function shortcutKeys(id: ShortcutId, mac: boolean): string[] {
	const shortcut = SHORTCUTS.find(candidate => candidate.id === id);
	const chord = (mac ? shortcut?.mac : shortcut?.other)?.[0];
	if (!chord) return [];
	const keys: string[] = [];
	if (chord.ctrl || (!mac && chord.mod)) keys.push(mac ? "⌃" : "Ctrl");
	if (chord.alt) keys.push(mac ? "⌥" : "Alt");
	if (chord.shift) keys.push(mac ? "⇧" : "Shift");
	if (mac && chord.mod) keys.push("⌘");
	keys.push(KEY_LABELS[chord.key] ?? (chord.key.length === 1 ? chord.key.toUpperCase() : chord.key));
	return keys;
}
