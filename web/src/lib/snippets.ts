/**
 * Snippets: saved one-line commands, kept in localStorage in this browser. They are stored as plain text, so they are
 * for commands, never for passwords or tokens (the dialog says so).
 */
import { randomToken } from "./random";
import { createStore } from "./store";
import { typableInTerminal } from "./terminalText";

export interface Snippet {
	id: string;
	name: string;
	command: string;
}

export const MAX_SNIPPETS = 200;
export const MAX_NAME_LENGTH = 60;
export const MAX_COMMAND_LENGTH = 2000;

/** Why a snippet cannot be saved, or null when it can. */
export function snippetProblem(name: string, command: string): string | null {
	if (!name.trim()) return "Give the snippet a name.";
	if (name.trim().length > MAX_NAME_LENGTH) return `The name can be at most ${MAX_NAME_LENGTH} characters.`;
	if (!command.trim()) return "Enter the command.";
	if (/[\r\n]/.test(command.trim())) return "A snippet is one line. Join commands with && or ; instead.";
	// Typed as keystrokes, a control character acts on the tty (Ctrl-U, Ctrl-C, Esc, Tab) instead of being text.
	if (!typableInTerminal(command.trim())) return "The command contains a control character (a tab, Esc or the like). Type it with plain characters only.";
	if (command.length > MAX_COMMAND_LENGTH) return `The command can be at most ${MAX_COMMAND_LENGTH} characters.`;
	return null;
}

function newId(): string {
	return `${Date.now().toString(36)}${randomToken(6)}`;
}

/** Stored or imported JSON → valid snippets; anything malformed is left out. */
export function sanitizeSnippets(raw: unknown): Snippet[] {
	if (!Array.isArray(raw)) return [];
	const snippets: Snippet[] = [];
	const ids = new Set<string>();
	for (const item of raw) {
		if (!item || typeof item !== "object") continue;
		const { id, name, command } = item as Record<string, unknown>;
		if (typeof name !== "string" || typeof command !== "string" || snippetProblem(name, command)) continue;
		const unique = typeof id === "string" && id && !ids.has(id) ? id : newId();
		ids.add(unique);
		snippets.push({ id: unique, name: name.trim(), command: command.trim() });
		if (snippets.length === MAX_SNIPPETS) break;
	}
	return snippets;
}

/** The text offered for export: names and commands only, readable and easy to edit by hand. */
export function exportSnippets(snippets: readonly Snippet[]): string {
	return JSON.stringify(snippets.map(({ name, command }) => ({ name, command })), null, "\t");
}

export interface ImportResult {
	snippets: Snippet[];
	added: number;
	/** Entries left out: malformed, or the same name and command as one already there. */
	skipped: number;
}

/** Merges exported JSON text into `existing`. Throws with a plain sentence when the text is not a snippet list. */
export function importSnippets(existing: readonly Snippet[], text: string): ImportResult {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		throw new Error("That is not JSON. Paste the text an export produced.");
	}
	if (!Array.isArray(parsed)) throw new Error("Expected a list of snippets: [{ \"name\": …, \"command\": … }].");
	const known = new Set(existing.map(snippet => `${snippet.name}\n${snippet.command}`));
	const snippets = [...existing];
	let added = 0;
	for (const snippet of sanitizeSnippets(parsed)) {
		const key = `${snippet.name}\n${snippet.command}`;
		if (known.has(key) || snippets.length >= MAX_SNIPPETS) continue;
		known.add(key);
		snippets.push({ ...snippet, id: newId() });
		added++;
	}
	return { snippets, added, skipped: parsed.length - added };
}

type StorageLike = Pick<Storage, "getItem" | "setItem">;
const KEY = "shellsetu.snippets.v1";

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

export function loadSnippets(storage: StorageLike | null = safeStorage()): Snippet[] {
	try {
		return sanitizeSnippets(JSON.parse(storage?.getItem(KEY) ?? "[]"));
	} catch {
		return [];
	}
}

export const snippetsStore = createStore<readonly Snippet[]>(loadSnippets());

function commit(snippets: readonly Snippet[]): void {
	snippetsStore.set(snippets);
	try {
		safeStorage()?.setItem(KEY, JSON.stringify(snippets));
	} catch {
		// Blocked or full storage: the snippets last until the tab closes.
	}
}

/** Adds a snippet, or replaces the one with `id`. Throws the sentence from snippetProblem when it is not valid. */
export function saveSnippet(name: string, command: string, id?: string): void {
	const problem = snippetProblem(name, command);
	if (problem) throw new Error(problem);
	const snippets = snippetsStore.get();
	const snippet = { id: id ?? newId(), name: name.trim(), command: command.trim() };
	if (id && snippets.some(existing => existing.id === id)) commit(snippets.map(existing => (existing.id === id ? snippet : existing)));
	else if (snippets.length >= MAX_SNIPPETS) throw new Error(`There is room for ${MAX_SNIPPETS} snippets. Remove one first.`);
	else commit([...snippets, snippet]);
}

export function removeSnippet(id: string): void {
	commit(snippetsStore.get().filter(snippet => snippet.id !== id));
}

export function replaceSnippets(snippets: readonly Snippet[]): void {
	commit(snippets);
}
