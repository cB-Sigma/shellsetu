/**
 * Autocomplete's suggestions for one terminal tab, from three sources in this order: the person's history on this
 * server, names of files and folders on it, and the built-in catalogue of commands.
 *
 * suggest() answers at once from what is known; what it does not know yet it looks up on the server and calls
 * onChange when the answer is in. The lookups (lookup.ts) are SSH exec requests on the tab's connection:
 * - never more than one at a time, the latest wish waiting behind it, and never one per keystroke: a path lookup
 *   waits for a pause in the typing;
 * - the history is read once and again at most every HISTORY_TTL; a folder's names are kept for PATHS_TTL;
 * - when the server refuses one (sshd's MaxSessions, a restricted account) or its login shell cannot run it (a
 *   status other than 0), autocomplete turns itself off for the tab, without a word.
 *
 * The history read from the server is held here, in memory, for as long as the tab lives: never in browser storage,
 * never sent anywhere.
 */
import type { ExecResult } from "../ssh/api";
import { catalogueMatches, type Catalogue, type CatalogueKind } from "./catalogue";
import { historyLookup, parseHistory, parsePaths, pathsLookup, type Lookup, type LookupId, type PathPlace } from "./lookup";
import { escapeWord, isLiteralWord, lineWords } from "./words";

export type SuggestionKind = "history" | "path" | CatalogueKind;

export interface Suggestion {
	/** What accepting it types: the rest of the line after what is there. Never empty, never a control character. */
	insert: string;
	/** What the list shows. */
	label: string;
	kind: SuggestionKind;
	detail?: string;
}

export const MAX_SUGGESTIONS = 8;
export const HISTORY_TTL = 3 * 60 * 1000;
export const PATHS_TTL = 30 * 1000;
/** How long after a lookup that timed out or lost its connection the history is asked for again. */
export const RETRY_DELAY = 30 * 1000;
/** The pause in typing a path lookup waits for. */
export const LOOKUP_DELAY = 150;
/** Commands typed in this tab that are remembered beside the server's history. */
const LOCAL_HISTORY = 200;

/** Commands whose arguments are usually file names, beside those the catalogue says take them. */
const FILE_COMMANDS: ReadonlySet<string> = new Set(["cd", "ls", "ll", "cat", "less", "more", "tail", "head", "vim", "vi", "nano", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "chmod", "chown", "source", ".", "bash", "sh", "python3", "node", "stat", "file", "du", "tar", "grep"]);

export interface SuggesterOptions {
	/** Runs a lookup: the fixed command of that ID, with its values on stdin. */
	exec(lookup: LookupId, stdin: string): Promise<ExecResult>;
	catalogue(): Promise<Catalogue>;
	/** Something new can be suggested (a lookup or the catalogue arrived), or autocomplete turned itself off. */
	onChange(): void;
	now?(): number;
}

interface PathEntry {
	prefix: string;
	at: number;
	names: string[];
	truncated: boolean;
}

interface PathRequest {
	key: string;
	place: PathPlace;
	prefix: string;
}

/** The folder a path word is in, and the start of the name in it; null for a word that is not looked up. */
export function placeOf(word: string, folder: string | null): { place: PathPlace; prefix: string } | null {
	if (!isLiteralWord(word) || (word.startsWith("~") && !word.startsWith("~/"))) return null;
	const slash = word.lastIndexOf("/");
	const dirPart = word.slice(0, slash + 1);
	const prefix = word.slice(slash + 1);
	if (word.startsWith("~/")) return { place: { home: true, dir: dirPart.slice(2) }, prefix };
	if (word.startsWith("/")) return { place: { home: false, dir: dirPart }, prefix };
	if (folder === null) return null;
	if (folder === "~" || folder.startsWith("~/")) return { place: { home: true, dir: joinDir(folder.slice(2), dirPart) }, prefix };
	return folder.startsWith("/") ? { place: { home: false, dir: joinDir(folder, dirPart) }, prefix } : null;
}

function joinDir(folder: string, dirPart: string): string {
	if (folder === "") return dirPart;
	return folder.endsWith("/") ? folder + dirPart : `${folder}/${dirPart}`;
}

export class Suggester {
	/** The server refused a lookup: nothing is suggested in this tab any more. */
	off = false;
	/** The shell's current folder, when the prompt or the shell says it; relative names are looked up there. */
	folder: string | null = null;

	private history: string[] = [];
	private historyAt: number | null = null;
	private local: string[] = [];
	private readonly paths = new Map<string, PathEntry>();
	private catalogue: Catalogue | null = null;
	private catalogueAsked = false;

	private running = false;
	/** Bumped by forget(): the answer of a lookup started before it is thrown away. */
	private generation = 0;
	private historyWanted = false;
	private pathWanted: PathRequest | null = null;
	/** When a path lookup last timed out or lost its connection: none is started for RETRY_DELAY after. */
	private pathsMissedAt: number | null = null;
	/** The path lookup that is running, as "key NUL prefix". */
	private inflight: string | null = null;
	private delayTimer: ReturnType<typeof setTimeout> | null = null;
	private readonly now: () => number;

	constructor(private readonly options: SuggesterOptions) {
		this.now = options.now ?? Date.now;
	}

	/**
	 * A command line Enter ended in this tab: suggested first from now on. A line that starts with a space is not
	 * remembered, as bash's HISTCONTROL=ignorespace would not.
	 */
	remember(line: string): void {
		if (line.startsWith(" ")) return;
		const command = line.trim();
		if (!command) return;
		this.local = [command, ...this.local.filter(other => other !== command)].slice(0, LOCAL_HISTORY);
	}

	/** Suggestions for `line` (the command line up to the cursor), best first. */
	suggest(line: string): Suggestion[] {
		if (this.off || line.trim() === "") return [];
		this.wantHistory();
		const found = new Found(line);
		this.fromHistory(line, found);
		const { words, partial } = lineWords(line);
		const catalogue = this.loadedCatalogue();
		const matches = catalogue ? catalogueMatches(catalogue, words, partial) : { hits: [], files: false };
		if (this.wantsPaths(words, partial, matches.files)) this.fromPaths(partial, found);
		for (const hit of matches.hits) found.add({ insert: `${hit.word.slice(partial.length)} `, label: hit.word, kind: hit.kind, detail: hit.description });
		return found.list;
	}

	private fromHistory(line: string, found: Found): void {
		for (const list of [this.local, this.history]) {
			for (const command of list) {
				if (found.full) return;
				if (command.length > line.length && command.startsWith(line)) found.add({ insert: command.slice(line.length), label: command, kind: "history" });
			}
		}
	}

	private wantsPaths(words: readonly string[], partial: string, files: boolean): boolean {
		if (partial.includes("/") || partial.startsWith("~") || partial.startsWith(".")) return true;
		if (words.length === 0 || partial === "" || partial.startsWith("-")) return false;
		return files || FILE_COMMANDS.has(words[0]);
	}

	private fromPaths(word: string, found: Found): void {
		const where = placeOf(word, this.folder);
		if (!where) return;
		const key = `${where.place.home ? "~/" : ""}${where.place.dir}`;
		const entry = this.paths.get(key);
		const usable = entry && this.now() - entry.at < PATHS_TTL && where.prefix.startsWith(entry.prefix) && (!entry.truncated || where.prefix === entry.prefix);
		if (!usable) {
			this.wantPaths({ key, ...where });
			return;
		}
		for (const name of entry.names) {
			if (name.length > where.prefix.length && name.startsWith(where.prefix)) found.add({ insert: escapeWord(name.slice(where.prefix.length)), label: name, kind: "path" });
		}
	}

	private loadedCatalogue(): Catalogue | null {
		if (!this.catalogueAsked) {
			this.catalogueAsked = true;
			this.options.catalogue().then(
				catalogue => {
					this.catalogue = catalogue;
					this.options.onChange();
				},
				() => undefined,
			);
		}
		return this.catalogue;
	}

	// --- lookups ---

	private wantHistory(): void {
		if (this.historyAt !== null && this.now() - this.historyAt < HISTORY_TTL) return;
		// Counted as read from the moment it is asked for, so a slow answer is not asked for again meanwhile.
		this.historyAt = this.now();
		this.historyWanted = true;
		this.next();
	}

	private wantPaths(request: PathRequest): void {
		if (this.pathsMissedAt !== null && this.now() - this.pathsMissedAt < RETRY_DELAY) return;
		if (this.inflight === `${request.key}\0${request.prefix}`) return;
		if (this.pathWanted?.key === request.key && this.pathWanted.prefix === request.prefix) return;
		this.pathWanted = request;
		if (this.delayTimer) clearTimeout(this.delayTimer);
		this.delayTimer = setTimeout(() => {
			this.delayTimer = null;
			this.next();
		}, LOOKUP_DELAY);
	}

	/** Starts the next lookup that is wanted, unless one is running. */
	private next(): void {
		if (this.running || this.off) return;
		if (this.historyWanted) {
			this.historyWanted = false;
			this.run(historyLookup(), result => {
				this.history = parseHistory(result.stdout);
			});
		} else if (this.pathWanted && !this.delayTimer) {
			const request = this.pathWanted;
			this.pathWanted = null;
			const lookup = pathsLookup(request.place, request.prefix);
			if (!lookup) return;
			this.inflight = `${request.key}\0${request.prefix}`;
			this.run(lookup, result => {
				const { names, truncated } = parsePaths(result.stdout);
				this.paths.set(request.key, { prefix: request.prefix, at: this.now(), names, truncated: truncated || result.truncated });
			});
		}
	}

	/**
	 * Runs a lookup. A refused channel or command (rejected with code "error"), or a status other than 0 (a login
	 * shell that cannot run the command), turns autocomplete off. A lookup that ran out of time, or a connection that
	 * dropped meanwhile, is only a miss: it is tried again later.
	 */
	private run(lookup: Lookup, use: (result: ExecResult) => void): void {
		this.running = true;
		const generation = this.generation;
		const settled = (outcome: "used" | "missed" | "refused") => {
			this.running = false;
			this.inflight = null;
			if (generation !== this.generation || outcome === "used") return this.next();
			if (outcome === "refused") return this.turnOff();
			// Asked again after RETRY_DELAY, not at once: a slow server is not asked over and over.
			if (lookup.id === "history") this.historyAt = this.now() - HISTORY_TTL + RETRY_DELAY;
			else this.pathsMissedAt = this.now();
			this.next();
		};
		this.options.exec(lookup.id, lookup.stdin).then(
			result => {
				if (generation !== this.generation || result.timedOut) return settled("missed");
				if (result.code !== 0) return settled("refused");
				use(result);
				this.options.onChange();
				settled("used");
			},
			(error: unknown) => settled(isRefusal(error) ? "refused" : "missed"),
		);
	}

	private turnOff(): void {
		this.off = true;
		this.options.onChange();
	}

	/**
	 * Autocomplete was switched off: nothing waiting is looked up, the answer of a lookup already running is thrown
	 * away, and everything read from the server is let go. The next suggest() starts afresh (a refusal is forgotten
	 * too).
	 */
	forget(): void {
		this.generation++;
		if (this.delayTimer) clearTimeout(this.delayTimer);
		this.delayTimer = null;
		this.historyWanted = false;
		this.pathWanted = null;
		this.history = [];
		this.historyAt = null;
		this.pathsMissedAt = null;
		this.local = [];
		this.paths.clear();
		this.off = false;
	}

	/** The tab is closed: nothing more is looked up, and what was read is let go. */
	dispose(): void {
		this.off = true;
		if (this.delayTimer) clearTimeout(this.delayTimer);
		this.history = [];
		this.local = [];
		this.paths.clear();
	}
}

/** Suggestions collected for one line: each resulting line once, at most MAX_SUGGESTIONS. */
class Found {
	readonly list: Suggestion[] = [];
	private readonly seen = new Set<string>();

	constructor(private readonly line: string) {}

	get full(): boolean {
		return this.list.length >= MAX_SUGGESTIONS;
	}

	add(suggestion: Suggestion): void {
		const result = this.line + suggestion.insert;
		if (this.full || suggestion.insert.trim() === "" || this.seen.has(result)) return;
		this.seen.add(result);
		this.list.push(suggestion);
	}
}

/** A lookup the server refused (the channel or the command; code "error"), as opposed to one that was cut short. */
function isRefusal(error: unknown): boolean {
	return typeof error === "object" && error !== null && (error as { code?: unknown }).code === "error";
}
