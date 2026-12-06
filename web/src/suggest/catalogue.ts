/**
 * The built-in catalogue of common commands, their subcommands and options (catalogue.json, made by
 * web/scripts/catalogue.mjs, mostly from Fig's MIT-licensed completion specs: data only, no code of theirs). It is
 * loaded the first time autocomplete needs it, as a file of its own.
 */

export interface CatalogueOption {
	n: string[];
	d?: string;
	/** Applies to the subcommands too. */
	p?: 1;
}

export interface CatalogueNode {
	n: string[];
	d?: string;
	/** Takes file or folder names. */
	f?: 1;
	o?: CatalogueOption[];
	s?: CatalogueNode[];
}

export interface Catalogue {
	byName: ReadonlyMap<string, CatalogueNode>;
	/** Every command name, sorted. */
	names: readonly string[];
}

export type CatalogueKind = "command" | "subcommand" | "option";

export interface CatalogueHit {
	/** The whole word the partial one completes to. */
	word: string;
	kind: CatalogueKind;
	description?: string;
}

/** Hits of one lookup, at most. */
const MAX_HITS = 8;

/**
 * Code-unit order, as a plain `sort()` gives: which commands (and in what order) a prefix offers depends on it, so a
 * locale's order, which can differ by browser and language, is not used.
 */
function byCodeUnit(a: string, b: string): number {
	if (a < b) return -1;
	return a > b ? 1 : 0;
}

export function buildCatalogue(data: { commands: readonly CatalogueNode[] }): Catalogue {
	const byName = new Map<string, CatalogueNode>();
	for (const command of data.commands) for (const name of command.n) byName.set(name, command);
	return { byName, names: [...byName.keys()].sort(byCodeUnit) };
}

let loading: Promise<Catalogue> | null = null;

/** The catalogue, loaded once. */
export function loadCatalogue(): Promise<Catalogue> {
	loading ??= import("./catalogue.json").then(module => buildCatalogue(module.default as { commands: CatalogueNode[] }));
	loading.catch(() => (loading = null));
	return loading;
}

/** Where the complete words lead: the deepest subcommand they name, and the options that apply there. */
interface Position {
	node: CatalogueNode;
	inherited: CatalogueOption[];
}

function walk(command: CatalogueNode, words: readonly string[]): Position {
	let node = command;
	const inherited: CatalogueOption[] = [];
	for (const word of words) {
		if (word.startsWith("-")) continue;
		const sub = node.s?.find(candidate => candidate.n.includes(word));
		if (!sub) continue;
		inherited.push(...(node.o ?? []).filter(option => option.p));
		node = sub;
	}
	return { node, inherited };
}

function optionHits(options: readonly CatalogueOption[], partial: string): CatalogueHit[] {
	const hits: CatalogueHit[] = [];
	for (const option of options) {
		const name = option.n.find(candidate => candidate.startsWith(partial) && candidate !== partial);
		if (name) hits.push({ word: name, kind: "option", description: option.d });
	}
	return hits;
}

function subcommandHits(node: CatalogueNode, partial: string): CatalogueHit[] {
	const hits: CatalogueHit[] = [];
	for (const sub of node.s ?? []) {
		const name = sub.n.find(candidate => candidate.startsWith(partial) && candidate !== partial);
		if (name) hits.push({ word: name, kind: "subcommand", description: sub.d });
	}
	return hits;
}

function commandHits(catalogue: Catalogue, partial: string): CatalogueHit[] {
	const hits: CatalogueHit[] = [];
	for (const name of catalogue.names) {
		if (hits.length >= MAX_HITS) break;
		if (name.startsWith(partial) && name !== partial) hits.push({ word: name, kind: "command", description: catalogue.byName.get(name)?.d });
	}
	return hits;
}

/**
 * What the catalogue offers for the word being typed (`partial`), after the complete `words` of the command, and
 * whether the command there takes file names. Nothing is offered for an empty partial word.
 */
export function catalogueMatches(catalogue: Catalogue, words: readonly string[], partial: string): { hits: CatalogueHit[]; files: boolean } {
	if (words.length === 0) return { hits: partial ? commandHits(catalogue, partial) : [], files: false };
	const command = catalogue.byName.get(words[0]);
	if (!command) return { hits: [], files: false };
	const { node, inherited } = walk(command, words.slice(1));
	const files = node.f === 1;
	if (!partial) return { hits: [], files };
	const hits = partial.startsWith("-") ? optionHits([...(node.o ?? []), ...inherited], partial) : subcommandHits(node, partial);
	return { hits: hits.slice(0, MAX_HITS), files };
}
