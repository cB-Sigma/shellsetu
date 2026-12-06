/**
 * "Open a server from a link": `/?open=<candidates>&kind=terminal|files`, the address another portal (an inventory or
 * access service's server pages) links to. Pure functions; main.tsx acts on the result once the host list has loaded.
 *
 * Everything in the address is untrusted. The candidates only ever SELECT one of the servers the host list already
 * holds for this person: they are compared with the list's names, addresses and IDs and then dropped. No candidate
 * is dialled, typed into a shell, stored, or rendered as markup, and a link can name a server and a kind of tab,
 * nothing else (no user, no path, no command).
 */
import type { Target } from "../api";
import { shownAddress } from "./address";

export const MAX_CANDIDATES = 20;
export const MAX_CANDIDATE_LENGTH = 255;

export interface OpenLink {
	/** What the link asked for, in its order: names, addresses or IDs; trimmed, each one once. */
	candidates: readonly string[];
	kind: "terminal" | "files";
}

/** Ranges of code points, first and last: control characters, and the invisible ones that reorder or hide text. */
const UNPRINTABLE: readonly (readonly [number, number])[] = [
	[0x00, 0x1f],
	[0x7f, 0x9f],
	[0x200b, 0x200f],
	[0x2028, 0x202e],
	[0x2060, 0x2069],
	[0xfeff, 0xfeff],
];

function printable(character: string): boolean {
	const code = character.codePointAt(0) ?? 0;
	return !UNPRINTABLE.some(([first, last]) => code >= first && code <= last);
}

/**
 * A server's name has no unprintable character, so a candidate with one cannot match and is left out; that also
 * keeps them out of the "not found" message.
 */
function usable(candidate: string): boolean {
	return candidate.length > 0 && candidate.length <= MAX_CANDIDATE_LENGTH && Array.from(candidate).every(printable);
}

/**
 * Reads the link out of an address's query; null when it asks for nothing usable. Only `open` and `kind` are read
 * (the first of each); at most MAX_CANDIDATES entries are looked at, and one longer than MAX_CANDIDATE_LENGTH or
 * with unprintable characters is left out. A `kind` other than "files" is a terminal.
 */
export function parseOpenLink(search: string): OpenLink | null {
	const query = new URLSearchParams(search);
	const raw = query.get("open");
	if (!raw) return null;
	// Cut before splitting, so an enormous value is never split into an enormous list.
	const entries = raw.slice(0, MAX_CANDIDATES * (MAX_CANDIDATE_LENGTH + 1) * 2).split(",", MAX_CANDIDATES);
	const seen = new Set<string>();
	const candidates: string[] = [];
	for (const entry of entries) {
		const candidate = entry.trim();
		const key = candidate.toLowerCase();
		if (!usable(candidate) || seen.has(key)) continue;
		seen.add(key);
		candidates.push(candidate);
	}
	if (candidates.length === 0) return null;
	return { candidates, kind: query.get("kind")?.trim().toLowerCase() === "files" ? "files" : "terminal" };
}

/**
 * The first server of the list whose name, address or ID is one of the candidates (letter case and surrounding
 * spaces aside), or null. A server's address is its host and port as the list shows it (lib/address.ts, shownAddress):
 * the host alone on port 22, "host:port" ("[v6]:port") on any other, so a link names a server on another port with
 * its port, and the host alone does not reach it. The answer is always an entry of `targets` itself: nothing of the
 * candidate is kept.
 */
export function matchTarget<T extends Target>(targets: readonly T[], candidates: readonly string[]): T | null {
	const wanted = new Set(candidates.map(candidate => candidate.trim().toLowerCase()).filter(Boolean));
	if (wanted.size === 0) return null;
	const matches = (value: string | undefined) => value !== undefined && wanted.has(value.trim().toLowerCase());
	return targets.find(target => matches(target.name) || matches(shownAddress(target)) || matches(target.id)) ?? null;
}

/** The address without the link's two parameters (everything else stays), as path, query and fragment. */
export function withoutOpenLink(href: string): string {
	const url = new URL(href);
	url.searchParams.delete("open");
	url.searchParams.delete("kind");
	return url.pathname + url.search + url.hash;
}

const SHOWN_LENGTH = 64;
const SHOWN_OTHERS = 3;

function shown(candidate: string): string {
	const characters = Array.from(candidate);
	return characters.length > SHOWN_LENGTH ? `${characters.slice(0, SHOWN_LENGTH).join("")}…` : candidate;
}

/** What to say when no server of the list matches: names what was asked for, shortened to a line or two. */
export function notFoundMessage(link: OpenLink): string {
	const [first = "", ...rest] = link.candidates;
	const others = rest.slice(0, SHOWN_OTHERS).map(shown);
	if (rest.length > SHOWN_OTHERS) others.push(`${rest.length - SHOWN_OTHERS} more`);
	const also = others.length > 0 ? ` (also tried: ${others.join(", ")})` : "";
	const what = link.kind === "files" ? "the files of" : "a terminal on";
	return `This link asked for ${what} “${shown(first)}”${also}, which is not among the servers you can reach from this device. Nothing was opened.`;
}
