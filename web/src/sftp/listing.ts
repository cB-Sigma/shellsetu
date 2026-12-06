/** Pure helpers for the file list: sorting, filtering, and what kind of preview a file gets. */
import { extension } from "../lib/paths";
import type { FileEntry } from "../ssh/api";

export type SortKey = "name" | "size" | "modified" | "mode";

export interface Sort {
	key: SortKey;
	descending: boolean;
}

export const isFolder = (entry: FileEntry): boolean => entry.kind === "directory" || (entry.kind === "symlink" && entry.linkIsDirectory === true);

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

/** Names in the order a person expects: "a2" before "a10", capitals beside their small letters. */
export const compareNames = (a: string, b: string): number => collator.compare(a, b);

/** Folders first (always), then by the chosen column; names break ties so the order is stable. */
export function sortEntries(entries: readonly FileEntry[], sort: Sort, showHidden: boolean): FileEntry[] {
	const visible = showHidden ? [...entries] : entries.filter(entry => !entry.name.startsWith("."));
	const direction = sort.descending ? -1 : 1;
	return visible.sort((a, b) => {
		const folders = Number(isFolder(b)) - Number(isFolder(a));
		if (folders !== 0) return folders;
		let order = 0;
		if (sort.key === "size") order = a.size - b.size;
		else if (sort.key === "modified") order = a.modified - b.modified;
		else if (sort.key === "mode") order = a.mode - b.mode;
		if (order === 0) order = compareNames(a.name, b.name);
		return order * direction;
	});
}

export const TEXT_PREVIEW_LIMIT = 1024 * 1024;
export const IMAGE_PREVIEW_LIMIT = 10 * 1024 * 1024;

const IMAGE_TYPES: Record<string, string> = {
	png: "image/png",
	jpg: "image/jpeg",
	jpeg: "image/jpeg",
	gif: "image/gif",
	webp: "image/webp",
	svg: "image/svg+xml",
};

const BINARY_EXTENSIONS = new Set([
	"gz", "tgz", "bz2", "xz", "zst", "zip", "tar", "7z", "rar", "jar", "war", "deb", "rpm", "iso", "img", "bin", "exe", "dll", "so", "o", "a",
	"class", "pyc", "wasm", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "mp3", "mp4", "mkv", "mov", "avi", "webm", "wav", "flac", "ogg",
	"ttf", "otf", "woff", "woff2", "ico", "bmp", "tiff", "psd", "db", "sqlite", "dat", "pcap",
]);

export type PreviewKind = { kind: "image"; mime: string } | { kind: "text" } | { kind: "none"; reason: string };

/** Decided from the name and size alone, before anything is read. Unknown extensions are tried as text. */
export function previewKind(entry: Pick<FileEntry, "name" | "size">): PreviewKind {
	const ext = extension(entry.name);
	const mime = IMAGE_TYPES[ext];
	if (mime) {
		return entry.size <= IMAGE_PREVIEW_LIMIT ? { kind: "image", mime } : { kind: "none", reason: "This image is too large to preview." };
	}
	if (BINARY_EXTENSIONS.has(ext) || /^core(\.\d+)?$/.test(entry.name)) return { kind: "none", reason: "This file type can't be previewed." };
	return { kind: "text" };
}

/** Why a text file is shown but cannot be edited in the page: saving would change bytes nobody edited. */
export type ReadOnlyReason = "Not valid UTF-8" | "Too large to edit here" | "Starts with a byte-order mark" | "Windows line endings";

export type OpenedText =
	/** A NUL byte: not text at all, nothing to show. */
	| { kind: "binary" }
	/**
	 * `text` is what to show. With `readOnly` null it is also exactly the file: `encodeText(text)` gives back the
	 * bytes that were read, so an edit changes only what was edited.
	 */
	| { kind: "text"; text: string; readOnly: ReadOnlyReason | null };

/**
 * Decides how the bytes read from a file (all of it, or its beginning when `truncated`) are shown, and whether the
 * editor may write them back. The editor is a textarea that holds a JavaScript string and saves it as UTF-8 with LF
 * line endings, so a file is editable only when that round trip is exact: the whole file was read, every byte of it
 * decodes as UTF-8, it has no byte-order mark (the browser would drop it) and no carriage return (a textarea turns
 * CRLF into LF). Anything else is still shown, read-only, with the reason.
 */
export function openText(data: Uint8Array, truncated: boolean): OpenedText {
	if (data.includes(0)) return { kind: "binary" };
	let text: string;
	let valid = true;
	try {
		// ignoreBOM keeps a leading U+FEFF in the text instead of dropping it. A truncated read may end inside a
		// character; `stream` leaves that incomplete tail out instead of failing on it.
		text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data, { stream: truncated });
	} catch {
		valid = false;
		// For reading only: each byte that is not UTF-8 shows as U+FFFD.
		text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(data);
	}
	let readOnly: ReadOnlyReason | null = null;
	if (!valid) readOnly = "Not valid UTF-8";
	else if (truncated) readOnly = "Too large to edit here";
	else if (text.startsWith("\ufeff")) readOnly = "Starts with a byte-order mark";
	else if (text.includes("\r")) readOnly = "Windows line endings";
	return { kind: "text", text, readOnly };
}

/** The bytes the editor saves: the text as UTF-8, line endings as they are in it (LF: a textarea has no other). */
export function encodeText(text: string): Uint8Array {
	return new TextEncoder().encode(text);
}

/** Range selection in a list: every index between the anchor and the target, inclusive. */
export function rangeBetween(anchor: number, target: number): number[] {
	const [from, to] = anchor <= target ? [anchor, target] : [target, anchor];
	return Array.from({ length: to - from + 1 }, (_, i) => from + i);
}
