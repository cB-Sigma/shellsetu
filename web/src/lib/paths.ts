/** POSIX path helpers for the file browser (remote paths are always absolute and "/"-separated). */

/** Collapses "//", "." and ".." and removes a trailing slash: "/var//log/../www/" → "/var/www". */
export function normalizePath(path: string): string {
	const parts: string[] = [];
	for (const part of path.split("/")) {
		if (part === "" || part === ".") continue;
		if (part === "..") parts.pop();
		else parts.push(part);
	}
	return "/" + parts.join("/");
}

export function joinPath(directory: string, name: string): string {
	return normalizePath(`${directory}/${name}`);
}

export function parentPath(path: string): string {
	const normal = normalizePath(path);
	const index = normal.lastIndexOf("/");
	return index <= 0 ? "/" : normal.slice(0, index);
}

export function baseName(path: string): string {
	const normal = normalizePath(path);
	return normal === "/" ? "/" : normal.slice(normal.lastIndexOf("/") + 1);
}

/** "notes.tar.gz" → "gz"; dotfiles and names without a dot have none. */
export function extension(name: string): string {
	const index = name.lastIndexOf(".");
	return index <= 0 ? "" : name.slice(index + 1).toLowerCase();
}

export interface Crumb {
	label: string;
	path: string;
}

/** "/var/log" → [{ "/", "/" }, { "var", "/var" }, { "log", "/var/log" }]. */
export function breadcrumbs(path: string): Crumb[] {
	const crumbs: Crumb[] = [{ label: "/", path: "/" }];
	let current = "";
	for (const part of normalizePath(path).split("/")) {
		if (!part) continue;
		current += "/" + part;
		crumbs.push({ label: part, path: current });
	}
	return crumbs;
}

/** What the user typed in the path field → an absolute path ("~" and relative paths resolve against home/current). */
export function resolveInput(input: string, current: string, home: string): string {
	const text = input.trim();
	if (text === "") return current;
	if (text === "~") return home;
	if (text.startsWith("~/")) return normalizePath(`${home}/${text.slice(2)}`);
	if (text.startsWith("/")) return normalizePath(text);
	return normalizePath(`${current}/${text}`);
}

/** A file or folder name the server will accept as a single path element. */
export function isValidName(name: string): boolean {
	return name !== "" && name !== "." && name !== ".." && !name.includes("/") && !name.includes("\0");
}

/** A single quote inside single quotes: close them, an escaped quote, open them again. */
const ESCAPED_QUOTE = String.raw`'\''`;

/** A path as one word for a POSIX shell: wrapped in single quotes, with any single quote inside written as '\''. */
export function shellQuote(text: string): string {
	return /^[A-Za-z0-9_@%+=:,./-]+$/.test(text) ? text : `'${text.replaceAll("'", ESCAPED_QUOTE)}'`;
}

/** One file of an upload: where it goes, relative to the folder being uploaded into ("photos/2024/a.jpg"). */
export interface UploadEntry<T> {
	file: T;
	relativePath: string;
}

/**
 * The folders an upload needs, parents before children, each once: ["photos", "photos/2024"] for
 * "photos/2024/a.jpg". Entries whose path is not a clean relative path (empty parts, "..") are left out of both
 * results, so nothing can be written outside the target folder.
 */
export function planUpload<T>(entries: readonly UploadEntry<T>[]): { folders: string[]; files: UploadEntry<T>[] } {
	const folders = new Set<string>();
	const files: UploadEntry<T>[] = [];
	for (const entry of entries) {
		const parts = entry.relativePath.split("/");
		if (parts.some(part => !isValidName(part))) continue;
		for (let depth = 1; depth < parts.length; depth++) folders.add(parts.slice(0, depth).join("/"));
		files.push(entry);
	}
	return { folders: [...folders].sort((a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b)), files };
}
