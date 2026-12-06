/**
 * Pure helpers for the places beside the file list: Home, "/" and the folders directly under "/". Which of them is
 * marked as the current one is decided here (currentPlace).
 */
import type { FileEntry } from "../ssh/api";
import { compareNames, isFolder } from "./listing";

export interface Place {
	/** Unique in the list: "home", "root", or the folder's path. */
	id: string;
	kind: "home" | "root" | "folder";
	/** What the row says: "Home", "/", or the folder's name. */
	label: string;
	path: string;
	/** A symlink that points at a folder. */
	link: boolean;
	/** A dot-name, shown only with hidden files. */
	hidden: boolean;
}

/** What a listing of "/" gives the places: its folders and its symlinks to folders, by name. */
export function topLevelFolders(entries: readonly FileEntry[]): FileEntry[] {
	return entries.filter(isFolder).sort((a, b) => compareNames(a.name, b.name));
}

/**
 * The places in the order shown: Home (once the home folder is known), "/", then the top-level folders, dot-names
 * only with `showHidden`. A home folder that is "/" itself is one row, Home, not two.
 */
export function listPlaces(home: string, folders: readonly FileEntry[], showHidden: boolean): Place[] {
	const places: Place[] = [];
	if (home) places.push({ id: "home", kind: "home", label: "Home", path: home, link: false, hidden: false });
	if (home !== "/") places.push({ id: "root", kind: "root", label: "/", path: "/", link: false, hidden: false });
	for (const folder of folders) {
		const hidden = folder.name.startsWith(".");
		if (hidden && !showHidden) continue;
		places.push({ id: folder.path, kind: "folder", label: folder.name, path: folder.path, link: folder.kind === "symlink", hidden });
	}
	return places;
}

/** Whether `path` is `folder` or somewhere inside it. */
function contains(folder: string, path: string): boolean {
	return folder === "/" || path === folder || path.startsWith(folder + "/");
}

/**
 * The place that `path` belongs to: of the places that are the folder shown or contain it, the deepest one; when two
 * are equally deep (a home folder that is itself a top-level folder, such as /root), the one listed first, so Home.
 * In /home/ada/site with the home folder /home/ada that is Home; in /home/grace it is "home"; in /var/log it is
 * "var"; in "/" itself, or in a top-level folder that is not listed (a hidden one), it is "/".
 */
export function currentPlace(places: readonly Place[], path: string): Place | null {
	let best: Place | null = null;
	if (!path) return best;
	for (const place of places) {
		if (contains(place.path, path) && (!best || place.path.length > best.path.length)) best = place;
	}
	return best;
}

/** Where an arrow key, Home or End moves the keyboard from row `index` of `count`; null for any other key. */
export function placeKeyTarget(key: string, index: number, count: number): number | null {
	switch (key) {
		case "ArrowDown":
			return Math.min(index + 1, count - 1);
		case "ArrowUp":
			return Math.max(index - 1, 0);
		case "Home":
			return 0;
		case "End":
			return count - 1;
		default:
			return null;
	}
}
