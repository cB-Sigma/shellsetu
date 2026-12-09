/** The file browser's state for one Files tab: where it is, what is listed, what is selected. */
import { getFlag, setFlag } from "../lib/prefs";
import { isValidName, joinPath, normalizePath, parentPath, resolveInput } from "../lib/paths";
import { createStore, type Store } from "../lib/store";
import type { FileEntry } from "../ssh/api";
import { errorLine } from "../ssh/errors";
import type { BaseSession } from "../ssh/base";
import { isFolder, type Sort, type SortKey } from "./listing";
import { topLevelFolders } from "./places";

/** The folders directly under "/", for the places beside the list. */
export interface TopLevel {
	/** "error": "/" could not be listed (no permission, say); the places are then Home and "/" alone. */
	status: "idle" | "loading" | "ready" | "error";
	/** Folders and symlinks to folders, by name; what was last listed stays while it is listed again. */
	folders: readonly FileEntry[];
}

export interface FilesState {
	/** The directory shown (absolute); empty until the first listing. */
	path: string;
	home: string;
	entries: readonly FileEntry[];
	status: "idle" | "loading" | "ready" | "error";
	error?: string;
	/** Selected paths. */
	selection: ReadonlySet<string>;
	/** The row keyboard navigation is on, and where a shift-range starts. */
	cursor: string | null;
	anchor: string | null;
	sort: Sort;
	showHidden: boolean;
	back: readonly string[];
	forward: readonly string[];
	/** The file open in the viewer. */
	viewing: FileEntry | null;
	topLevel: TopLevel;
}

/** Thrown by rename when the new name is taken; the panel asks before replacing. */
export class NameTakenError extends Error {
	constructor(readonly existing: FileEntry) {
		super(`“${existing.name}” already exists here.`);
	}
}

const NONE: ReadonlySet<string> = new Set();

export class FilesController {
	readonly store: Store<FilesState>;
	private request = 0;
	private topLevelRequest = 0;

	constructor(readonly session: BaseSession) {
		this.store = createStore<FilesState>({
			path: "",
			home: "",
			entries: [],
			status: "idle",
			selection: NONE,
			cursor: null,
			anchor: null,
			sort: { key: "name", descending: false },
			showHidden: getFlag("files.showHidden", false),
			back: [],
			forward: [],
			viewing: null,
			topLevel: { status: "idle", folders: [] },
		});
	}

	get state(): FilesState {
		return this.store.get();
	}

	/** First open, or after a reconnect: (re)list where we were, starting at the home directory. */
	async start(): Promise<void> {
		this.refreshTopLevel();
		if (this.state.path) {
			await this.load(this.state.path).catch(() => false);
			return;
		}
		const id = ++this.request;
		this.store.patch({ status: "loading", error: undefined });
		try {
			const sftp = await this.session.sftp();
			const home = await sftp.home();
			if (id !== this.request) return;
			this.store.patch({ home });
			await this.load(home);
		} catch (error) {
			if (id === this.request) this.store.patch({ status: "error", error: errorLine(error) });
		}
	}

	private async load(path: string, history?: Pick<FilesState, "back" | "forward">): Promise<boolean> {
		const id = ++this.request;
		this.store.patch({ status: "loading", error: undefined });
		try {
			const sftp = await this.session.sftp();
			const entries = await sftp.list(path);
			if (id !== this.request) return false;
			const moved = path !== this.state.path;
			const present = new Set(entries.map(entry => entry.path));
			this.store.patch({
				path,
				entries,
				status: "ready",
				...history,
				...(moved
					? { selection: NONE, cursor: null, anchor: null }
					: { selection: new Set([...this.state.selection].filter(p => present.has(p))), cursor: this.state.cursor && present.has(this.state.cursor) ? this.state.cursor : null }),
			});
			return true;
		} catch (error) {
			if (id !== this.request) return false;
			// A failed move keeps the current listing on screen; only a failed first load or refresh replaces it.
			if (this.state.path && path !== this.state.path) {
				this.store.patch({ status: "ready" });
				throw error;
			}
			this.store.patch({ status: "error", error: errorLine(error) });
			return false;
		}
	}

	/** Lists the folder shown again. */
	refresh(): Promise<boolean> {
		return this.state.path ? this.load(this.state.path).catch(() => false) : this.start().then(() => true);
	}

	/** The Refresh action: the folder shown, and the places beside it. */
	reload(): Promise<boolean> {
		this.refreshTopLevel();
		return this.refresh();
	}

	/**
	 * Lists "/" for the places, beside whatever else is going on: nothing waits for it and its failure is not an
	 * error to anyone (the places are then Home and "/"). When "/" is the folder shown its own listing serves (load).
	 */
	private refreshTopLevel(): void {
		if (this.state.path !== "/") void this.loadTopLevel();
	}

	private async loadTopLevel(): Promise<void> {
		const id = ++this.topLevelRequest;
		this.store.patch({ topLevel: { ...this.state.topLevel, status: "loading" } });
		try {
			const sftp = await this.session.sftp();
			const entries = await sftp.list("/");
			if (id === this.topLevelRequest) this.setTopLevel(entries);
		} catch {
			if (id === this.topLevelRequest) this.store.patch({ topLevel: { ...this.state.topLevel, status: "error" } });
		}
	}

	/** A listing of "/" just arrived; one still on its way is older and is dropped. */
	private setTopLevel(entries: readonly FileEntry[]): void {
		this.topLevelRequest++;
		this.store.patch({ topLevel: { status: "ready", folders: topLevelFolders(entries) } });
	}

	/** Goes to a directory; rejects (leaving the listing as is) when it cannot be listed. */
	async navigate(path: string): Promise<void> {
		const target = normalizePath(path);
		const { path: current, back } = this.state;
		if (target === current) {
			await this.refresh();
			return;
		}
		await this.load(target, { back: current ? [...back, current] : back, forward: [] });
	}

	/** What the user typed in the path field: "~", relative or absolute; symlinks are resolved by the server. */
	async navigateInput(input: string): Promise<void> {
		const typed = resolveInput(input, this.state.path || "/", this.state.home || "/");
		const sftp = await this.session.sftp();
		await this.navigate(await sftp.realpath(typed).catch(() => typed));
	}

	async goBack(): Promise<void> {
		const { back, forward, path } = this.state;
		const target = back.at(-1);
		if (target === undefined) return;
		await this.load(target, { back: back.slice(0, -1), forward: [path, ...forward] }).catch(() => undefined);
	}

	async goForward(): Promise<void> {
		const { back, forward, path } = this.state;
		const target = forward[0];
		if (target === undefined) return;
		await this.load(target, { back: [...back, path], forward: forward.slice(1) }).catch(() => undefined);
	}

	async goUp(): Promise<void> {
		const { path } = this.state;
		if (!path || path === "/") return;
		await this.navigate(parentPath(path)).catch(() => undefined);
		// Leave the cursor on the folder we came out of.
		if (this.state.entries.some(entry => entry.path === path)) this.select([path], path, path);
	}

	/** Enter a folder (following a symlink to one) or open a file in the viewer. */
	async open(entry: FileEntry): Promise<void> {
		if (isFolder(entry)) return this.navigate(entry.path);
		this.store.patch({ viewing: entry });
	}

	closeViewer(): void {
		this.store.patch({ viewing: null });
	}

	select(paths: Iterable<string>, cursor: string | null, anchor: string | null = cursor): void {
		this.store.patch({ selection: new Set(paths), cursor, anchor });
	}

	clearSelection(): void {
		if (this.state.selection.size || this.state.cursor) this.store.patch({ selection: NONE, cursor: null, anchor: null });
	}

	setSort(key: SortKey): void {
		const { sort } = this.state;
		this.store.patch({ sort: { key, descending: sort.key === key ? !sort.descending : key === "modified" || key === "size" } });
	}

	toggleHidden(): void {
		const showHidden = !this.state.showHidden;
		setFlag("files.showHidden", showHidden);
		this.store.patch({ showHidden });
	}

	selectedEntries(): FileEntry[] {
		const { entries, selection } = this.state;
		return entries.filter(entry => selection.has(entry.path));
	}

	async mkdir(name: string): Promise<void> {
		if (!isValidName(name)) throw new Error("That is not a valid folder name.");
		const path = joinPath(this.state.path, name);
		const sftp = await this.session.sftp();
		await sftp.mkdir(path);
		await this.refresh();
		this.select([path], path);
	}

	/**
	 * Renames within the folder. SFTP's rename refuses an existing destination, so a taken name throws NameTakenError
	 * unless `replace` is set, in which case the file in the way is deleted first (a folder in the way is never
	 * replaced).
	 */
	async rename(entry: FileEntry, name: string, replace = false): Promise<void> {
		if (!isValidName(name)) throw new Error("That is not a valid name.");
		if (name === entry.name) return;
		const path = joinPath(parentPath(entry.path), name);
		const sftp = await this.session.sftp();
		// Ask the server, not the listing on screen: the folder may have changed since it was listed.
		const existing = await sftp.stat(path).catch(() => null);
		if (existing) {
			if (existing.kind === "directory") throw new Error(`A folder named “${name}” already exists here.`);
			if (!replace) throw new NameTakenError(existing);
			await sftp.remove(path);
		}
		await sftp.rename(entry.path, path);
		await this.refresh();
		this.select([path], path);
	}

	async chmod(entry: FileEntry, mode: number): Promise<void> {
		const sftp = await this.session.sftp();
		await sftp.chmod(entry.path, mode);
		await this.refresh();
	}

	/**
	 * Creates folders (paths relative to `base`, parents first) for a folder upload. One that already exists is fine;
	 * a file in the way is an error.
	 */
	async ensureFolders(base: string, folders: readonly string[]): Promise<void> {
		const sftp = await this.session.sftp();
		for (const folder of folders) {
			const path = joinPath(base, folder);
			try {
				await sftp.mkdir(path); // NOSONAR: folders are made parent first, so in order
			} catch (error) {
				const existing = await sftp.stat(path).catch(() => null); // NOSONAR: folders are made parent first, so in order
				if (existing?.kind !== "directory" && !(existing?.kind === "symlink" && existing.linkIsDirectory)) throw error;
			}
		}
	}

	/** Deletes entries one by one; returns what could not be deleted. */
	async remove(entries: readonly FileEntry[]): Promise<{ entry: FileEntry; error: string }[]> {
		const sftp = await this.session.sftp();
		const failed: { entry: FileEntry; error: string }[] = [];
		for (const entry of entries) {
			try {
				// A symlink is removed itself, never what it points at.
				await sftp.remove(entry.path, entry.kind === "directory"); // NOSONAR: removed in order over the one SFTP channel, failures listed as they come
			} catch (error) {
				failed.push({ entry, error: errorLine(error) });
			}
		}
		await this.refresh();
		return failed;
	}
}

const controllers = new WeakMap<BaseSession, FilesController>();

/** The files state of a session, created the first time its file browser is shown. */
export function filesFor(session: BaseSession): FilesController {
	let controller = controllers.get(session);
	if (!controller) {
		controller = new FilesController(session);
		controllers.set(session, controller);
	}
	return controller;
}
