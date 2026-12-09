import { ArrowLeft, ArrowRight, ArrowUp, Copy, Download, Eye, EyeOff, FolderOpen, FolderPlus, FolderUp, PanelLeft, Pencil, RefreshCw, ShieldCheck, SquareTerminal, Trash2, Upload } from "lucide-react";
import { lazy, Suspense, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { formatBytes } from "../../lib/format";
import { useDismiss, useOwnEvent } from "../../lib/hooks";
import { droppedFiles, MAX_DROPPED_FILES, pickedFolderFiles } from "../../lib/dropped";
import { breadcrumbs, joinPath, planUpload, type UploadEntry } from "../../lib/paths";
import { orStale } from "../../lib/staleBuild";
import { useStore } from "../../lib/store";
import { filesFor, NameTakenError, type FilesController, type FilesState } from "../../sftp/files";
import { isFolder, sortEntries } from "../../sftp/listing";
import { enqueueDownload, enqueueUpload } from "../../sftp/transfers";
import type { FileEntry } from "../../ssh/api";
import { errorLine, PageSSHError } from "../../ssh/errors";
import type { FilesSession } from "../../ssh/filesSession";
import { confirm, copyText, modalOpen, openTerminalAt, prompt, toast } from "../../ui";
import "../../styles/files.css";
import { FileList, type FileListProps } from "./FileList";
import { NothingLoaded } from "../StaleBuildNotice";
import { PermissionsDialog } from "./PermissionsDialog";
import { Places } from "./Places";
import { TransfersTray } from "./TransfersTray";

const Viewer = lazy(orStale(() => import("./Viewer"), NothingLoaded));

interface MenuState {
	x: number;
	y: number;
	entry: FileEntry | null;
}

/** What to ask before an upload replaces what is in the way: files of the same name, folders it would merge into. */
function replaceQuestion(clashes: readonly string[], folders: readonly string[], directory: string): { title: string; body: string } {
	const one = clashes.length === 1;
	const title = one ? `Replace “${clashes[0]}”?` : `Replace ${clashes.length} items?`;
	if (clashes.every(name => folders.includes(name))) {
		const what = one ? "A folder with this name already exists" : "Folders with these names already exist";
		return { title, body: `${what} in ${directory}. Files inside with the same names are replaced; everything else is kept.` };
	}
	const what = one ? "A file with this name already exists" : "Items with these names already exist";
	return { title, body: `${what} in ${directory}. Uploading replaces ${one ? "it" : "them"}.` };
}

/** What deleting `entries` from `host` does, for the question asked first. */
function deleteQuestion(entries: readonly FileEntry[], host: string): { title: string; body: string } {
	const one = entries.length === 1;
	const what = one ? `“${entries[0].name}”` : `${entries.length} items`;
	const folders = entries.filter(entry => entry.kind === "directory").length;
	const folderNote = folders === 1 ? " The folder is deleted with everything inside." : " Folders are deleted with everything inside.";
	return { title: `Delete ${what}?`, body: `This permanently deletes ${one ? "it" : "them"} from ${host}.${folders ? folderNote : ""}` };
}

/** Files dragged over the panel: whether a drop is pending, and the handlers that follow the drag and take the drop. */
function useFileDrop(busy: boolean, upload: (entries: UploadEntry<File>[]) => Promise<unknown>) {
	const [dropping, setDropping] = useState(false);
	const dragDepth = useRef(0);
	const hasFiles = (event: React.DragEvent) => event.dataTransfer.types.includes("Files");
	const handlers = {
		onDragEnter(event: React.DragEvent) {
			if (!hasFiles(event)) return;
			event.preventDefault();
			dragDepth.current++;
			setDropping(true);
		},
		onDragOver(event: React.DragEvent) {
			if (!hasFiles(event)) return;
			event.preventDefault();
			event.dataTransfer.dropEffect = busy ? "none" : "copy";
		},
		onDragLeave(event: React.DragEvent) {
			if (!hasFiles(event)) return;
			if (--dragDepth.current <= 0) {
				dragDepth.current = 0;
				setDropping(false);
			}
		},
		onDrop(event: React.DragEvent) {
			if (!hasFiles(event)) return;
			event.preventDefault();
			dragDepth.current = 0;
			setDropping(false);
			void droppedFiles(event.dataTransfer).then(upload, () => toast("The dropped items could not be read.", "error"));
		},
	};
	return { dropping, handlers };
}

/** The file browser of a Files tab: SFTP on the tab's own connection. `active`: the tab is the one in front. */
export default function FilesPanel({ session, active }: Readonly<{ session: FilesSession; active: boolean }>) {
	const controller = filesFor(session);
	const state = useStore(controller.store);
	const connected = useStore(session.store, s => s.status === "connected");
	const listed = state.path !== "";
	const [menu, setMenu] = useState<MenuState | null>(null);
	const [permissions, setPermissions] = useState<FileEntry | null>(null);
	const fileInput = useRef<HTMLInputElement>(null);
	const folderInput = useRef<HTMLInputElement>(null);
	const [placesOpen, setPlacesOpen] = useState(false);
	const placesButton = useRef<HTMLButtonElement>(null);

	// List on first open, and again whenever the connection comes back (a reconnect is a new SFTP client).
	useEffect(() => {
		if (connected) void controller.start();
	}, [connected, controller]);

	// The tab coming to the front, and its first listing, hand the keyboard to the file list: arrows, typing a name
	// and Enter work at once. Not while something modal is open, and not when the focus is already in the browser.
	useEffect(() => {
		if (!active || !listed || modalOpen()) return;
		const pane = document.getElementById(`pane-${session.id}`);
		if (!pane?.contains(document.activeElement)) session.focus();
	}, [active, listed, session]);

	const rows = useMemo(() => sortEntries(state.entries, state.sort, state.showHidden), [state.entries, state.sort, state.showHidden]);
	// In the order shown, so that "download these" and "delete these" work top to bottom.
	const selected = useMemo(() => rows.filter(entry => state.selection.has(entry.path)), [rows, state.selection]);
	const busy = !connected || !state.path;

	const go = (action: Promise<void>) => action.catch((error: unknown) => toast(errorLine(error), "error"));

	/** Uploads files into the folder shown; entries with a path ("site/css/a.css") recreate their folders first. */
	const upload = async (entries: UploadEntry<File>[]) => {
		if (entries.length === 0 || busy) return;
		if (entries.length > MAX_DROPPED_FILES) return toast(`That is more than ${MAX_DROPPED_FILES.toLocaleString()} files. Upload an archive instead and unpack it on the server.`, "error");
		const directory = state.path;
		const { folders, files } = planUpload(entries);
		// What is in the way: files named like an uploaded file, and folders an uploaded folder would merge into.
		const existing = new Set(state.entries.map(entry => entry.name));
		const top = new Set(files.map(entry => entry.relativePath.split("/")[0]));
		const clashes = [...top].filter(name => existing.has(name));
		if (clashes.length > 0 && !(await confirm({ ...replaceQuestion(clashes, folders, directory), confirmLabel: "Replace", danger: true }))) return;
		const refresh = () => {
			if (controller.state.path === directory) void controller.refresh();
		};
		try {
			await controller.ensureFolders(directory, folders);
		} catch (error) {
			return toast(`Couldn't create the folders: ${errorLine(error)}`, "error");
		}
		if (folders.length > 0) refresh();
		for (const entry of files) enqueueUpload(session, entry.file, joinPath(directory, entry.relativePath), refresh);
	};
	const drop = useFileDrop(busy, upload);

	/** Files go to the browser's downloads one after the other (the queue sees to that). */
	const download = (entries: readonly FileEntry[]) => {
		const files = entries.filter(entry => !isFolder(entry));
		if (files.length < entries.length) toast(files.length ? "Folders were left out: only files can be downloaded." : "Folders can't be downloaded. Open one and select the files inside.");
		for (const entry of files) enqueueDownload(session, entry.path, entry.name, entry.size);
	};

	/** A new terminal tab on this host whose shell starts in `path`; a path that cannot be typed safely is refused. */
	const openTerminalHere = (path: string) => openTerminalAt(session, path);

	const newFolder = () =>
		void prompt({ title: "New folder", label: `Name of the folder in ${state.path}`, initial: "", confirmLabel: "Create", submit: name => controller.mkdir(name).catch(rethrowAsText) });

	const rename = async (entry: FileEntry | undefined = selected[0]) => {
		if (!entry) return;
		// A taken name closes the prompt and asks before replacing: SFTP itself never overwrites on rename.
		let taken: { name: string; existing: FileEntry } | null = null;
		const renamed = await prompt({
			title: `Rename “${entry.name}”`,
			label: "New name",
			initial: entry.name,
			confirmLabel: "Rename",
			selectStem: entry.kind === "file",
			submit: name =>
				controller.rename(entry, name).catch((error: unknown) => {
					if (!(error instanceof NameTakenError)) rethrowAsText(error);
					taken = { name, existing: error.existing };
				}),
		});
		const clash = taken as { name: string; existing: FileEntry } | null;
		if (!renamed || !clash) return;
		const yes = await confirm({
			title: `Replace “${clash.name}”?`,
			body: `A file named “${clash.name}” already exists in ${state.path}. Renaming “${entry.name}” to it deletes that file.`,
			confirmLabel: "Replace",
			danger: true,
		});
		if (yes) await controller.rename(entry, clash.name, true).catch((error: unknown) => toast(errorLine(error), "error"));
	};

	const remove = async (entries: readonly FileEntry[] = selected) => {
		if (entries.length === 0) return;
		const yes = await confirm({ ...deleteQuestion(entries, session.target.name), confirmLabel: "Delete", danger: true });
		if (!yes) return;
		try {
			const failed = await controller.remove(entries);
			if (failed.length === 1) toast(`Couldn't delete ${failed[0].entry.name}: ${failed[0].error}`, "error");
			else if (failed.length > 1) toast(`${failed.length} items couldn't be deleted: ${failed[0].error}`, "error");
		} catch (error) {
			toast(errorLine(error), "error");
		}
	};

	const openMenu = (event: React.MouseEvent, entry: FileEntry | null) => {
		event.preventDefault();
		setMenu({ x: event.clientX, y: event.clientY, entry });
	};

	return (
		<section className="files" aria-label={`Files on ${session.target.name}`} {...drop.handlers}>
			<div className="files-nav">
				{/* Only where the panel is too narrow for the places to stand beside the list (files.css). */}
				<button ref={placesButton} className="icon-btn places-toggle" aria-expanded={placesOpen} aria-controls={`places-${session.id}`} onClick={() => setPlacesOpen(open => !open)} title="Places" aria-label="Places">
					<PanelLeft size={15} />
				</button>
				<button className="icon-btn" disabled={busy || state.back.length === 0} onClick={() => void controller.goBack()} title="Back" aria-label="Back">
					<ArrowLeft size={15} />
				</button>
				<button className="icon-btn" disabled={busy || state.forward.length === 0} onClick={() => void controller.goForward()} title="Forward" aria-label="Forward">
					<ArrowRight size={15} />
				</button>
				<button className="icon-btn" disabled={busy || state.path === "/"} onClick={() => void controller.goUp()} title="Up one folder" aria-label="Up one folder">
					<ArrowUp size={15} />
				</button>
				<PathBar key={state.path} controller={controller} state={state} disabled={busy} />
				<button className="icon-btn" disabled={!connected} onClick={() => void controller.reload()} title="Refresh" aria-label="Refresh">
					<RefreshCw size={14} className={state.status === "loading" ? "spin" : undefined} />
				</button>
			</div>

			<div className="files-actions">
				<button className="btn small" disabled={busy} onClick={() => fileInput.current?.click()}>
					<Upload size={13} /> Upload
				</button>
				<button className="icon-btn" disabled={busy} onClick={() => folderInput.current?.click()} title="Upload a folder" aria-label="Upload a folder">
					<FolderUp size={14} />
				</button>
				<button className="btn small" disabled={busy} onClick={newFolder}>
					<FolderPlus size={13} /> New folder
				</button>
				<span className="files-actions-sep" />
				<button className="icon-btn" disabled={busy || selected.length === 0} onClick={() => download(selected)} title="Download" aria-label="Download selected">
					<Download size={14} />
				</button>
				<button className="icon-btn" disabled={busy || selected.length !== 1} onClick={() => void rename()} title="Rename (F2)" aria-label="Rename">
					<Pencil size={14} />
				</button>
				<button className="icon-btn" disabled={busy || selected.length === 0} onClick={() => void remove()} title="Delete (Del)" aria-label="Delete selected">
					<Trash2 size={14} />
				</button>
				<span className="grow" />
				<button className="icon-btn" aria-pressed={state.showHidden} onClick={() => controller.toggleHidden()} title={state.showHidden ? "Hide hidden files" : "Show hidden files"} aria-label="Show hidden files">
					{state.showHidden ? <Eye size={14} /> : <EyeOff size={14} />}
				</button>
				<button className="btn small files-terminal" disabled={!state.path} onClick={() => openTerminalHere(state.path)} title="Open a terminal tab on this host, in this folder" aria-label="Open terminal here">
					<SquareTerminal size={13} /> <span>Open terminal here</span>
				</button>
				<input ref={fileInput} type="file" multiple hidden onChange={event => void upload([...(event.target.files ?? [])].map(file => ({ file, relativePath: file.name }))).then(() => (event.target.value = ""))} />
				<input
					ref={node => {
						folderInput.current = node;
						// Not a React prop: the attribute turns the picker into a folder picker.
						node?.setAttribute("webkitdirectory", "");
					}}
					type="file"
					multiple
					hidden
					onChange={event => void upload(pickedFolderFiles(event.target.files ?? [])).then(() => (event.target.value = ""))}
				/>
			</div>

			<Places controller={controller} state={state} disabled={busy} open={placesOpen} opener={placesButton} onClose={() => setPlacesOpen(false)} />

			<div className="files-main" data-loading={state.status === "loading" || undefined}>
				<div className="files-progress" aria-hidden="true" />
				<Listing controller={controller} state={state} rows={rows} onDelete={() => void remove()} onRename={() => void rename()} onContextMenu={openMenu} />
				{!connected && (
					<output className="files-message overlay-message veil">
						<strong>Not connected</strong>
						<span>The files are back as soon as the connection is.</span>
					</output>
				)}
				{drop.dropping && (
					<div className="files-drop" data-disabled={busy || undefined}>
						<Upload size={20} />
						<strong>{busy ? "Not connected" : "Drop to upload"}</strong>
						{!busy && <span className="mono truncate">{state.path}</span>}
					</div>
				)}
			</div>

			<footer className="files-foot">
				<Summary path={state.path} selected={selected} shown={rows.length} hidden={state.entries.length - rows.length} />
			</footer>

			<TransfersTray />

			{menu && (
				<ContextMenu
					menu={menu}
					selected={selected}
					onClose={() => setMenu(null)}
					actions={{
						open: entry => void go(controller.open(entry)),
						download,
						rename: entry => void rename(entry),
						permissions: setPermissions,
						terminal: openTerminalHere,
						remove: entries => void remove(entries),
						copyPath: path => void copyText(path, "Path copied"),
						upload: () => fileInput.current?.click(),
						newFolder,
						refresh: () => void controller.reload(),
					}}
					currentPath={state.path}
				/>
			)}

			{permissions && <PermissionsDialog key={permissions.path} controller={controller} entry={permissions} onClose={() => setPermissions(null)} />}

			{state.viewing && (
				<Suspense fallback={null}>
					<Viewer key={state.viewing.path} session={session} controller={controller} entry={state.viewing} />
				</Suspense>
			)}
		</section>
	);
}

/** The widths of the lines drawn while the first listing loads. */
const SKELETON_WIDTHS = [62, 44, 70, 52, 38, 58, 47];

/** The middle of the panel: the file list, or what stands in for it while there is none. */
function Listing({ controller, state, rows, onContextMenu, onDelete, onRename }: Readonly<FileListProps>) {
	if (!state.path) {
		if (state.status === "error") {
			return (
				<div className="files-message" role="alert">
					<strong>Couldn't open files</strong>
					<span>{state.error}</span>
					<button className="btn small" onClick={() => void controller.start()}>
						Try again
					</button>
				</div>
			);
		}
		return (
			<div className="files-skeleton" aria-hidden="true">
				{SKELETON_WIDTHS.map(width => (
					<span key={width} style={{ width: `${width}%` }} />
				))}
			</div>
		);
	}
	return (
		<>
			<FileList controller={controller} state={state} rows={rows} onDelete={onDelete} onRename={onRename} onContextMenu={onContextMenu} />
			{state.status === "error" && (
				<div className="files-message overlay-message" role="alert">
					<strong>Couldn't list this folder</strong>
					<span>{state.error}</span>
					<button className="btn small" onClick={() => void controller.refresh()}>
						Try again
					</button>
				</div>
			)}
			{state.status === "ready" && rows.length === 0 && (
				<div className="files-message overlay-message">
					<FolderOpen size={20} />
					<strong>{state.entries.length ? "Only hidden files here" : "This folder is empty"}</strong>
					<span>{state.entries.length ? "Use the eye button to show them." : "Drop files or folders here to upload them."}</span>
				</div>
			)}
		</>
	);
}

/** The line under the list: the one selected entry, the size of several, or how many there are. */
function Summary({ path, selected, shown, hidden }: Readonly<{ path: string; selected: readonly FileEntry[]; shown: number; hidden: number }>) {
	if (!path) return <span>&nbsp;</span>;
	if (selected.length === 1) {
		const [entry] = selected;
		return (
			<span className="truncate" title="Owner and group as numbers: the server does not send names">
				{entry.name}
				{isFolder(entry) ? "" : ` · ${formatBytes(entry.size)}`} · {entry.modeText} · uid {entry.uid} · gid {entry.gid}
			</span>
		);
	}
	if (selected.length > 1) {
		const files = selected.filter(entry => !isFolder(entry));
		return (
			<span>
				{selected.length} selected{files.length ? ` · ${formatBytes(files.reduce((sum, entry) => sum + entry.size, 0))}` : ""}
			</span>
		);
	}
	return (
		<span>
			{shown.toLocaleString()} {shown === 1 ? "item" : "items"}
			{hidden > 0 ? ` · ${hidden} hidden` : ""}
		</span>
	);
}

/** Prompt dialogs show the thrown message; give SFTP errors their plain sentence. */
function rethrowAsText(error: unknown): never {
	// The page's own SSH errors carry a code for the page, not words for a person: they get their sentence too.
	throw error instanceof Error && !(error instanceof PageSSHError) ? error : new Error(errorLine(error));
}

/** Breadcrumbs that turn into an editable path field. */
function PathBar({ controller, state, disabled }: Readonly<{ controller: FilesController; state: FilesState; disabled: boolean }>) {
	const [editing, setEditing] = useState(false);
	const [invalid, setInvalid] = useState(false);
	if (editing) return <PathField controller={controller} path={state.path} invalid={invalid} setInvalid={setInvalid} onDone={() => setEditing(false)} />;
	return <Crumbs controller={controller} path={state.path} disabled={disabled} onEdit={() => setEditing(true)} />;
}

function PathField({ controller, path, invalid, setInvalid, onDone }: Readonly<{ controller: FilesController; path: string; invalid: boolean; setInvalid(invalid: boolean): void; onDone(): void }>) {
	const [value, setValue] = useState(path);
	return (
		<form
			className="pathbar"
			onSubmit={event => {
				event.preventDefault();
				controller.navigateInput(value).then(onDone, (error: unknown) => {
					setInvalid(true);
					toast(errorLine(error), "error");
				});
			}}
		>
			<input
				className="input mono"
				aria-label="Path"
				value={value}
				autoFocus // NOSONAR: the path field the person just asked to edit
				spellCheck={false}
				autoComplete="off"
				aria-invalid={invalid || undefined}
				onFocus={event => event.target.select()}
				onChange={event => {
					setValue(event.target.value);
					setInvalid(false);
				}}
				onBlur={onDone}
				onKeyDown={event => {
					if (event.key === "Escape") {
						event.stopPropagation();
						onDone();
					}
				}}
			/>
		</form>
	);
}

function Crumbs({ controller, path, disabled, onEdit }: Readonly<{ controller: FilesController; path: string; disabled: boolean; onEdit(): void }>) {
	const bar = useRef<HTMLDivElement>(null);
	const crumbs = useRef<HTMLElement>(null);
	const parts = breadcrumbs(path || "/");

	// Long paths keep their end in view.
	useLayoutEffect(() => {
		if (crumbs.current) crumbs.current.scrollLeft = crumbs.current.scrollWidth;
	}, [path]);

	// A click on the bar beside the crumbs edits the path, as the pencil button does.
	useOwnEvent(bar, "click", () => {
		if (!disabled) onEdit();
	});

	return (
		<div ref={bar} className="pathbar" data-disabled={disabled || undefined}>
			<nav className="crumbs" ref={crumbs} aria-label="Path">
				{parts.map((crumb, index) => (
					<span key={crumb.path} className="crumb">
						{index > 1 && <span className="crumb-sep">/</span>}
						<button disabled={disabled} aria-current={index === parts.length - 1 ? "page" : undefined} onClick={() => void controller.navigate(crumb.path).catch((error: unknown) => toast(errorLine(error), "error"))}>
							{crumb.label}
						</button>
					</span>
				))}
			</nav>
			<button className="icon-btn small path-edit" disabled={disabled} title="Edit path" aria-label="Edit path" onClick={onEdit}>
				<Pencil size={12} />
			</button>
		</div>
	);
}

interface MenuActions {
	open(entry: FileEntry): void;
	download(entries: readonly FileEntry[]): void;
	rename(entry: FileEntry): void;
	permissions(entry: FileEntry): void;
	terminal(path: string): void;
	remove(entries: readonly FileEntry[]): void;
	copyPath(path: string): void;
	upload(): void;
	newFolder(): void;
	refresh(): void;
}

function ContextMenu({ menu, selected, actions, currentPath, onClose }: Readonly<{ menu: MenuState; selected: readonly FileEntry[]; actions: MenuActions; currentPath: string; onClose(): void }>) {
	const ref = useRef<HTMLDivElement>(null);
	const [position, setPosition] = useState<{ left: number; top: number } | null>(null);
	useDismiss(ref, true, onClose);
	useLayoutEffect(() => {
		const box = ref.current!.getBoundingClientRect();
		setPosition({ left: Math.max(8, Math.min(menu.x, window.innerWidth - box.width - 8)), top: Math.max(8, Math.min(menu.y, window.innerHeight - box.height - 8)) });
		ref.current!.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
	}, [menu]);

	const run = (action: () => void) => () => {
		onClose();
		action();
	};
	const onKeyDown = (event: React.KeyboardEvent) => {
		if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
		event.preventDefault();
		const buttons = [...ref.current!.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
		const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
		buttons[(index + (event.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length]?.focus();
	};

	const entry = menu.entry;
	const many = selected.length > 1;
	return (
		<div ref={ref} className="menu" role="menu" tabIndex={-1} style={position ?? { visibility: "hidden" }} onKeyDown={onKeyDown} onContextMenu={event => event.preventDefault()}>
			{entry ? (
				<>
					{!many && (
						<button className="menu-item" role="menuitem" onClick={run(() => actions.open(entry))}>
							{isFolder(entry) ? <FolderOpen size={14} /> : <Eye size={14} />} {isFolder(entry) ? "Open" : "Preview"}
						</button>
					)}
					<button className="menu-item" role="menuitem" disabled={selected.every(isFolder)} onClick={run(() => actions.download(selected))}>
						<Download size={14} /> Download{many ? ` ${selected.length} items` : ""}
					</button>
					{!many && (
						<button className="menu-item" role="menuitem" onClick={run(() => actions.rename(entry))}>
							<Pencil size={14} /> Rename <span className="hint">F2</span>
						</button>
					)}
					{!many && (
						<button className="menu-item" role="menuitem" onClick={run(() => actions.permissions(entry))}>
							<ShieldCheck size={14} /> Permissions…
						</button>
					)}
					{!many && (
						<button className="menu-item" role="menuitem" onClick={run(() => actions.copyPath(entry.path))}>
							<Copy size={14} /> Copy path
						</button>
					)}
					{!many && isFolder(entry) && (
						<button className="menu-item" role="menuitem" onClick={run(() => actions.terminal(entry.path))}>
							<SquareTerminal size={14} /> Open terminal here
						</button>
					)}
					<hr className="menu-sep" />
					<button className="menu-item" role="menuitem" data-tone="danger" onClick={run(() => actions.remove(selected))}>
						<Trash2 size={14} /> Delete{many ? ` ${selected.length} items` : ""} <span className="hint">Del</span>
					</button>
				</>
			) : (
				<>
					<button className="menu-item" role="menuitem" onClick={run(actions.upload)}>
						<Upload size={14} /> Upload files…
					</button>
					<button className="menu-item" role="menuitem" onClick={run(actions.newFolder)}>
						<FolderPlus size={14} /> New folder
					</button>
					<button className="menu-item" role="menuitem" onClick={run(() => actions.copyPath(currentPath))}>
						<Copy size={14} /> Copy folder path
					</button>
					<button className="menu-item" role="menuitem" onClick={run(() => actions.terminal(currentPath))}>
						<SquareTerminal size={14} /> Open terminal here
					</button>
					<hr className="menu-sep" />
					<button className="menu-item" role="menuitem" onClick={run(actions.refresh)}>
						<RefreshCw size={14} /> Refresh
					</button>
				</>
			)}
		</div>
	);
}
