import { ArrowDown, ArrowUp, File, FileArchive, FileCode, FileImage, FileText, Folder, FolderSymlink, Link2 } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { formatBytes, formatModified } from "../../lib/format";
import { extension } from "../../lib/paths";
import type { FilesController, FilesState } from "../../sftp/files";
import { isFolder, rangeBetween, type SortKey } from "../../sftp/listing";
import type { FileEntry } from "../../ssh/api";
import { Listbox, ListboxOption } from "../aria";

export const ROW_HEIGHT = 28;
const OVERSCAN = 10;

const COLUMNS: { key: SortKey; label: string; className: string }[] = [
	{ key: "name", label: "Name", className: "col-name" },
	{ key: "size", label: "Size", className: "col-size" },
	{ key: "modified", label: "Modified", className: "col-modified" },
	{ key: "mode", label: "Permissions", className: "col-mode" },
];

const CODE = new Set(["sh", "bash", "py", "js", "ts", "go", "rs", "c", "h", "rb", "php", "java", "json", "yaml", "yml", "toml", "conf", "ini", "xml", "html", "css", "sql"]);
const ARCHIVE = new Set(["gz", "tgz", "zip", "tar", "bz2", "xz", "zst", "7z", "rar", "deb", "rpm"]);
const IMAGE = new Set(["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico"]);

function EntryIcon({ entry }: Readonly<{ entry: FileEntry }>) {
	if (entry.kind === "symlink") return entry.linkIsDirectory ? <FolderSymlink size={15} className="icon-folder" /> : <Link2 size={15} />;
	if (entry.kind === "directory") return <Folder size={15} className="icon-folder" />;
	const ext = extension(entry.name);
	if (IMAGE.has(ext)) return <FileImage size={15} />;
	if (ARCHIVE.has(ext)) return <FileArchive size={15} />;
	if (CODE.has(ext)) return <FileCode size={15} />;
	if (ext === "md" || ext === "txt" || ext === "log") return <FileText size={15} />;
	return <File size={15} />;
}

/** Where a navigation key takes the cursor from row `cursor` (-1: nowhere yet); null for any other key. */
function cursorTarget(key: string, cursor: number, page: number, count: number): number | null {
	switch (key) {
		case "ArrowDown":
			return cursor + 1;
		case "ArrowUp":
			return cursor < 0 ? 0 : cursor - 1;
		case "PageDown":
			return cursor + page;
		case "PageUp":
			return cursor - page;
		case "Home":
			return 0;
		case "End":
			return count - 1;
		default:
			return null;
	}
}

export interface FileListProps {
	controller: FilesController;
	state: FilesState;
	rows: readonly FileEntry[];
	onContextMenu(event: React.MouseEvent, entry: FileEntry | null): void;
	onDelete(): void;
	onRename(): void;
}

/** The directory listing: a virtualised, sortable, multi-select list driven by mouse or keyboard. */
export function FileList({ controller, state, rows, onContextMenu, onDelete, onRename }: Readonly<FileListProps>) {
	const viewport = useRef<HTMLDivElement>(null);
	const [scrollTop, setScrollTop] = useState(0);
	const [height, setHeight] = useState(400);
	const typed = useRef({ text: "", at: 0 });

	useLayoutEffect(() => {
		const element = viewport.current!;
		const observer = new ResizeObserver(() => setHeight(element.clientHeight));
		observer.observe(element);
		return () => observer.disconnect();
	}, []);

	// A new directory starts at the top.
	useEffect(() => {
		viewport.current?.scrollTo({ top: 0 });
	}, [state.path]);

	// The panel was just opened: the keyboard goes to the list (from the terminal there is no Tab to get here with).
	useEffect(() => {
		viewport.current?.focus({ preventScroll: true });
	}, []);

	const first = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
	const last = Math.min(rows.length, Math.ceil((scrollTop + height) / ROW_HEIGHT) + OVERSCAN);
	const cursorIndex = state.cursor ? rows.findIndex(row => row.path === state.cursor) : -1;

	const reveal = (index: number) => {
		const element = viewport.current;
		if (!element) return;
		const top = index * ROW_HEIGHT;
		if (top < element.scrollTop) element.scrollTop = top;
		else if (top + ROW_HEIGHT > element.scrollTop + element.clientHeight) element.scrollTop = top + ROW_HEIGHT - element.clientHeight;
	};

	const moveTo = (index: number, extend: boolean) => {
		if (rows.length === 0) return;
		const next = Math.max(0, Math.min(rows.length - 1, index));
		const path = rows[next].path;
		if (extend) {
			const anchor = Math.max(0, rows.findIndex(row => row.path === state.anchor));
			controller.select(rangeBetween(anchor, next).map(i => rows[i].path), path, state.anchor ?? path);
		} else controller.select([path], path);
		reveal(next);
	};

	const click = (event: React.MouseEvent, entry: FileEntry, index: number) => {
		if (event.shiftKey && state.anchor) {
			const anchor = Math.max(0, rows.findIndex(row => row.path === state.anchor));
			controller.select(rangeBetween(anchor, index).map(i => rows[i].path), entry.path, state.anchor);
		} else if (event.ctrlKey || event.metaKey) {
			const selection = new Set(state.selection);
			if (selection.has(entry.path)) selection.delete(entry.path);
			else selection.add(entry.path);
			controller.select(selection, entry.path);
		} else controller.select([entry.path], entry.path);
	};

	/** Enter, Backspace, Delete, F2 and Esc act on the listing. False for any other key. */
	const act = (key: string): boolean => {
		switch (key) {
			case "Enter":
				if (cursorIndex >= 0) void controller.open(rows[cursorIndex]).catch(() => undefined);
				return true;
			case "Backspace":
				void controller.goUp();
				return true;
			case "Delete":
				if (state.selection.size) onDelete();
				return true;
			case "F2":
				if (state.selection.size === 1) onRename();
				return true;
			case "Escape":
				controller.clearSelection();
				return true;
			default:
				return false;
		}
	};

	const onKeyDown = (event: React.KeyboardEvent) => {
		const page = Math.max(1, Math.floor(height / ROW_HEIGHT) - 1);
		const mod = event.ctrlKey || event.metaKey;
		const letterA = event.key === "a" || event.key === "A";
		const target = cursorTarget(event.key, cursorIndex, page, rows.length);
		if (target !== null) moveTo(target, event.shiftKey);
		else if (letterA && mod) controller.select(rows.map(row => row.path), state.cursor, state.anchor);
		else if (!act(event.key)) {
			if (letterA || (event.key.length === 1 && !mod && !event.altKey)) typeAhead(event.key);
			return;
		}
		event.preventDefault();
	};

	/** Typing letters jumps to the first name that starts with them. */
	const typeAhead = (key: string) => {
		const now = Date.now();
		typed.current = { text: now - typed.current.at < 700 ? typed.current.text + key.toLowerCase() : key.toLowerCase(), at: now };
		const index = rows.findIndex(row => row.name.toLowerCase().startsWith(typed.current.text));
		if (index >= 0) moveTo(index, false);
	};

	return (
		<div className="filelist">
			{/* The headings are a table of one row: that is what gives each its place as the heading of a column. */}
			<table className="filelist-head">
				<thead>
					<tr>
						{COLUMNS.map(column => (
							<ColumnHeading key={column.key} label={column.label} className={column.className} order={state.sort.key === column.key ? sortOrder(state.sort.descending) : null} onSort={() => controller.setSort(column.key)} />
						))}
					</tr>
				</thead>
			</table>
			<Listbox
				ref={viewport}
				className="filelist-body"
				tabIndex={0}
				aria-label={`Files in ${state.path}`}
				aria-multiselectable="true"
				aria-activedescendant={cursorIndex >= 0 ? `file-${controller.session.id}-${cursorIndex}` : undefined}
				onScroll={event => setScrollTop(event.currentTarget.scrollTop)}
				onKeyDown={onKeyDown}
				onMouseDown={event => {
					if (event.target === event.currentTarget || (event.target as HTMLElement).classList.contains("filelist-space")) controller.clearSelection();
				}}
				onContextMenu={event => {
					if ((event.target as HTMLElement).closest(".file-row")) return;
					onContextMenu(event, null);
				}}
			>
				<div className="filelist-space" style={{ height: rows.length * ROW_HEIGHT }}>
					{rows.slice(first, last).map((entry, offset) => {
						const index = first + offset;
						const selected = state.selection.has(entry.path);
						return (
							<ListboxOption
								key={entry.path}
								id={`file-${controller.session.id}-${index}`}
								className="file-row"
								selected={selected}
								data-cursor={entry.path === state.cursor || undefined}
								data-hidden-file={entry.name.startsWith(".") || undefined}
								style={{ transform: `translateY(${index * ROW_HEIGHT}px)` }}
								onClick={event => click(event, entry, index)}
								onDoubleClick={() => void controller.open(entry).catch(() => undefined)}
								onContextMenu={event => {
									if (!selected) controller.select([entry.path], entry.path);
									onContextMenu(event, entry);
								}}
							>
								<span className="col col-name">
									<EntryIcon entry={entry} />
									<span className="truncate" title={entry.name}>
										{entry.name}
									</span>
									{entry.kind === "symlink" && <span className="link-target truncate">→ {entry.linkTarget}</span>}
								</span>
								<span className="col col-size">{isFolder(entry) ? "—" : formatBytes(entry.size)}</span>
								<span className="col col-modified">{formatModified(entry.modified)}</span>
								<span className="col col-mode mono">{entry.modeText}</span>
							</ListboxOption>
						);
					})}
				</div>
			</Listbox>
		</div>
	);
}

type SortOrder = "ascending" | "descending";

function sortOrder(descending: boolean): SortOrder {
	return descending ? "descending" : "ascending";
}

/** A column's heading, which says how the list is sorted by it, and in it the button that sorts by the column. */
function ColumnHeading({ label, className, order, onSort }: Readonly<{ label: string; className: string; order: SortOrder | null; onSort(): void }>) {
	return (
		<th scope="col" className={`col ${className}`} aria-sort={order ?? "none"}>
			<button onClick={onSort}>
				<span>{label}</span>
				{order === "descending" && <ArrowDown size={11} />}
				{order === "ascending" && <ArrowUp size={11} />}
			</button>
		</th>
	);
}
