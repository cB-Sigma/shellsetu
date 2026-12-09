/** Reads what was dropped on the page, folders included, into a flat list of files with their relative paths. */
import type { UploadEntry } from "./paths";

/** More files than this in one drop is almost certainly a mistake (a home directory, node_modules). */
export const MAX_DROPPED_FILES = 5000;

function readAll(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
	return new Promise((resolve, reject) => {
		const all: FileSystemEntry[] = [];
		// readEntries hands out the directory in batches and signals the end with an empty one.
		const next = () =>
			reader.readEntries(batch => {
				if (batch.length === 0) return resolve(all);
				all.push(...batch);
				next();
			}, reject);
		next();
	});
}

async function walk(entry: FileSystemEntry, prefix: string, out: UploadEntry<File>[]): Promise<void> {
	if (out.length > MAX_DROPPED_FILES) return;
	if (entry.isFile) {
		const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
		out.push({ file, relativePath: prefix + entry.name });
	} else if (entry.isDirectory) {
		for (const child of await readAll((entry as FileSystemDirectoryEntry).createReader())) await walk(child, `${prefix}${entry.name}/`, out); // NOSONAR: walked in order under a cap on the number of files, which needs one entry at a time
	}
}

/**
 * The files of a drop. Must be called synchronously from the drop handler: the DataTransfer's items are only readable
 * while the event is being handled (the returned promise may resolve later).
 */
export function droppedFiles(transfer: DataTransfer): Promise<UploadEntry<File>[]> {
	const items = [...transfer.items].filter(item => item.kind === "file");
	const entries = items.map(item => item.webkitGetAsEntry?.() ?? null);
	const plain = items.map(item => item.getAsFile());
	return (async () => {
		const out: UploadEntry<File>[] = [];
		for (let i = 0; i < items.length; i++) {
			const entry = entries[i];
			if (entry?.isDirectory) await walk(entry, "", out); // NOSONAR: walked in order under a cap on the number of files, which needs one entry at a time
			else if (plain[i]) out.push({ file: plain[i]!, relativePath: plain[i]!.name });
		}
		return out;
	})();
}

/** The files of a directory picker (<input type="file" webkitdirectory>), which carry their path in the folder. */
export function pickedFolderFiles(files: Iterable<File>): UploadEntry<File>[] {
	return [...files].map(file => ({ file, relativePath: file.webkitRelativePath || file.name }));
}
