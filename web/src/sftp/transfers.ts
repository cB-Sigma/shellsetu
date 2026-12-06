/** Uploads and downloads across all sessions: a queue that runs a few at a time and reports progress to the tray. */
import { createStore } from "../lib/store";
import type { Transfer } from "../ssh/api";
import { errorLine, toSSHError } from "../ssh/errors";
import type { BaseSession } from "../ssh/base";
import { saveStream } from "./download";
import { etaSeconds, SpeedMeter } from "./speed";

export const MAX_CONCURRENT = 3;
/**
 * Downloads go to the browser one after the other: several at once would each ask the browser to save a file at the
 * same moment, which browsers answer with a "this site wants to download multiple files" question.
 */
export const MAX_CONCURRENT_DOWNLOADS = 1;

export type TransferStatus = "queued" | "active" | "done" | "failed" | "cancelled";

export interface TransferItem {
	id: string;
	kind: "upload" | "download";
	name: string;
	remotePath: string;
	host: string;
	sessionId: string;
	size: number | undefined;
	transferred: number;
	status: TransferStatus;
	/** Bytes per second. */
	speed: number;
	/** Seconds left; null when unknown. */
	eta: number | null;
	error?: string;
	/** An upload that stopped part-way: the server holds the beginning of the file under the final name. */
	partial?: boolean;
}

export const transfersStore = createStore<readonly TransferItem[]>([]);

interface Job {
	/** Starts the transfer and returns its handle. */
	start(onProgress: (transferred: number, total?: number) => void): Promise<Transfer>;
	/** Called when the remote directory changed: on success, and when a partial file was left or removed. */
	onChange?: () => void;
	handle?: Transfer;
	cancelled?: boolean;
	meter: SpeedMeter;
	lastPaint: number;
	/** The latest progress report, whether or not the tray has painted it. */
	transferred: number;
}

const jobs = new Map<string, Job>();
let nextId = 1;

function update(id: string, patch: Partial<TransferItem>): void {
	transfersStore.set(items => items.map(item => (item.id === id ? { ...item, ...patch } : item)));
}

function add(item: Omit<TransferItem, "id" | "transferred" | "status" | "speed" | "eta">, job: Pick<Job, "start" | "onChange">): string {
	const id = `t${nextId++}`;
	jobs.set(id, { ...job, meter: new SpeedMeter(), lastPaint: 0, transferred: 0 });
	transfersStore.set(items => [...items, { ...item, id, transferred: 0, status: "queued", speed: 0, eta: null }]);
	pump();
	return id;
}

/** Starts queued transfers, oldest first, while the limits allow. */
function pump(): void {
	const items = transfersStore.get();
	let active = items.filter(item => item.status === "active").length;
	let downloads = items.filter(item => item.status === "active" && item.kind === "download").length;
	for (const item of items) {
		if (active >= MAX_CONCURRENT) break;
		if (item.status !== "queued") continue;
		if (item.kind === "download") {
			if (downloads >= MAX_CONCURRENT_DOWNLOADS) continue;
			downloads++;
		}
		active++;
		void run(item.id);
	}
}

async function run(id: string): Promise<void> {
	const job = jobs.get(id);
	if (!job) return;
	update(id, { status: "active", partial: false });
	supersedePartials(id);
	job.transferred = 0;
	job.meter.add(0, performance.now());
	try {
		const handle = await job.start((transferred, total) => {
			const now = performance.now();
			job.transferred = transferred;
			job.meter.add(transferred, now);
			// Progress can arrive hundreds of times a second; the tray repaints a few times a second.
			if (now - job.lastPaint < 150) return;
			job.lastPaint = now;
			const speed = job.meter.speed();
			update(id, { transferred, ...(total !== undefined ? { size: total } : {}), speed, eta: etaSeconds(transferred, total, speed) });
		});
		job.handle = handle;
		if (job.cancelled) handle.cancel();
		await handle.done;
		const item = transfersStore.get().find(t => t.id === id);
		update(id, { status: "done", transferred: item?.size ?? item?.transferred ?? 0, speed: 0, eta: null });
		supersedePartials(id);
		job.onChange?.();
	} catch (error) {
		const reason = toSSHError(error);
		// An upload that got as far as sending data has left the start of the file on the server.
		// The exact count matters afterwards: removePartial compares the file on the server with it.
		const transferred = job.transferred;
		const item = transfersStore.get().find(t => t.id === id);
		const partial = item?.kind === "upload" && transferred > 0;
		if (reason.code === "cancelled" || job.cancelled) update(id, { status: "cancelled", transferred, speed: 0, eta: null, partial });
		else update(id, { status: "failed", transferred, speed: 0, eta: null, error: errorLine(reason), partial });
		if (partial) job.onChange?.();
	} finally {
		job.handle = undefined;
		pump();
	}
}

/**
 * An upload to a path starts, or finishes, a new file there: what an earlier upload to the same path of the same
 * session left behind is no longer that upload's partial file, so those rows stop offering to delete it.
 */
function supersedePartials(id: string): void {
	const current = transfersStore.get().find(item => item.id === id);
	if (current?.kind !== "upload") return;
	transfersStore.set(items =>
		items.map(item => (item.id !== id && item.partial && item.sessionId === current.sessionId && item.remotePath === current.remotePath ? { ...item, partial: false } : item)),
	);
}

export function cancelTransfer(id: string): void {
	const job = jobs.get(id);
	const item = transfersStore.get().find(t => t.id === id);
	if (!job || !item) return;
	if (item.status === "queued") {
		update(id, { status: "cancelled" });
		return;
	}
	if (item.status !== "active") return;
	job.cancelled = true;
	job.handle?.cancel();
}

/** Runs a failed or cancelled transfer again from the start. */
export function retryTransfer(id: string): void {
	const job = jobs.get(id);
	const item = transfersStore.get().find(t => t.id === id);
	if (!job || !item || (item.status !== "failed" && item.status !== "cancelled")) return;
	job.cancelled = false;
	job.meter = new SpeedMeter();
	update(id, { status: "queued", transferred: 0, speed: 0, eta: null, error: undefined });
	pump();
}

/** The file at an upload's path is no longer what that upload left there, so it was not deleted. */
export class PartialChangedError extends Error {
	constructor() {
		super("That file has changed since the upload was cancelled; not deleted.");
		this.name = "PartialChangedError";
	}
}

/**
 * Deletes what a cancelled or failed upload left on the server. The session must still be the one the upload ran on.
 * The file is looked at first: it is deleted only while it is no longer than what this upload sent and shorter than
 * the file being uploaded, which is what a partial file is. Anything else (a later upload completed there, someone
 * wrote the file by other means) is left alone, and the call rejects with PartialChangedError. It also rejects, with
 * the server's reason, when the file cannot be looked at (it is gone, say) or removed.
 */
export async function removePartial(id: string, session: BaseSession): Promise<void> {
	const item = transfersStore.get().find(t => t.id === id);
	if (!item?.partial || item.sessionId !== session.id) return;
	const sftp = await session.sftp();
	const found = await sftp.stat(item.remotePath);
	const stillPartial = found.kind === "file" && found.size <= item.transferred && item.size !== undefined && found.size < item.size;
	// Looked up again: another upload to this path may have started while the server was answering.
	const stillOurs = transfersStore.get().find(t => t.id === id)?.partial === true;
	if (!stillPartial || !stillOurs) {
		update(id, { partial: false });
		throw new PartialChangedError();
	}
	await sftp.remove(item.remotePath);
	update(id, { partial: false });
	jobs.get(id)?.onChange?.();
}

export function clearFinished(): void {
	transfersStore.set(items =>
		items.filter(item => {
			const keep = item.status === "queued" || item.status === "active";
			if (!keep) jobs.delete(item.id);
			return keep;
		}),
	);
}

export function removeTransfer(id: string): void {
	const item = transfersStore.get().find(t => t.id === id);
	if (!item || item.status === "active" || item.status === "queued") return;
	jobs.delete(id);
	transfersStore.set(items => items.filter(t => t.id !== id));
}

export function isFinished(status: TransferStatus): boolean {
	return status === "done" || status === "failed" || status === "cancelled";
}

/** Streams a local file to `remotePath` (File.stream(): the file is never read into memory). */
export function enqueueUpload(session: BaseSession, file: File, remotePath: string, onChange?: () => void): string {
	return add(
		{ kind: "upload", name: file.name, remotePath, host: session.target.name, sessionId: session.id, size: file.size },
		{
			onChange,
			async start(onProgress) {
				const sftp = await session.sftp();
				return sftp.upload(remotePath, file.stream() as ReadableStream<Uint8Array>, file.size, p => onProgress(p.transferred, p.total ?? file.size));
			},
		},
	);
}

/** Streams a remote file to the browser's downloads. */
export function enqueueDownload(session: BaseSession, remotePath: string, name: string, size: number): string {
	return add(
		{ kind: "download", name, remotePath, host: session.target.name, sessionId: session.id, size },
		{
			async start(onProgress) {
				const sftp = await session.sftp();
				const download = sftp.download(remotePath, p => onProgress(p.transferred, p.total ?? download.size));
				// Saving runs alongside the transfer, so Cancel works while the browser is still being handed the stream.
				const saving = saveStream(download.stream, name, download.size, download.done).catch((error: unknown) => {
					download.cancel();
					throw error;
				});
				const done = Promise.all([download.done, saving]).then(() => undefined);
				done.catch(() => undefined);
				return { done, cancel: () => download.cancel() };
			},
		},
	);
}
