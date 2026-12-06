/**
 * Saves a stream of file data to the user's disk without holding the file in memory.
 *
 * General path: the service worker in public/stream-sw.js serves the stream as an ordinary download (see its header).
 * Without a service worker (insecure context, blocked): the File System Access API where it exists, and as a last
 * resort an in-memory Blob for small files only.
 */
import { PageSSHError } from "../ssh/errors";

/**
 * The name a download is offered under: the last element of `name` (a server's file name may hold a backslash, and
 * nothing here should ever look like a path), with control characters and characters that cannot be encoded (lone
 * surrogates) replaced by "_". A name with nothing left, "." or ".." becomes "download".
 */
export function downloadFilename(name: string): string {
	const last = name.split(/[/\\]/).pop() ?? "";
	// eslint-disable-next-line no-control-regex
	const clean = last.replace(/[\x00-\x1f\x7f-\x9f]|\p{Cs}/gu, "_").trim();
	return clean === "" || clean === "." || clean === ".." ? "download" : clean;
}

/**
 * The Content-Disposition header of a download (RFC 6266): a quoted ASCII `filename` for old clients, where anything
 * outside printable ASCII, the quote and the backslash become "_", and `filename*` (RFC 5987) with the real name in
 * percent-encoded UTF-8. The service worker (public/stream-sw.js) builds its header the same way; a test holds the
 * two together.
 */
export function contentDisposition(filename: string): string {
	const name = downloadFilename(filename);
	const fallback = name.replace(/[^\x20-\x7e]|["\\]/g, "_");
	const encoded = encodeURIComponent(name).replace(/['()*]/g, c => "%" + (c.codePointAt(0) ?? 0).toString(16).toUpperCase());
	return `attachment; filename="${fallback}"; filename*=UTF-8''${encoded}`;
}

/** The largest file the Blob fallback will hold in memory. */
export const BLOB_FALLBACK_LIMIT = 256 * 1024 * 1024;

let registration: Promise<ServiceWorker | null> | null = null;

/** Registers the download service worker; call at app start so it is active by the first download. */
export function registerDownloadWorker(): Promise<ServiceWorker | null> {
	registration ??= (async () => {
		if (!("serviceWorker" in navigator) || !window.isSecureContext) return null;
		try {
			await navigator.serviceWorker.register("/stream-sw.js", { scope: "/" });
			const ready = await navigator.serviceWorker.ready;
			return ready.active;
		} catch {
			return null;
		}
	})();
	return registration;
}

async function activeWorker(): Promise<ServiceWorker | null> {
	await registerDownloadWorker();
	// The worker object changes when the script is updated: always take the registration's current one.
	const current = await navigator.serviceWorker?.getRegistration("/").catch(() => undefined);
	return current?.active ?? null;
}

let transferable: boolean | null = null;
function canTransferStreams(): boolean {
	if (transferable === null) {
		try {
			const stream = new ReadableStream();
			const { port1, port2 } = new MessageChannel();
			port1.postMessage(stream, [stream as unknown as Transferable]);
			port1.close();
			port2.close();
			transferable = true;
		} catch {
			transferable = false;
		}
	}
	return transferable;
}

function randomId(): string {
	return [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, "0")).join("");
}

let activeDownloads = 0;
let keepAlive: ReturnType<typeof setInterval> | null = null;

/** A service worker with nothing to do is stopped after ~30 s, which would cut a running download: keep it awake. */
function hold(worker: ServiceWorker): () => void {
	activeDownloads++;
	keepAlive ??= setInterval(() => {
		void activeWorker().then(w => w?.postMessage({ type: "ping" }));
	}, 10_000);
	worker.postMessage({ type: "ping" });
	let released = false;
	return () => {
		if (released) return;
		released = true;
		if (--activeDownloads === 0 && keepAlive) {
			clearInterval(keepAlive);
			keepAlive = null;
		}
	};
}

async function viaServiceWorker(worker: ServiceWorker, stream: ReadableStream<Uint8Array>, filename: string, finished: Promise<unknown>): Promise<void> {
	const id = randomId();
	const channel = new MessageChannel();
	const registered = new Promise<void>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error("The download helper did not answer.")), 4000);
		channel.port1.addEventListener("message", function onMessage(event: MessageEvent) {
			if (event.data?.type !== "registered") return;
			clearTimeout(timer);
			channel.port1.removeEventListener("message", onMessage);
			resolve();
		});
	});
	channel.port1.start();

	if (canTransferStreams()) {
		worker.postMessage({ type: "register", id, filename, stream }, [stream as unknown as Transferable, channel.port2]);
	} else {
		pumpOverPort(stream, channel.port1);
		worker.postMessage({ type: "register", id, filename }, [channel.port2]);
	}
	await registered;

	const release = hold(worker);
	// A hidden iframe rather than a link: if anything goes wrong the failure stays inside the frame and the app, with
	// its live sessions, is never navigated away.
	const frame = document.createElement("iframe");
	frame.hidden = true;
	frame.title = "download";
	frame.src = `/__download/${id}`;
	document.body.append(frame);
	void finished
		.catch(() => undefined)
		.then(() => {
			release();
			setTimeout(() => frame.remove(), 10_000);
		});
}

/** Fallback transport where ReadableStream is not transferable: one chunk per "pull" from the worker. */
function pumpOverPort(stream: ReadableStream<Uint8Array>, port: MessagePort): void {
	const reader = stream.getReader();
	port.addEventListener("message", (event: MessageEvent) => {
		const type = event.data?.type;
		if (type === "cancel") {
			void reader.cancel().catch(() => undefined);
			port.close();
		} else if (type === "pull") {
			reader.read().then(
				({ value, done }) => {
					if (done) port.postMessage({ type: "end" });
					else {
						const chunk = value.buffer.byteLength === value.byteLength ? value : value.slice();
						port.postMessage({ type: "chunk", chunk: chunk.buffer }, [chunk.buffer]);
					}
				},
				(error: unknown) => port.postMessage({ type: "error", message: error instanceof Error ? error.message : "download failed" }),
			);
		}
	});
}

interface SaveFilePicker {
	showSaveFilePicker?: (options: { suggestedName: string }) => Promise<{ createWritable(): Promise<WritableStream<Uint8Array>> }>;
}

async function viaBlob(stream: ReadableStream<Uint8Array>, filename: string): Promise<void> {
	const blob = await new Response(stream).blob();
	const url = URL.createObjectURL(new Blob([blob], { type: "application/octet-stream" }));
	const link = document.createElement("a");
	link.href = url;
	link.download = filename;
	link.hidden = true;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/**
 * Hands `stream` to the browser as a download named `filename`. `finished` settles when the transfer is over (it is
 * the SFTP transfer's `done`), and only bounds how long helpers are kept alive.
 */
export async function saveStream(stream: ReadableStream<Uint8Array>, name: string, size: number, finished: Promise<unknown>): Promise<void> {
	const filename = downloadFilename(name);
	const worker = await activeWorker();
	if (worker) return viaServiceWorker(worker, stream, filename, finished);

	const picker = (window as unknown as SaveFilePicker).showSaveFilePicker;
	if (picker) {
		try {
			const handle = await picker({ suggestedName: filename });
			await stream.pipeTo(await handle.createWritable());
			return;
		} catch (error) {
			if (stream.locked) throw error;
			if (error instanceof DOMException && error.name === "AbortError") {
				await stream.cancel().catch(() => undefined);
				throw new PageSSHError("cancelled", "cancelled");
			}
			// No user activation any more, or the picker is blocked: fall through to the Blob path.
		}
	}
	if (size > BLOB_FALLBACK_LIMIT) {
		await stream.cancel().catch(() => undefined);
		throw new Error("This browser cannot save a file this large from the page. Use a current Chrome, Edge or Firefox over HTTPS.");
	}
	return viaBlob(stream, filename);
}
