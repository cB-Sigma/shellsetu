/*
 * Streams SFTP downloads to disk without holding the file in the page's memory (the approach of sshterm's
 * stream-helper.js and StreamSaver.js).
 *
 * The page registers a download: it posts { type: "register", id, filename, stream? } with a MessagePort and, where
 * the browser can transfer streams, the ReadableStream of file data itself. It then points a hidden iframe at
 * /__download/<id>; this worker answers that one request with the stream as the body and a Content-Disposition
 * header, so the browser's own download manager writes the file. Every other request is left alone (no caching).
 *
 * Where streams cannot be transferred, the same port carries the data: the worker asks ("pull"), the page answers
 * with one chunk, so back-pressure still reaches the SFTP read.
 */
"use strict";

self.addEventListener("install", event => event.waitUntil(self.skipWaiting()));
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));

/** id → { stream, filename, timer } for downloads registered but not yet fetched. */
const pending = new Map();
const PATH = /^\/__download\/([0-9a-f]{32})$/;
const CLAIM_TIMEOUT_MS = 30000;

function portStream(port) {
	let controller;
	const stream = new ReadableStream(
		{
			start(c) {
				controller = c;
			},
			pull() {
				return new Promise(resolve => {
					port.onmessage = event => {
						const message = event.data || {};
						if (message.type === "chunk") controller.enqueue(new Uint8Array(message.chunk));
						else if (message.type === "end") controller.close();
						else if (message.type === "error") controller.error(new Error(message.message || "download failed"));
						resolve();
					};
					port.postMessage({ type: "pull" });
				});
			},
			cancel() {
				port.postMessage({ type: "cancel" });
			},
		},
		{ highWaterMark: 1 },
	);
	return stream;
}

self.addEventListener("message", event => {
	const message = event.data || {};
	// Only pages of this origin can reach a service worker, but be explicit about what is accepted: the message must
	// say it comes from this origin, and the client that sent it must be a page of this origin.
	if (event.origin !== self.location.origin) return;
	if (!event.source || new URL(event.source.url).origin !== self.location.origin) return;
	if (message.type === "ping") return;
	if (message.type !== "register" || typeof message.id !== "string" || !/^[0-9a-f]{32}$/.test(message.id)) return;
	const port = event.ports[0];
	if (!port) return;
	// An id is registered once: a second registration must not replace (or, through the first one's timer, drop) a
	// download that is waiting to be fetched. It gets no answer, so the page that sent it gives up.
	if (pending.has(message.id)) return;
	const stream = message.stream instanceof ReadableStream ? message.stream : portStream(port);
	const timer = setTimeout(() => {
		const entry = pending.get(message.id);
		if (!entry) return;
		pending.delete(message.id);
		entry.stream.cancel("download was never started").catch(() => undefined);
	}, CLAIM_TIMEOUT_MS);
	pending.set(message.id, { stream, filename: String(message.filename || "download"), timer });
	port.postMessage({ type: "registered" });
});

/*
 * The same two functions as downloadFilename and contentDisposition in src/sftp/download.ts (a test compares them):
 * the page already sends a clean name, and the worker does not rely on that.
 */
function downloadFilename(name) {
	const last = name.split(/[/\\]/).pop() || "";
	const clean = last.replace(/[\x00-\x1f\x7f-\x9f]|\p{Cs}/gu, "_").trim();
	return clean === "" || clean === "." || clean === ".." ? "download" : clean;
}

function contentDisposition(filename) {
	const name = downloadFilename(filename);
	const fallback = name.replace(/[^\x20-\x7e]|["\\]/g, "_");
	const encoded = encodeURIComponent(name).replace(/['()*]/g, c => "%" + c.codePointAt(0).toString(16).toUpperCase());
	return `attachment; filename="${fallback}"; filename*=UTF-8''${encoded}`;
}

self.addEventListener("fetch", event => {
	const url = new URL(event.request.url);
	if (url.origin !== self.location.origin || event.request.method !== "GET") return;
	const match = PATH.exec(url.pathname);
	if (!match) return;
	const entry = pending.get(match[1]);
	if (!entry) {
		event.respondWith(new Response("This download link is no longer valid.", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } }));
		return;
	}
	pending.delete(match[1]);
	clearTimeout(entry.timer);
	event.respondWith(
		new Response(entry.stream, {
			headers: {
				"Content-Type": "application/octet-stream",
				"Content-Disposition": contentDisposition(entry.filename),
				"Cache-Control": "no-store",
				"X-Content-Type-Options": "nosniff",
				"Content-Security-Policy": "default-src 'none'; sandbox",
			},
		}),
	);
});
