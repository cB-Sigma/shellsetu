import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { contentDisposition, downloadFilename } from "./download";

const AWKWARD = [
	"report.pdf",
	"with space.txt",
	'say "hi".txt',
	"back\\slash.txt",
	"line\nbreak.txt",
	"cr\r\nlf.txt",
	"tab\there.txt",
	"esc\x1b[31m.txt",
	"nul\x00.txt",
	"c1\x9b.txt",
	"naïve café.txt",
	"日本語.txt",
	"😀.txt",
	"lone\ud800surrogate.txt",
	"semi;colon=equals,comma.txt",
	"percent%41.txt",
	"it's (1) *.txt",
	"/etc/passwd",
	"../../etc/passwd",
	"..\\..\\boot.ini",
	"dir/",
	"..",
	".",
	"",
	"   ",
	"\n",
	".hidden",
	"x".repeat(300),
];

describe("downloadFilename", () => {
	it("keeps ordinary names, non-ASCII included", () => {
		for (const name of ["report.pdf", "with space.txt", 'say "hi".txt', "naïve café.txt", "日本語.txt", "😀.txt", ".hidden", "it's (1) *.txt"]) expect(downloadFilename(name)).toBe(name);
	});

	it("never yields a path, a dot name or an empty name", () => {
		expect(downloadFilename("/etc/passwd")).toBe("passwd");
		expect(downloadFilename("../../etc/passwd")).toBe("passwd");
		expect(downloadFilename("..\\..\\boot.ini")).toBe("boot.ini");
		expect(downloadFilename("back\\slash.txt")).toBe("slash.txt");
		for (const name of ["..", ".", "", "   ", "dir/", "a/..", "a\\.."]) expect(downloadFilename(name), JSON.stringify(name)).toBe("download");
		for (const name of AWKWARD) expect(downloadFilename(name), JSON.stringify(name)).not.toMatch(/[/\\]|^\.{0,2}$/);
	});

	it("replaces control characters and lone surrogates", () => {
		expect(downloadFilename("line\nbreak.txt")).toBe("line_break.txt");
		expect(downloadFilename("cr\r\nlf.txt")).toBe("cr__lf.txt");
		expect(downloadFilename("esc\x1b[31m.txt")).toBe("esc_[31m.txt");
		expect(downloadFilename("nul\x00.txt")).toBe("nul_.txt");
		expect(downloadFilename("c1\x9b.txt")).toBe("c1_.txt");
		expect(downloadFilename("lone\ud800surrogate.txt")).toBe("lone_surrogate.txt");
		expect(downloadFilename("\n")).toBe("_");
	});
});

/** `filename*=UTF-8''…` decoded, as a browser reads it. */
function extended(header: string): string {
	return decodeURIComponent(/filename\*=UTF-8''([^;]*)$/.exec(header)![1]);
}

describe("contentDisposition", () => {
	it("is one header line of printable ASCII, whatever the name", () => {
		for (const name of AWKWARD) {
			const header = contentDisposition(name);
			expect(header, JSON.stringify(name)).toMatch(/^attachment; filename="[\x20-\x7e]*"; filename\*=UTF-8''[A-Za-z0-9!#$&+.^_`|~%-]*$/);
			// The quoted form cannot be closed early or continued by an escape.
			expect(/filename="([^"]*)";/.exec(header)![1]).not.toMatch(/\\/);
		}
	});

	it("carries the real name in filename* (RFC 5987) and an ASCII stand-in in filename", () => {
		expect(contentDisposition("report.pdf")).toBe(`attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`);
		expect(contentDisposition("naïve café.txt")).toBe(`attachment; filename="na_ve caf_.txt"; filename*=UTF-8''na%C3%AFve%20caf%C3%A9.txt`);
		expect(contentDisposition('say "hi".txt')).toBe(`attachment; filename="say _hi_.txt"; filename*=UTF-8''say%20%22hi%22.txt`);
		expect(contentDisposition("it's (1) *.txt")).toBe(`attachment; filename="it's (1) *.txt"; filename*=UTF-8''it%27s%20%281%29%20%2A.txt`);
		for (const name of ["日本語.txt", "😀.txt", "semi;colon=equals,comma.txt", "percent%41.txt"]) expect(extended(contentDisposition(name))).toBe(name);
	});

	it("names no path and no control character", () => {
		expect(contentDisposition("../../etc/passwd")).toBe(`attachment; filename="passwd"; filename*=UTF-8''passwd`);
		expect(contentDisposition("..")).toBe(`attachment; filename="download"; filename*=UTF-8''download`);
		expect(contentDisposition("a\r\nSet-Cookie: x=1")).toBe(`attachment; filename="a__Set-Cookie: x=1"; filename*=UTF-8''a__Set-Cookie%3A%20x%3D1`);
		expect(() => contentDisposition("lone\ud800surrogate.txt")).not.toThrow();
	});
});

/** public/stream-sw.js run in a sandbox that stands in for a service worker's global scope. */
function loadWorker() {
	const listeners: Record<string, (event: never) => void> = {};
	const timers: (() => void)[] = [];
	const origin = "https://ssh.example.test";
	const sandbox = {
		self: {
			location: { origin },
			addEventListener: (type: string, listener: (event: never) => void) => (listeners[type] = listener),
			skipWaiting: async () => undefined,
			clients: { claim: async () => undefined },
		},
		URL,
		Response,
		ReadableStream,
		Uint8Array,
		Map,
		Promise,
		Error,
		String,
		encodeURIComponent,
		setTimeout: (run: () => void) => timers.push(run),
		clearTimeout: (id: number) => {
			timers[id - 1] = () => undefined;
		},
	};
	const source = readFileSync(fileURLToPath(new URL("../../public/stream-sw.js", import.meta.url)), "utf8");
	// The functions the worker declares are read back out of its scope.
	const scope = vm.runInNewContext(`${source}\n;({ contentDisposition, downloadFilename, pending })`, sandbox) as {
		contentDisposition(name: string): string;
		downloadFilename(name: string): string;
		pending: Map<string, unknown>;
	};
	const streamOf = (text: string) => new Response(text).body!;
	return {
		...scope,
		origin,
		streamOf,
		/** Posts a register message as a page would; returns what the worker answered on the port. */
		register(id: unknown, filename: unknown, stream: ReadableStream | undefined, from = `${origin}/`, messageOrigin: string | null = new URL(from).origin) {
			const answers: unknown[] = [];
			const port = { postMessage: (message: unknown) => answers.push(message), onmessage: null };
			listeners.message({ data: { type: "register", id, filename, stream }, origin: messageOrigin, source: { url: from }, ports: [port] } as never);
			return answers;
		},
		/** A GET the worker sees; returns its response, or undefined when it leaves the request to the network. */
		fetch(url: string, method = "GET"): Response | undefined {
			let response: Response | undefined;
			listeners.fetch({ request: { url, method }, respondWith: (given: Response) => (response = given) } as never);
			return response;
		},
		/** Runs the timers set so far (the claim timeout). */
		expire: () => timers.splice(0).forEach(run => run()),
	};
}

const ID = "0123456789abcdef0123456789abcdef";

describe("the download service worker", () => {
	it("builds the header exactly as the page's function does", () => {
		const worker = loadWorker();
		for (const name of AWKWARD) {
			expect(worker.downloadFilename(name), JSON.stringify(name)).toBe(downloadFilename(name));
			expect(worker.contentDisposition(name), JSON.stringify(name)).toBe(contentDisposition(name));
		}
	});

	it("serves a registered download once, as an attachment that cannot run", async () => {
		const worker = loadWorker();
		expect(worker.register(ID, "naïve \"x\"\n.txt", worker.streamOf("file data"))).toEqual([{ type: "registered" }]);
		const response = worker.fetch(`${worker.origin}/__download/${ID}`)!;
		expect(response.status).toBe(200);
		expect(await response.text()).toBe("file data");
		expect(response.headers.get("Content-Disposition")).toBe(contentDisposition("naïve \"x\"\n.txt"));
		expect(response.headers.get("Content-Type")).toBe("application/octet-stream");
		expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
		expect(response.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
		expect(response.headers.get("Cache-Control")).toBe("no-store");

		// The same id again: the link is spent.
		const again = worker.fetch(`${worker.origin}/__download/${ID}`)!;
		expect(again.status).toBe(404);
		expect(again.headers.get("Content-Disposition")).toBeNull();
	});

	it("answers 404 for an id nobody registered", () => {
		const worker = loadWorker();
		expect(worker.fetch(`${worker.origin}/__download/${"f".repeat(32)}`)!.status).toBe(404);
	});

	it("leaves every other request alone", () => {
		const worker = loadWorker();
		worker.register(ID, "a.txt", worker.streamOf("x"));
		for (const url of ["/", "/api/v1/targets", "/__download/", "/__download/short", `/__download/${ID}/more`, `/__download/${ID.toUpperCase()}`, `/x/__download/${ID}`]) {
			expect(worker.fetch(worker.origin + url), url).toBeUndefined();
		}
		expect(worker.fetch(`https://elsewhere.example/__download/${ID}`)).toBeUndefined();
		expect(worker.fetch(`${worker.origin}/__download/${ID}`, "POST")).toBeUndefined();
		expect(worker.pending.size).toBe(1);
	});

	it("does not let a second registration of an id replace the first", async () => {
		const worker = loadWorker();
		expect(worker.register(ID, "first.txt", worker.streamOf("first"))).toEqual([{ type: "registered" }]);
		expect(worker.register(ID, "second.txt", worker.streamOf("second"))).toEqual([]);
		const response = worker.fetch(`${worker.origin}/__download/${ID}`)!;
		expect(await response.text()).toBe("first");
		expect(response.headers.get("Content-Disposition")).toContain("first.txt");
	});

	it("ignores registrations that are malformed or from another origin", () => {
		const worker = loadWorker();
		for (const id of ["", "short", ID.toUpperCase(), `${ID}0`, `../${ID}`, 7, null]) expect(worker.register(id, "a.txt", worker.streamOf("x")), String(id)).toEqual([]);
		expect(worker.register(ID, "a.txt", worker.streamOf("x"), "https://evil.example/")).toEqual([]);
		expect(worker.pending.size).toBe(0);
	});

	it("needs both the message's origin and its sender to be this site", () => {
		const worker = loadWorker();
		const page = `${worker.origin}/`;
		// The message names another origin, or none, though the client is a page of this site.
		for (const messageOrigin of ["https://evil.example", `${worker.origin}.evil.example`, worker.origin.replace("https:", "http:"), "null", "", null]) {
			expect(worker.register(ID, "a.txt", worker.streamOf("x"), page, messageOrigin), String(messageOrigin)).toEqual([]);
		}
		// The message names this origin, but the client is another site's page.
		expect(worker.register(ID, "a.txt", worker.streamOf("x"), "https://evil.example/", worker.origin)).toEqual([]);
		expect(worker.pending.size).toBe(0);
		expect(worker.register(ID, "a.txt", worker.streamOf("x"), page, worker.origin)).toEqual([{ type: "registered" }]);
	});

	it("drops a download that is never fetched", () => {
		const worker = loadWorker();
		worker.register(ID, "a.txt", worker.streamOf("x"));
		worker.expire();
		expect(worker.fetch(`${worker.origin}/__download/${ID}`)!.status).toBe(404);
	});

	it("falls back to the name “download”", () => {
		const worker = loadWorker();
		worker.register(ID, undefined, worker.streamOf("x"));
		expect(worker.fetch(`${worker.origin}/__download/${ID}`)!.headers.get("Content-Disposition")).toBe(`attachment; filename="download"; filename*=UTF-8''download`);
	});
});
