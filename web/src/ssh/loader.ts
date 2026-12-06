/**
 * Loads the SSH client: Go compiled to WebAssembly (/ssh.wasm), started with Go's /wasm_exec.js, which then sets
 * globalThis.webssh. Loading starts at app start (preloadWebSSH) so the first connect does not wait for it.
 *
 * In development builds only, `?mock=1` swaps in the in-browser mock (mock.ts); the production bundle contains no
 * reference to it.
 */
import { createStore } from "../lib/store";
import type { WebSSH } from "./api";
import { onVisibility, pageHidden } from "./visibility";

export interface EngineState {
	status: "idle" | "loading" | "ready" | "error";
	/** Why loading failed, for the UI. */
	error?: string;
	version?: string;
	mock: boolean;
}

/** True when this page runs against the mock client (development builds with ?mock in the URL). */
export const isMock: boolean = import.meta.env.DEV && typeof location !== "undefined" && new URLSearchParams(location.search).has("mock");

export const engineStore = createStore<EngineState>({ status: "idle", mock: isMock });

const READY_TIMEOUT_MS = 15_000;

/** The slice of Go's wasm_exec.js this loader uses. */
interface GoRuntime {
	importObject: WebAssembly.Imports;
	run(instance: WebAssembly.Instance): Promise<void>;
}
declare global {
	var Go: (new () => GoRuntime) | undefined;
	/** Called by the SSH client once it has set globalThis.webssh (cmd/sshwasm), so nothing has to poll for it. */
	var onWebSSHReady: (() => void) | undefined;
}

let loading: Promise<WebSSH> | null = null;

/** Resolves with the client, loading it on first use. A failed load can be retried by calling again. */
export function loadWebSSH(): Promise<WebSSH> {
	if (!loading) {
		engineStore.set({ status: "loading", mock: isMock });
		loading = load().then(
			client => {
				engineStore.set({ status: "ready", version: client.version, mock: isMock });
				return client;
			},
			(error: unknown) => {
				loading = null;
				engineStore.set({ status: "error", error: error instanceof Error ? error.message : String(error), mock: isMock });
				throw error;
			},
		);
	}
	return loading;
}

/** Starts loading in the background; failures stay in engineStore and are retried on the next connect. */
export function preloadWebSSH(): void {
	loadWebSSH().catch(() => undefined);
}

async function load(): Promise<WebSSH> {
	if (import.meta.env.DEV && isMock) {
		const { createMockWebSSH } = await import("./mock");
		return createMockWebSSH();
	}
	if (globalThis.webssh) return globalThis.webssh;
	if (typeof WebAssembly !== "object") throw new Error("This browser does not support WebAssembly.");

	await loadScript("/wasm_exec.js");
	if (typeof globalThis.Go !== "function") throw new Error("wasm_exec.js loaded but did not define Go.");
	const go = new globalThis.Go();
	const instance = await instantiate("/ssh.wasm", go.importObject);

	const ready = whenReady();
	const exitedEarly = "The SSH client exited while starting.";
	// run() resolves only when the Go program exits, which it should never do while the page lives.
	void go.run(instance).then(
		() => {
			ready.exited(exitedEarly);
			markStopped("The SSH client stopped unexpectedly. Reload the page.");
		},
		(error: unknown) => {
			ready.exited(exitedEarly);
			markStopped(`The SSH client crashed: ${error instanceof Error ? error.message : String(error)}`);
		},
	);
	// The client usually sets webssh while run() is still starting it, before this line.
	ready.check();
	return ready.promise;
}

/**
 * Waits for the SSH client to say it is ready (onWebSSHReady), with no polling: a background tab's timers are held
 * back to once a second or once a minute, which would hold the client back with them. The time limit counts only the
 * time the page is shown: it stands still while the page is hidden or frozen and goes on where it stopped, so a page
 * loaded in the background does not give up on a client the browser never let run.
 */
export function whenReady(timeoutMs: number = READY_TIMEOUT_MS): { promise: Promise<WebSSH>; check(): void; exited(message: string): void } {
	let settle: { resolve(client: WebSSH): void; reject(error: Error): void } | null = null;
	const promise = new Promise<WebSSH>((resolve, reject) => {
		settle = { resolve, reject };
	});
	let left = timeoutMs;
	let armedAt = 0;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const pause = () => {
		if (timer === undefined) return;
		clearTimeout(timer);
		timer = undefined;
		left = Math.max(0, left - (Date.now() - armedAt));
	};
	const finish = (outcome: WebSSH | Error) => {
		const pending = settle;
		if (!pending) return;
		settle = null;
		pause();
		stopWatching();
		if (globalThis.onWebSSHReady === check) globalThis.onWebSSHReady = undefined;
		if (outcome instanceof Error) pending.reject(outcome);
		else pending.resolve(outcome);
	};
	const check = () => {
		if (globalThis.webssh) finish(globalThis.webssh);
	};
	const expire = () => {
		timer = undefined;
		check();
		finish(new Error("The SSH client did not start in time."));
	};
	const arm = () => {
		if (timer !== undefined || !settle) return;
		armedAt = Date.now();
		timer = setTimeout(expire, left);
	};
	const stopWatching = onVisibility(hidden => (hidden ? pause() : arm()));
	globalThis.onWebSSHReady = check;
	if (!pageHidden()) arm();
	return { promise, check, exited: message => finish(new Error(message)) };
}

function markStopped(message: string): void {
	loading = null;
	globalThis.webssh = undefined;
	engineStore.set({ status: "error", error: message, mock: isMock });
}

function loadScript(src: string): Promise<void> {
	if (typeof globalThis.Go === "function") return Promise.resolve();
	return new Promise((resolve, reject) => {
		const script = document.createElement("script");
		script.src = src;
		script.onload = () => resolve();
		script.onerror = () => {
			script.remove();
			reject(new Error(`Could not load ${src}.`));
		};
		document.head.append(script);
	});
}

async function instantiate(url: string, imports: WebAssembly.Imports): Promise<WebAssembly.Instance> {
	const response = await fetch(url, { credentials: "same-origin" });
	if (!response.ok) throw new Error(`Could not load ${url} (${response.status}).`);
	const type = response.headers.get("Content-Type") ?? "";
	if (type.startsWith("text/html")) throw new Error(`${url} is missing from this build.`);
	if (typeof WebAssembly.instantiateStreaming === "function" && type.startsWith("application/wasm")) {
		return (await WebAssembly.instantiateStreaming(response, imports)).instance;
	}
	// A server that does not label the file application/wasm: compile from the bytes instead.
	return (await WebAssembly.instantiate(await response.arrayBuffer(), imports)).instance;
}
