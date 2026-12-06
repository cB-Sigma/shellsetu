/**
 * Whether this page is hidden, as the SSH client's keepalives and the reconnect need to know it. The browser holds a
 * hidden page's timers back (to once a second, then once a minute after five minutes) and may freeze it altogether,
 * so a keepalive timed in a hidden page says nothing about the server (api.ts SSHConnection.setHidden). A frozen page
 * (the `freeze` event, until `resume`) counts as hidden even where its visibility state says otherwise.
 *
 * A frozen page loses its WebSockets (Chromium closes them; the page sees close code 1006 when it resumes), so no
 * keepalive can carry a session through a freeze. While a connection is live the page therefore holds a Web Lock,
 * which Chromium's freezing policy (Energy Saver, background tab freezing) treats as a reason not to freeze it. That
 * is best effort: a browser may still freeze or discard the tab, and the session then reconnects when it is shown.
 *
 * Nothing here runs per key or per frame: only on the page's own visibility events.
 */
import type { SSHConnection } from "./api";

type Listener = (hidden: boolean) => void;

const listeners = new Set<Listener>();
let frozen = false;
let installed = false;

/** True while the page is hidden or frozen. */
export function pageHidden(): boolean {
	return frozen || (typeof document !== "undefined" && document.visibilityState === "hidden");
}

function changed(): void {
	const hidden = pageHidden();
	for (const listener of listeners) listener(hidden);
}

function install(): void {
	if (installed || typeof document === "undefined") return;
	installed = true;
	document.addEventListener("visibilitychange", changed);
	document.addEventListener("freeze", () => {
		frozen = true;
		changed();
	});
	document.addEventListener("resume", () => {
		frozen = false;
		changed();
	});
}

/** Calls listener with the page's hidden state whenever it changes; returns the function that stops it. */
export function onVisibility(listener: Listener): () => void {
	install();
	listeners.add(listener);
	return () => {
		listeners.delete(listener);
	};
}

let live = 0;
let releaseLock: (() => void) | null = null;

/** Holds the Web Lock while at least one connection is live (see above); a browser without Web Locks goes without. */
function holdLock(): void {
	const locks = typeof navigator === "undefined" ? undefined : (navigator as Partial<Navigator>).locks;
	if (releaseLock || !locks) return;
	const held = new Promise<void>(resolve => {
		releaseLock = resolve;
	});
	locks.request("shellsetu-live-session", { mode: "shared" }, () => held).catch(() => undefined);
}

function letLockGo(): void {
	releaseLock?.();
	releaseLock = null;
}

/**
 * Tells connection now, and at every change, whether the page is hidden, and keeps the page from being frozen while
 * it lives (best effort); returns the function that stops both.
 */
export function followVisibility(connection: Pick<SSHConnection, "setHidden">): () => void {
	const tell: Listener = hidden => connection.setHidden(hidden);
	if (pageHidden()) tell(true);
	const stop = onVisibility(tell);
	live++;
	holdLock();
	let stopped = false;
	return () => {
		if (stopped) return;
		stopped = true;
		stop();
		live--;
		if (live === 0) letLockGo();
	};
}

/** Whether the page holds its Web Lock now (for tests). */
export function holdsLock(): boolean {
	return releaseLock !== null;
}

/** For tests: forgets a freeze. */
export function resetVisibility(): void {
	frozen = false;
}
