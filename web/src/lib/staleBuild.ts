/**
 * A page that was opened before a deploy still names the old build's files. The parts it loads only when needed (the
 * file browser, the viewer, the terminal, the palette and the dialogs) are files whose names carry a hash of their
 * content, so after a deploy the old names are gone: the server answers 404 and the import fails. Nothing on the page
 * can fix that but a reload, which loads the new build.
 *
 * So a failed import does not leave a broken panel: it marks the build stale, the app shows a small notice with a
 * Reload button (StaleBuildNotice), and the part that could not load renders a quiet placeholder. The page never
 * reloads by itself: open terminals would end with it.
 */
import type { ComponentType } from "react";
import { createStore } from "./store";

/** True once something this page needed could not be loaded: the server has a newer build. */
export const staleBuildStore = createStore(false);

/**
 * Notes that a part of the page could not be loaded. A browser that knows it is offline is not told the build
 * changed: the part simply could not be fetched, and the connection banner already says why.
 */
export function markStale(): void {
	if (globalThis.navigator?.onLine === false) return;
	staleBuildStore.set(true);
}

/**
 * Wraps a dynamic import for React.lazy: when it fails, the build is marked stale and `fallback` is rendered in the
 * module's place instead of an error. A later render does not try again; the reload the notice offers does.
 */
export function orStale<P extends object>(load: () => Promise<{ default: ComponentType<P> }>, fallback: ComponentType<P>): () => Promise<{ default: ComponentType<P> }> {
	return () =>
		load().catch(() => {
			markStale();
			return { default: fallback };
		});
}

/**
 * Vite dispatches `vite:preloadError` on window when a file that a dynamic import depends on fails to load (a chunk
 * or a stylesheet of the old build). The import's own rejection is still handled where it is awaited.
 */
export function watchForStaleBuild(target: EventTarget = globalThis): () => void {
	const onError = () => markStale();
	target.addEventListener("vite:preloadError", onError);
	return () => target.removeEventListener("vite:preloadError", onError);
}
