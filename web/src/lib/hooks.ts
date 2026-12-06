import { useEffect, useRef, useSyncExternalStore } from "react";

const listeners = new Set<() => void>();
let timer: ReturnType<typeof setInterval> | null = null;
let now = Date.now();

function subscribe(listener: () => void): () => void {
	listeners.add(listener);
	if (!timer) {
		now = Date.now();
		timer = setInterval(() => {
			now = Date.now();
			for (const l of listeners) l();
		}, 1000);
	}
	return () => {
		listeners.delete(listener);
		if (listeners.size === 0 && timer) {
			clearInterval(timer);
			timer = null;
		}
	};
}

/** The current time (epoch ms), re-rendering once a second: one shared timer for every countdown on the page. */
export function useNow(): number {
	return useSyncExternalStore(subscribe, () => now);
}

/**
 * Calls `handler` for clicks and Escape outside `ref` while `active`. A click on `opener`, the button that shows and
 * hides what `ref` holds, is left to that button.
 */
export function useDismiss(ref: React.RefObject<HTMLElement | null>, active: boolean, handler: () => void, opener?: React.RefObject<HTMLElement | null>): void {
	const latest = useRef(handler);
	useEffect(() => {
		latest.current = handler;
	});
	useEffect(() => {
		if (!active) return;
		const onPointer = (event: PointerEvent) => {
			const target = event.target as Node;
			if (ref.current && !ref.current.contains(target) && !opener?.current?.contains(target)) latest.current();
		};
		const onKey = (event: KeyboardEvent) => {
			if (event.key === "Escape") {
				event.stopPropagation();
				latest.current();
			}
		};
		document.addEventListener("pointerdown", onPointer, true);
		document.addEventListener("keydown", onKey, true);
		return () => {
			document.removeEventListener("pointerdown", onPointer, true);
			document.removeEventListener("keydown", onKey, true);
		};
	}, [ref, active, opener]);
}

/**
 * Calls `handler` when `type` happens on the element itself and not on anything inside it: a press on a dialog's
 * backdrop, a click on the empty part of a bar. It is a shortcut for the pointer only, so whatever it does must also
 * be within reach of the keyboard (Esc, a button).
 */
export function useOwnEvent(ref: React.RefObject<HTMLElement | null>, type: "click" | "mousedown", handler: () => void): void {
	const latest = useRef(handler);
	useEffect(() => {
		latest.current = handler;
	});
	useEffect(() => {
		const element = ref.current;
		if (!element) return;
		const listener = (event: Event) => {
			if (event.target === element) latest.current();
		};
		element.addEventListener(type, listener);
		return () => element.removeEventListener(type, listener);
	}, [ref, type]);
}

export const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
/** "⌘" on Apple keyboards, "Ctrl" elsewhere. */
export const modKey = isMac ? "⌘" : "Ctrl";

function mediaQuery(query: string): MediaQueryList | null {
	return typeof matchMedia === "function" ? matchMedia(query) : null;
}

/** Whether a CSS media query matches, re-rendering when that changes. */
export function useMediaQuery(query: string): boolean {
	return useSyncExternalStore(
		listener => {
			const list = mediaQuery(query);
			list?.addEventListener("change", listener);
			return () => list?.removeEventListener("change", listener);
		},
		() => mediaQuery(query)?.matches ?? false,
	);
}
