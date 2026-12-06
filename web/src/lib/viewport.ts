/**
 * The phone layout: when it applies, and how much of the screen the page really has. On a phone the browser's own
 * bars come and go and the on-screen keyboard covers the bottom of the page without the layout knowing; the visual
 * viewport (window.visualViewport) is what is actually visible. Its height and offset are written to the root element
 * as --app-height and --app-top, which size the page wherever an on-screen keyboard can come up (styles/mobile.css:
 * touch screens in either layout, the phone layout, the key bar switched on), so the terminal shrinks above the
 * keyboard (its ResizeObserver refits it) and the key bar stays on top of it instead of both being hidden under it.
 */

/**
 * The phone layout (sidebar as a drawer, larger touch targets, sheets for dialogs): narrow screens, and touch screens
 * too short for the desktop layout (a phone in landscape). The same query is in styles/mobile.css.
 */
export const MOBILE_QUERY = "(max-width: 700px), (pointer: coarse) and (max-height: 500px)";

/** A touch screen as the primary pointer: where the key bar is shown by default. */
export const TOUCH_QUERY = "(pointer: coarse)";

/** Less than this between the layout and the visible height is browser chrome, not a keyboard. */
export const KEYBOARD_MIN_HEIGHT = 120;

export interface VisualViewportLike {
	height: number;
	offsetTop: number;
	scale: number;
}

export interface ViewportBox {
	/** CSS pixels of page that are visible. */
	height: number;
	/** How far the visible part is scrolled down the layout (iOS does this while the keyboard is open). */
	top: number;
	/** CSS pixels of layout below the visible part (under the keyboard, on iOS): where a sheet's bottom goes. */
	bottom: number;
	/** The on-screen keyboard (or anything else as tall) covers part of the layout. */
	keyboard: boolean;
}

/**
 * The visible box. A page zoomed in with two fingers has a small visual viewport too, but nothing covers it: then the
 * layout's own height counts. `fullHeight`: the tallest the layout has been at this width; where the keyboard shrinks
 * the layout itself (Android with interactive-widget=resizes-content) that is how the keyboard is noticed.
 */
export function viewportBox(visual: VisualViewportLike | null | undefined, layoutHeight: number, fullHeight = layoutHeight): ViewportBox {
	const layout = Math.round(layoutHeight);
	if (!visual || visual.scale > 1.01 || visual.height <= 0) return { height: layout, top: 0, bottom: 0, keyboard: false };
	const height = Math.round(Math.min(visual.height, layoutHeight));
	const top = Math.min(layout - height, Math.max(0, Math.round(visual.offsetTop)));
	return { height, top, bottom: layout - height - top, keyboard: Math.max(layout, fullHeight) - height >= KEYBOARD_MIN_HEIGHT };
}

/** Writes a box to the root element: --app-height, --app-top, --app-bottom, and data-keyboard while it is open. */
export function applyViewportBox(root: HTMLElement, box: ViewportBox): void {
	root.style.setProperty("--app-height", `${box.height}px`);
	root.style.setProperty("--app-top", `${box.top}px`);
	root.style.setProperty("--app-bottom", `${box.bottom}px`);
	if (box.keyboard) root.dataset.keyboard = "open";
	else delete root.dataset.keyboard;
}

/** Whether an element takes typed text (the terminal's own input is a textarea). */
export function takesText(element: Element | null): boolean {
	if (!element) return false;
	if (element.tagName === "TEXTAREA" || element.tagName === "SELECT") return true;
	if (element.tagName === "INPUT") return !["button", "checkbox", "radio", "range", "submit", "reset", "file", "color"].includes((element as HTMLInputElement).type);
	return (element as HTMLElement).isContentEditable === true;
}

/** Keeps the root element's box in step with the visible part of the page. Returns the function that stops it. */
export function followViewport(win: Window = window): () => void {
	const root = win.document.documentElement;
	const visual = win.visualViewport;
	let frame = 0;
	/** The tallest layout seen per width: a phone turned round has another. */
	const tallest = new Map<number, number>();
	const update = () => {
		frame = 0;
		const full = Math.max(tallest.get(win.innerWidth) ?? 0, win.innerHeight);
		tallest.set(win.innerWidth, full);
		const box = viewportBox(visual, win.innerHeight, full);
		// Only something that takes text brings up a keyboard: a shorter window is not one.
		applyViewportBox(root, { ...box, keyboard: box.keyboard && takesText(win.document.activeElement) });
	};
	// Many events arrive per frame while the keyboard slides in: one update per frame.
	const schedule = () => {
		if (!frame) frame = win.requestAnimationFrame(update);
	};
	update();
	const sources: [EventTarget | null, string][] = [
		[visual, "resize"],
		[visual, "scroll"],
		[win, "resize"],
		[win, "orientationchange"],
		[win, "focusin"],
		[win, "focusout"],
	];
	for (const [target, type] of sources) target?.addEventListener(type, schedule);
	return () => {
		if (frame) win.cancelAnimationFrame(frame);
		for (const [target, type] of sources) target?.removeEventListener(type, schedule);
	};
}
