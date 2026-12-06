/**
 * A finger on a terminal: a tap focuses it (which brings up the phone's keyboard), a long press or "Select" mode
 * selects text by dragging, two fingers pinch the text size. Scrolling the scrollback with one finger is left to
 * xterm.js, which does it itself on touch screens. Nothing here sends anything to the shell.
 */
import type { Terminal } from "@xterm/xterm";
import { FONT_SIZE } from "../lib/settings";
import { createStore } from "../lib/store";
import { cellAt, distance, LONG_PRESS_MS, pinchFontSize, selectionSpan, TAP_SLOP, type Cell, type Grid } from "../lib/touch";

export interface TouchHooks {
	focus(): void;
	fontSize(): number;
	setFontSize(size: number): void;
	/**
	 * Whether two fingers change the text size: only where touch is the primary pointer. On a laptop with a touch
	 * screen two fingers are left to the browser (its own zoom), as they are everywhere else on the page.
	 */
	pinches(): boolean;
	/** A selection was made by touch. */
	selected(): void;
}

export interface TouchState {
	/** Select mode: one finger selects instead of scrolling. */
	selecting: boolean;
	hasSelection: boolean;
}

type Gesture =
	| { kind: "none" }
	| { kind: "press"; x: number; y: number; at: number; moved: boolean }
	| { kind: "select"; anchor: Cell }
	| { kind: "pinch"; size: number; distance: number };

const point = (touch: Touch) => ({ x: touch.clientX, y: touch.clientY });

export class TerminalTouch {
	readonly store = createStore<TouchState>({ selecting: false, hasSelection: false });
	private gesture: Gesture = { kind: "none" };
	private longPress: ReturnType<typeof setTimeout> | null = null;
	private readonly listeners: [keyof HTMLElementEventMap, (event: TouchEvent) => void][] = [
		["touchstart", event => this.start(event)],
		["touchmove", event => this.move(event)],
		["touchend", event => this.end(event)],
		["touchcancel", () => this.cancel()],
	];

	constructor(
		private readonly term: Terminal,
		private readonly element: HTMLElement,
		private readonly hooks: TouchHooks,
	) {
		// The capture phase comes before xterm.js's own touch handling (on the document), which a selection or a pinch
		// stops so that the terminal does not scroll under the finger as well.
		for (const [type, listener] of this.listeners) element.addEventListener(type, listener as EventListener, { capture: true, passive: false });
		term.onSelectionChange(() => this.store.patch({ hasSelection: term.hasSelection() }));
	}

	setSelecting(selecting: boolean): void {
		if (!selecting) this.term.clearSelection();
		this.store.patch({ selecting });
	}

	dispose(): void {
		this.clearLongPress();
		for (const [type, listener] of this.listeners) this.element.removeEventListener(type, listener as EventListener, { capture: true });
	}

	private grid(): Grid | null {
		const screen = this.element.querySelector<HTMLElement>(".xterm-screen");
		if (!screen) return null;
		const box = screen.getBoundingClientRect();
		return { left: box.left, top: box.top, width: box.width, height: box.height, cols: this.term.cols, rows: this.term.rows };
	}

	/** The buffer cell under a point (the screen row plus the first line in view). */
	private cell(x: number, y: number): Cell | null {
		const grid = this.grid();
		if (!grid) return null;
		const at = cellAt(grid, x, y);
		return { col: at.col, row: at.row + this.term.buffer.active.viewportY };
	}

	private own(event: TouchEvent): void {
		event.preventDefault();
		event.stopPropagation();
	}

	private start(event: TouchEvent): void {
		this.clearLongPress();
		if (event.touches.length === 2) {
			if (!this.hooks.pinches()) {
				this.gesture = { kind: "none" };
				return;
			}
			this.gesture = { kind: "pinch", size: this.hooks.fontSize(), distance: distance(point(event.touches[0]), point(event.touches[1])) };
			this.own(event);
			return;
		}
		if (event.touches.length !== 1) return;
		const { x, y } = point(event.touches[0]);
		if (this.store.get().selecting) {
			this.beginSelection(x, y);
			this.own(event);
			return;
		}
		this.gesture = { kind: "press", x, y, at: Date.now(), moved: false };
		this.longPress = setTimeout(() => {
			this.longPress = null;
			// Held still: select from here (the "Select" button on the key bar shows it is on, and turns it off).
			this.store.patch({ selecting: true });
			this.beginSelection(x, y);
		}, LONG_PRESS_MS);
	}

	private beginSelection(x: number, y: number): void {
		const anchor = this.cell(x, y);
		if (!anchor) return;
		this.gesture = { kind: "select", anchor };
		this.term.select(anchor.col, anchor.row, 1);
	}

	private move(event: TouchEvent): void {
		const gesture = this.gesture;
		if (gesture.kind === "pinch" && event.touches.length === 2) {
			this.own(event);
			const size = pinchFontSize(gesture.size, gesture.distance, distance(point(event.touches[0]), point(event.touches[1])), FONT_SIZE);
			if (size !== this.hooks.fontSize()) this.hooks.setFontSize(size);
		} else if (gesture.kind === "select") {
			this.own(event);
			const { x, y } = point(event.touches[0]);
			const to = this.cell(x, y);
			if (!to) return;
			const span = selectionSpan(gesture.anchor, to, this.term.cols);
			this.term.select(span.col, span.row, span.length);
		} else if (gesture.kind === "press" && distance(gesture, point(event.touches[0])) > TAP_SLOP) {
			// A swipe: xterm.js scrolls.
			gesture.moved = true;
			this.clearLongPress();
		}
	}

	private end(event: TouchEvent): void {
		this.clearLongPress();
		const gesture = this.gesture;
		if (gesture.kind === "pinch") {
			this.own(event);
			if (event.touches.length === 0) this.gesture = { kind: "none" };
			return;
		}
		this.gesture = { kind: "none" };
		if (gesture.kind === "select") {
			this.own(event);
			if (this.term.hasSelection()) this.hooks.selected();
		} else if (gesture.kind === "press" && !gesture.moved && Date.now() - gesture.at < LONG_PRESS_MS) {
			// A tap: the focus has to move inside the touch itself, or a phone does not show its keyboard.
			this.hooks.focus();
		}
	}

	private cancel(): void {
		this.clearLongPress();
		this.gesture = { kind: "none" };
	}

	private clearLongPress(): void {
		if (this.longPress) clearTimeout(this.longPress);
		this.longPress = null;
	}
}
