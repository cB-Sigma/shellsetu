/**
 * Touch on the terminal, the arithmetic part (ssh/terminalTouch.ts does the listening): which cell a finger is on, the
 * selection between two cells, what a pinch makes of the text size, and whether a touch was a tap. Scrolling the
 * scrollback with a finger is xterm.js's own.
 */

export interface Grid {
	/** The terminal's screen element, in client coordinates. */
	left: number;
	top: number;
	width: number;
	height: number;
	cols: number;
	rows: number;
}

export interface Cell {
	col: number;
	/** The row on screen, 0 at the top. */
	row: number;
}

/** The cell under a point, clamped to the grid. */
export function cellAt(grid: Grid, x: number, y: number): Cell {
	const clamp = (value: number, max: number) => Math.min(max, Math.max(0, value));
	const col = clamp(Math.floor(((x - grid.left) / Math.max(1, grid.width)) * grid.cols), grid.cols - 1);
	const row = clamp(Math.floor(((y - grid.top) / Math.max(1, grid.height)) * grid.rows), grid.rows - 1);
	return { col, row };
}

/**
 * The arguments of xterm's `select(column, row, length)` for the text from one cell to another, both included, in
 * either order. Rows are buffer rows (the screen row plus the viewport's first line).
 */
export function selectionSpan(from: Cell, to: Cell, cols: number): { col: number; row: number; length: number } {
	const [start, end] = from.row * cols + from.col <= to.row * cols + to.col ? [from, to] : [to, from];
	return { col: start.col, row: start.row, length: (end.row - start.row) * cols + end.col - start.col + 1 };
}

export function distance(a: { x: number; y: number }, b: { x: number; y: number }): number {
	return Math.hypot(a.x - b.x, a.y - b.y);
}

/** The text size for a pinch that started at `startDistance` with `startSize` and is now `currentDistance` apart. */
export function pinchFontSize(startSize: number, startDistance: number, currentDistance: number, range: { min: number; max: number }): number {
	if (startDistance <= 0) return startSize;
	return Math.min(range.max, Math.max(range.min, Math.round((startSize * currentDistance) / startDistance)));
}

/** How far a finger may move, in CSS pixels, and still be a tap (or a long press). */
export const TAP_SLOP = 10;
/** How long a finger rests before a press becomes a long press (which starts a selection). */
export const LONG_PRESS_MS = 450;
