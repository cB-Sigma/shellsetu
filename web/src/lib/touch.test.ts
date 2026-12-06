import { describe, expect, it } from "vitest";
import { cellAt, distance, pinchFontSize, selectionSpan, type Grid } from "./touch";

const grid: Grid = { left: 10, top: 20, width: 800, height: 480, cols: 80, rows: 24 };

describe("cellAt", () => {
	it("finds the cell under a point", () => {
		expect(cellAt(grid, 10, 20)).toEqual({ col: 0, row: 0 });
		expect(cellAt(grid, 10 + 15, 20 + 25)).toEqual({ col: 1, row: 1 });
		expect(cellAt(grid, 10 + 799, 20 + 479)).toEqual({ col: 79, row: 23 });
	});
	it("clamps points outside the grid to its edge", () => {
		expect(cellAt(grid, -50, -50)).toEqual({ col: 0, row: 0 });
		expect(cellAt(grid, 5000, 5000)).toEqual({ col: 79, row: 23 });
	});
});

describe("selectionSpan", () => {
	it("covers both cells, in either order", () => {
		expect(selectionSpan({ col: 2, row: 5 }, { col: 6, row: 5 }, 80)).toEqual({ col: 2, row: 5, length: 5 });
		expect(selectionSpan({ col: 6, row: 5 }, { col: 2, row: 5 }, 80)).toEqual({ col: 2, row: 5, length: 5 });
	});
	it("runs across lines", () => {
		expect(selectionSpan({ col: 78, row: 1 }, { col: 1, row: 2 }, 80)).toEqual({ col: 78, row: 1, length: 4 });
		expect(selectionSpan({ col: 1, row: 3 }, { col: 78, row: 1 }, 80)).toEqual({ col: 78, row: 1, length: 84 });
	});
	it("is one cell for a press that did not move", () => {
		expect(selectionSpan({ col: 4, row: 4 }, { col: 4, row: 4 }, 80)).toEqual({ col: 4, row: 4, length: 1 });
	});
});

describe("pinch", () => {
	const range = { min: 9, max: 28 };
	it("scales the text size with the fingers' distance, rounded and within the range", () => {
		expect(distance({ x: 0, y: 0 }, { x: 3, y: 4 })).toBe(5);
		expect(pinchFontSize(14, 100, 150, range)).toBe(21);
		expect(pinchFontSize(14, 100, 50, range)).toBe(9);
		expect(pinchFontSize(14, 100, 400, range)).toBe(28);
		expect(pinchFontSize(14, 100, 103, range)).toBe(14);
		expect(pinchFontSize(14, 0, 100, range)).toBe(14);
	});
});
