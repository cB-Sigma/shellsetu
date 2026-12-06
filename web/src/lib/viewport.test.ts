import { describe, expect, it } from "vitest";
import { applyViewportBox, KEYBOARD_MIN_HEIGHT, takesText, viewportBox } from "./viewport";

describe("viewportBox", () => {
	it("is the layout without a visual viewport", () => {
		expect(viewportBox(null, 800)).toEqual({ height: 800, top: 0, bottom: 0, keyboard: false });
	});

	it("is the visible part, and no keyboard for the browser's own bars", () => {
		expect(viewportBox({ height: 760, offsetTop: 0, scale: 1 }, 800)).toEqual({ height: 760, top: 0, bottom: 40, keyboard: false });
	});

	it("notices a keyboard that covers the layout (iOS), with where the visible part is", () => {
		expect(viewportBox({ height: 450, offsetTop: 200, scale: 1 }, 800)).toEqual({ height: 450, top: 200, bottom: 150, keyboard: true });
		expect(viewportBox({ height: 800 - KEYBOARD_MIN_HEIGHT, offsetTop: 0, scale: 1 }, 800).keyboard).toBe(true);
		expect(viewportBox({ height: 801 - KEYBOARD_MIN_HEIGHT, offsetTop: 0, scale: 1 }, 800).keyboard).toBe(false);
	});

	it("notices a keyboard that shrinks the layout itself (Android) from the tallest layout seen", () => {
		expect(viewportBox({ height: 420, offsetTop: 0, scale: 1 }, 420, 780)).toEqual({ height: 420, top: 0, bottom: 0, keyboard: true });
		expect(viewportBox({ height: 780, offsetTop: 0, scale: 1 }, 780, 780).keyboard).toBe(false);
	});

	it("keeps the layout for a page zoomed in with two fingers", () => {
		expect(viewportBox({ height: 300, offsetTop: 120, scale: 2.5 }, 800)).toEqual({ height: 800, top: 0, bottom: 0, keyboard: false });
	});

	it("rounds, and keeps the box inside the layout", () => {
		expect(viewportBox({ height: 450.4, offsetTop: 400.6, scale: 1 }, 800)).toEqual({ height: 450, top: 350, bottom: 0, keyboard: true });
		expect(viewportBox({ height: 900, offsetTop: -5, scale: 1 }, 800)).toEqual({ height: 800, top: 0, bottom: 0, keyboard: false });
	});
});

describe("applyViewportBox", () => {
	it("writes the box to the root's custom properties and the keyboard to data-keyboard", () => {
		const properties = new Map<string, string>();
		const setProperty = (name: string, value: string) => {
			properties.set(name, value);
		};
		const root = { style: { setProperty }, dataset: {} as Record<string, string> } as unknown as HTMLElement;
		applyViewportBox(root, { height: 450, top: 200, bottom: 150, keyboard: true });
		expect(Object.fromEntries(properties)).toEqual({ "--app-height": "450px", "--app-top": "200px", "--app-bottom": "150px" });
		expect(root.dataset.keyboard).toBe("open");
		applyViewportBox(root, { height: 800, top: 0, bottom: 0, keyboard: false });
		expect(root.dataset.keyboard).toBeUndefined();
		expect(properties.get("--app-height")).toBe("800px");
	});
});

describe("takesText", () => {
	const element = (tagName: string, extra: Record<string, unknown> = {}) => ({ tagName, ...extra }) as unknown as Element;
	it("is true for text fields and the terminal's textarea, false for buttons and checkboxes", () => {
		expect(takesText(element("TEXTAREA"))).toBe(true);
		expect(takesText(element("INPUT", { type: "search" }))).toBe(true);
		expect(takesText(element("INPUT", { type: "password" }))).toBe(true);
		expect(takesText(element("INPUT", { type: "checkbox" }))).toBe(false);
		expect(takesText(element("BUTTON"))).toBe(false);
		expect(takesText(element("DIV", { isContentEditable: true }))).toBe(true);
		expect(takesText(null)).toBe(false);
	});
});
