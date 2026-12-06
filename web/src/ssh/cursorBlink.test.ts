import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BLINK_MS, CURSOR_OFF, CursorBlink, decscusrBlink, SHOW_AFTER_KEY_MS, TYPING_PAUSE_MS } from "./cursorBlink";

/** The one thing CursorBlink does to the terminal's element, counted. */
class FakeElement {
	readonly attributes = new Set<string>();
	changes = 0;
	toggleAttribute(name: string, force?: boolean): boolean {
		const on = force ?? !this.attributes.has(name);
		if (on !== this.attributes.has(name)) this.changes++;
		if (on) this.attributes.add(name);
		else this.attributes.delete(name);
		return on;
	}
	hasAttribute(name: string): boolean {
		return this.attributes.has(name);
	}
	get off(): boolean {
		return this.attributes.has(CURSOR_OFF);
	}
}

function blinking(enabled = true, focused = true) {
	const element = new FakeElement();
	const blink = new CursorBlink(element as unknown as HTMLElement);
	blink.set(enabled, true);
	blink.focus(focused);
	return { element, blink };
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("CursorBlink", () => {
	it("blinks from a timer while on and focused: one change per half, none in between", () => {
		const { element, blink } = blinking();
		expect(element.off).toBe(false);
		vi.advanceTimersByTime(BLINK_MS - 1);
		expect(element.changes).toBe(0);
		vi.advanceTimersByTime(1);
		expect(element.off).toBe(true);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(false);
		expect(element.changes).toBe(2);
		blink.dispose();
	});

	it("does not blink when the setting is off, nor without the keyboard, and shows the cursor then", () => {
		const off = blinking(false);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(off.element.changes).toBe(0);
		const unfocused = blinking(true, false);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(unfocused.element.changes).toBe(0);
		const blurred = blinking();
		vi.advanceTimersByTime(BLINK_MS);
		expect(blurred.element.off).toBe(true);
		blurred.blink.focus(false);
		expect(blurred.element.off).toBe(false);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(blurred.element.off).toBe(false);
	});

	it("does not blink under WebGL (xterm.js blinks it there)", () => {
		const element = new FakeElement();
		const blink = new CursorBlink(element as unknown as HTMLElement);
		blink.set(true, false);
		blink.focus(true);
		blink.program(true);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(element.changes).toBe(0);
	});

	it("a key typed while the cursor is dark and no echo comes shows it SHOW_AFTER_KEY_MS later, however fast the keys", () => {
		const { element, blink } = blinking();
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
		// A password prompt: keys every 30 ms, nothing echoed.
		for (let i = 0; i < 3; i++) {
			blink.typed();
			vi.advanceTimersByTime(30);
		}
		expect(element.off).toBe(true);
		vi.advanceTimersByTime(SHOW_AFTER_KEY_MS - 90);
		expect(element.off).toBe(false);
		// Solid while the keys go on, and TYPING_PAUSE_MS after the last one it blinks again.
		for (let i = 0; i < 10; i++) {
			blink.typed();
			vi.advanceTimersByTime(30);
		}
		expect(element.off).toBe(false);
		vi.advanceTimersByTime(TYPING_PAUSE_MS - 30);
		expect(element.off).toBe(true);
	});

	it("a key changes nothing on the page (no frame in the key's event); its echo shows the cursor", () => {
		const { element, blink } = blinking();
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
		const changes = element.changes;
		blink.typed();
		expect(element.changes).toBe(changes);
		blink.restart();
		expect(element.off).toBe(false);
	});

	it("stays solid while typing, and blinks again TYPING_PAUSE_MS after the last key", () => {
		const { element, blink } = blinking();
		for (let i = 0; i < 10; i++) {
			blink.typed();
			vi.advanceTimersByTime(100);
			// The echo.
			blink.restart();
			vi.advanceTimersByTime(200);
		}
		expect(element.changes).toBe(0);
		// The last key was 300 ms ago, its echo 200 ms ago.
		vi.advanceTimersByTime(TYPING_PAUSE_MS - 300 - 1);
		expect(element.off).toBe(false);
		vi.advanceTimersByTime(1);
		expect(element.off).toBe(true);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(false);
	});

	it("output at the cursor shows it and starts the blink over", () => {
		const { element, blink } = blinking();
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
		blink.restart();
		expect(element.off).toBe(false);
		vi.advanceTimersByTime(BLINK_MS - 1);
		expect(element.off).toBe(false);
		vi.advanceTimersByTime(1);
		expect(element.off).toBe(true);
	});
});

describe("the program's requests (DECSCUSR, the blink mode)", () => {
	it("reads DECSCUSR as xterm.js does: odd blinks, even is steady, 0 is the setting's, none is 1", () => {
		expect([1, 2, 3, 4, 5, 6].map(n => decscusrBlink([n]))).toEqual([true, false, true, false, true, false]);
		expect(decscusrBlink([0])).toBeNull();
		expect(decscusrBlink([])).toBe(true);
		expect(decscusrBlink([[6]])).toBe(false);
	});

	it("a steady cursor (ESC [ 2 q, ESC [ 6 q) stops the blink; 0 brings the setting back", () => {
		const { element, blink } = blinking();
		blink.program(false);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(element.changes).toBe(0);
		blink.program(null);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
	});

	it("a blinking cursor (ESC [ 5 q) blinks with the setting off, from the timer", () => {
		const { element, blink } = blinking(false);
		blink.program(true);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(false);
	});

	it("the blink mode stands in for the setting, DECSCUSR before it, and changing the setting takes it back", () => {
		const { element, blink } = blinking(false);
		blink.blinkMode(true);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
		blink.program(false);
		expect(element.off).toBe(false);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(element.off).toBe(false);
		blink.program(null);
		vi.advanceTimersByTime(BLINK_MS);
		expect(element.off).toBe(true);
		blink.set(true, true);
		blink.set(false, true);
		vi.advanceTimersByTime(BLINK_MS * 4);
		expect(element.off).toBe(false);
	});
});
