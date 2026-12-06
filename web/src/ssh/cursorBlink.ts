/**
 * The blinking cursor under xterm.js's DOM renderer, blinked from a timer instead of xterm's CSS animation.
 *
 * xterm.js blinks the DOM renderer's cursor with an endless CSS animation, so the browser draws a frame 60 times a
 * second for as long as the terminal has the keyboard. A frame that is due is what makes Chromium hold back every task
 * that comes after a key until that frame is drawn (DeferRendererTasksAfterInput): the WebSocket message that carries
 * the key's echo among them, so each echo was drawn a frame later than it could be. Here the cursor's dark half is an
 * attribute on the terminal's element (styles/terminal.css, which also keeps xterm's animation off), with the same
 * look and rhythm: the browser draws a frame only when it switches, twice a second. While someone types the cursor
 * stays solid, until TYPING_PAUSE_MS after the last key (as in iTerm or VS Code), so no frame is due when the next key
 * comes. A key itself changes nothing on the page (that would ask for a frame right in the key's event): its echo,
 * moving the cursor, shows it, or SHOW_AFTER_KEY_MS later a timer does when no echo comes (a password prompt).
 *
 * Whether it blinks is the setting, unless the program in the terminal asked otherwise, read as xterm.js reads it:
 * DECSCUSR (`ESC [ n SP q`: odd n blinks, even n is steady, 0 goes back) first, then the blink mode (`ESC [ ? 12 h/l`).
 *
 * Under the WebGL renderer xterm.js blinks from a timer of its own, and this stays off.
 */

/** Each half of a blink, as long as each half of xterm's own CSS blink (1 s). */
export const BLINK_MS = 500;
/** How long after a key the cursor stays solid before it blinks again. */
export const TYPING_PAUSE_MS = 1000;
/** A key typed while the cursor is dark shows it this long after, when no echo has shown it before. */
export const SHOW_AFTER_KEY_MS = 100;
/** The attribute that hides the cursor, on the terminal's element. */
export const CURSOR_OFF = "data-cursor-off";

/**
 * What DECSCUSR (`ESC [ n SP q`) asks of the blink, from its parameters as xterm.js's parser hands them over (none
 * means 1, as xterm.js reads it): true blinks, false is steady, null goes back to the setting (0).
 */
export function decscusrBlink(params: readonly (number | number[])[]): boolean | null {
	const first = params.length === 0 ? 1 : params[0];
	const n = typeof first === "number" ? first : (first[0] ?? 1);
	if (n === 0) return null;
	return n % 2 === 1;
}

export class CursorBlink {
	private timer: ReturnType<typeof setTimeout> | null = null;
	private interval: ReturnType<typeof setInterval> | null = null;
	private showTimer: ReturnType<typeof setTimeout> | null = null;
	/** The setting, and whether this draws the blink at all (the DOM renderer). */
	private setting = false;
	private active = false;
	/** What the program asked for with DECSCUSR, and with the blink mode (?12); null: nothing. */
	private requested: boolean | null = null;
	private mode: boolean | null = null;
	private focused = false;
	/** Until when (Date.now()) the cursor stays solid: TYPING_PAUSE_MS after the last key. */
	private solidUntil = 0;

	constructor(private readonly element: HTMLElement) {}

	/** The blinking-cursor setting, and whether this renderer's cursor is blinked here (false under WebGL). */
	set(setting: boolean, active: boolean): void {
		// The setting, changed, overrides the blink mode, as it sets the same xterm.js option.
		if (setting !== this.setting) this.mode = null;
		this.setting = setting;
		this.active = active;
		this.restart();
	}

	/** The program's DECSCUSR: true blinks, false is steady, null takes it back (also a reset: DECSTR, RIS). */
	program(blink: boolean | null): void {
		this.requested = blink;
		this.restart();
	}

	/** The program set the blink mode (`ESC [ ? 12 h` or `l`): it stands in for the setting, as in xterm.js. */
	blinkMode(blink: boolean): void {
		this.mode = blink;
		this.restart();
	}

	focus(focused: boolean): void {
		this.focused = focused;
		this.restart();
	}

	/** Output moved the cursor: it shows, and blinks again BLINK_MS from now (or once typing has paused). */
	restart(): void {
		this.clearShowTimer();
		this.element.toggleAttribute(CURSOR_OFF, false);
		this.startOver(Math.max(BLINK_MS, this.solidUntil - Date.now()));
	}

	/**
	 * A key: the cursor blinks again only TYPING_PAUSE_MS after the last one. Nothing on the page changes now; a dark
	 * cursor is shown by the echo, or SHOW_AFTER_KEY_MS later by a timer that further keys do not put off.
	 */
	typed(): void {
		this.solidUntil = Date.now() + TYPING_PAUSE_MS;
		if (!this.element.hasAttribute(CURSOR_OFF)) {
			this.startOver(TYPING_PAUSE_MS);
			return;
		}
		this.stop();
		this.showTimer ??= setTimeout(() => {
			this.showTimer = null;
			this.restart();
		}, SHOW_AFTER_KEY_MS);
	}

	private get blinking(): boolean {
		return this.active && this.focused && (this.requested ?? this.mode ?? this.setting);
	}

	/** Blinks from `delay` from now on. */
	private startOver(delay: number): void {
		this.stop();
		if (!this.blinking) {
			this.element.toggleAttribute(CURSOR_OFF, false);
			return;
		}
		this.timer = setTimeout(() => {
			this.timer = null;
			this.element.toggleAttribute(CURSOR_OFF);
			this.interval = setInterval(() => this.element.toggleAttribute(CURSOR_OFF), BLINK_MS);
		}, delay);
	}

	private stop(): void {
		if (this.timer !== null) clearTimeout(this.timer);
		if (this.interval !== null) clearInterval(this.interval);
		this.timer = null;
		this.interval = null;
	}

	private clearShowTimer(): void {
		if (this.showTimer !== null) clearTimeout(this.showTimer);
		this.showTimer = null;
	}

	dispose(): void {
		this.stop();
		this.clearShowTimer();
	}
}
