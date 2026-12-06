/**
 * One terminal tab: an xterm.js Terminal that lives as long as the tab does, on the SSH connection and the state
 * machine every tab has (base.ts: connect steps, host key questions, auto-reconnect).
 *
 * Terminal output never passes through React: chunks go from the SSH client straight into term.write, with watermark
 * flow control. React only sees the small SessionState below.
 */
import type { IdentityRef } from "../lib/identityRef";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { Unicode11Addon } from "@xterm/addon-unicode11";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
// After xterm's own stylesheet, which it adjusts.
import "../styles/terminal.css";
import type { Target } from "../api";
import { formatClock } from "../lib/format";
import { isMac } from "../lib/hooks";
import { currentTheme, FONT_SIZE, settingsStore, updateSettings } from "../lib/settings";
import { insertRoute, keySequence, modifyText, ModifierLatch, terminalDataRoute, type BarKey } from "../lib/keys";
import { matchShortcut, type ShortcutId } from "../lib/shortcuts";
import { classifyPaste, pasteNeedsConfirm, pastePreview } from "../lib/terminalText";
import { keychainService, keychainUsable } from "../keychain/store";
import { AiAssist, aiOn, assistConfigStore, newAssistHandle } from "../suggest/ai";
import { TerminalAssist } from "../suggest/assist";
import { confirm, toast } from "../ui";
import { BaseSession, type ConnectionShape } from "./base";
import { FlowControl } from "./flowControl";
import type { LoginMethod } from "./login";
import { TERMINAL_FONT, terminalTheme } from "./terminalTheme";
import { TerminalTouch } from "./terminalTouch";
import { CursorBlink, decscusrBlink } from "./cursorBlink";
import { TOUCH_QUERY } from "../lib/viewport";

export type { HostKeyPrompt, SessionState, SessionStatus } from "./base";

const encoder = new TextEncoder();

/** Resolves once the terminal font can be measured, so the first fit uses the real cell size. */
let fonts: Promise<void> | null = null;
export function terminalFontsReady(): Promise<void> {
	fonts ??= (async () => {
		if (typeof document === "undefined" || !document.fonts) return;
		const size = settingsStore.get().fontSize;
		const wanted = [`${size}px "JetBrains Mono"`, `bold ${size}px "JetBrains Mono"`, `italic ${size}px "JetBrains Mono"`];
		const loaded = Promise.all(wanted.map(font => document.fonts.load(font))).catch(() => undefined);
		// A font that cannot be fetched must not hold the terminal back: the fallback stack takes over.
		await Promise.race([loaded, new Promise(resolve => setTimeout(resolve, 2500))]);
	})();
	return fonts;
}

/**
 * True when WebGL2 runs on a GPU. On a software rasteriser (no GPU, some VMs and remote desktops) the WebGL renderer
 * is several times slower than xterm's DOM renderer, so it is only used with real hardware behind it.
 */
let hardwareWebGL: boolean | null = null;
function hasHardwareWebGL(): boolean {
	if (hardwareWebGL === null) {
		try {
			const context = document.createElement("canvas").getContext("webgl2", { failIfMajorPerformanceCaveat: true });
			// Not every browser honours the caveat flag, so also look at what the renderer says it is.
			const info = context?.getExtension("WEBGL_debug_renderer_info");
			const renderer = context && info ? String(context.getParameter(info.UNMASKED_RENDERER_WEBGL)) : "";
			hardwareWebGL = context !== null && !/swiftshader|llvmpipe|softpipe|software|basic render/i.test(renderer);
			context?.getExtension("WEBGL_lose_context")?.loseContext();
		} catch {
			hardwareWebGL = false;
		}
	}
	return hardwareWebGL;
}

export class Session extends BaseSession {
	readonly kind = "terminal";
	/** The element the terminal renders into; moved into the page by mount(). */
	readonly element = document.createElement("div");
	readonly term: Terminal;
	readonly search = new SearchAddon();
	readonly flow = new FlowControl(paused => this.connection?.setPaused(paused));
	/** Autocomplete and the keychain at password prompts (suggest/assist.ts). */
	readonly assist: TerminalAssist;
	/** AI suggestions (suggest/ai.ts): its panel, and the name the relay knows this tab's connections by. */
	readonly ai: AiAssist;
	readonly assistHandle = newAssistHandle();
	/** The key bar's sticky Ctrl and Alt (components/KeyBar.tsx), which also apply to the next key typed. */
	readonly modifiers = new ModifierLatch();
	/** Tap to focus, select by touch, pinch for the text size (terminalTouch.ts). */
	readonly touch: TerminalTouch;

	private readonly fit = new FitAddon();
	/** The blinking cursor under the DOM renderer (cursorBlink.ts); xterm.js blinks it itself under WebGL. */
	private readonly blink = new CursorBlink(this.element);
	/** The WebGL renderer draws the terminal (only where there is a GPU); otherwise xterm.js's DOM renderer does. */
	private webgl = false;
	private opened = false;
	private fitTimer: ReturnType<typeof setTimeout> | null = null;
	private observer: ResizeObserver | null = null;
	private lastWidth = 0;
	private bellTimer: ReturnType<typeof setTimeout> | null = null;
	/** Chunks handed to term.write that it has not parsed yet. */
	private writesPending = 0;
	/** Above 0 while the page itself is putting input through xterm.js (ownInput): the gate lets it through. */
	private ownInputDepth = 0;
	/** Input held back by the gate whose paste question is open. */
	private held: string | null = null;
	private readonly inputListeners = new Set<(data: string) => void>();
	/** Typed into the shell the first time it is up ("Open terminal here"), then forgotten. */
	private startWith: string | null;

	/**
	 * `restored`, `login`, `password`, `identity`: see BaseSession. `startWith`: keystrokes for the first shell of this tab, already made safe to type
	 * (lib/terminalText.ts).
	 */
	constructor(target: Target, user: string, options: { restored?: boolean; startWith?: string; login?: LoginMethod; password?: string; identity?: IdentityRef | null; port?: number | null } = {}) {
		super(target, user, options);
		this.startWith = options.startWith ?? null;
		const settings = settingsStore.get();
		this.element.className = "terminal-host";
		this.term = new Terminal({
			allowProposedApi: true,
			fontFamily: TERMINAL_FONT,
			fontSize: settings.fontSize,
			lineHeight: 1.25,
			letterSpacing: 0,
			// The DOM renderer's blink is an endless CSS animation: CursorBlink blinks it instead (applyCursorBlink).
			cursorBlink: false,
			cursorStyle: settings.cursorStyle,
			cursorWidth: 2,
			cursorInactiveStyle: "outline",
			scrollback: settings.scrollback,
			macOptionIsMeta: true,
			minimumContrastRatio: 1,
			drawBoldTextInBrightColors: false,
			theme: terminalTheme(currentTheme()),
		});
		this.showCursorColour();
		this.store.patch({ cols: this.term.cols, rows: this.term.rows });

		this.term.loadAddon(this.fit);
		this.term.loadAddon(this.search);
		this.term.loadAddon(new Unicode11Addon());
		this.term.unicode.activeVersion = "11";
		this.term.loadAddon(
			new WebLinksAddon((_event, uri) => {
				if (/^https?:\/\//i.test(uri)) window.open(uri, "_blank", "noopener,noreferrer");
			}),
		);

		this.term.onData(data => this.fromTerminal(data));
		this.term.onCursorMove(() => this.blink.restart());
		this.followCursorRequests();
		this.term.onBinary(data => this.connection?.write(Uint8Array.from(data, ch => ch.codePointAt(0) ?? 0)));
		this.term.onResize(({ cols, rows }) => {
			this.store.patch({ cols, rows });
			this.connection?.resize(cols, rows);
		});
		this.term.attachCustomKeyEventHandler(event => this.handleKey(event));
		this.assist = new TerminalAssist({
			term: this.term,
			element: this.element,
			send: text => this.send(text),
			onInput: listener => this.onInput(listener),
			exec: (lookup, options) => this.exec(lookup, options),
			outputPending: () => this.writesPending > 0,
			notify: message => toast(message),
			keychainService: () => keychainService(),
		});
		this.ai = new AiAssist({
			handle: this.assistHandle,
			source: () => this.assist.aiSource(),
			insert: command => this.assist.insertCommand(command),
			holdEnter: () => this.assist.holdEnter(),
			focus: () => this.focus(),
			copy: async text => {
				try {
					await navigator.clipboard.writeText(text);
					return true;
				} catch {
					return false;
				}
			},
		});
		// The AI panel opens at the cursor: the assist keeps its place up to date while the panel is open.
		this.ai.store.subscribe(() => this.assist.wantCursor(this.ai.state.open));
		this.term.onBell(() => this.ring());
		this.touch = new TerminalTouch(this.term, this.element, {
			focus: () => this.focus(),
			fontSize: () => settingsStore.get().fontSize,
			setFontSize: fontSize => updateSettings({ fontSize }),
			pinches: () => window.matchMedia(TOUCH_QUERY).matches,
			selected: () => {
				if (settingsStore.get().copyOnSelect) void this.copySelection();
			},
		});
		this.listenForModifiedKeys();
		this.releaseModifiersOnPicker();
		// Copy on select waits for the mouse button: the selection changes on every cell the pointer crosses.
		this.element.addEventListener("mouseup", () => {
			if (settingsStore.get().copyOnSelect && this.term.hasSelection()) void this.copySelection();
		});
		// Every paste the browser delivers (Ctrl+Shift+V, ⌘V, the browser's menu) goes through paste() below instead of
		// straight into xterm: the capture phase comes before xterm's own listener on its textarea.
		this.element.addEventListener(
			"paste",
			event => {
				event.preventDefault();
				event.stopPropagation();
				void this.paste(event.clipboardData?.getData("text/plain") ?? "");
			},
			true,
		);
		// The capture phase comes before xterm's own handler, which would otherwise select the word under the pointer.
		this.element.addEventListener(
			"contextmenu",
			event => {
				if (settingsStore.get().rightClick !== "paste") return;
				event.preventDefault();
				event.stopPropagation();
				void this.pasteClipboard();
			},
			true,
		);
	}

	// --- terminal ---

	/** Puts the terminal into `container`; the first call also opens it and starts connecting. */
	async mount(container: HTMLElement): Promise<void> {
		container.append(this.element);
		if (this.opened) {
			this.fitNow();
			return;
		}
		await terminalFontsReady();
		if (this.disposed || this.opened || !this.element.isConnected) return;
		this.opened = true;
		this.term.open(this.element);
		this.watchFocus();
		this.enableWebGL();
		this.observer = new ResizeObserver(() => this.scheduleFit());
		this.observer.observe(this.element);
		this.fitNow();
		this.start();
	}

	/** The GPU renderer is loaded only where there is a GPU; everything else keeps xterm's DOM renderer. */
	private enableWebGL(): void {
		if (!hasHardwareWebGL()) return;
		import("@xterm/addon-webgl").then(
			({ WebglAddon }) => {
				if (this.disposed) return;
				try {
					const webgl = new WebglAddon();
					// A lost context (GPU reset, too many contexts) leaves a blank canvas: drop back to the DOM renderer.
					webgl.onContextLoss(() => {
						webgl.dispose();
						this.webgl = false;
						this.applyCursorBlink();
					});
					this.term.loadAddon(webgl);
					this.webgl = true;
					this.applyCursorBlink();
				} catch {
					// WebGL2 could not be set up after all.
				}
			},
			() => undefined,
		);
	}

	private scheduleFit(): void {
		const width = this.element.clientWidth;
		const wasHidden = this.lastWidth === 0;
		this.lastWidth = width;
		if (width === 0) return;
		if (this.fitTimer) clearTimeout(this.fitTimer);
		if (wasHidden) {
			// The tab just became visible: fit before the next paint instead of after the debounce.
			this.fitNow();
			return;
		}
		this.fitTimer = setTimeout(() => this.fitNow(), 50);
	}

	/** Resizes the grid to the element, and tells the server only when cols or rows really changed. */
	fitNow(): void {
		this.fitTimer = null;
		if (!this.opened || this.element.clientWidth === 0 || this.element.clientHeight === 0) return;
		const size = this.fit.proposeDimensions();
		if (!size || !Number.isFinite(size.cols) || !Number.isFinite(size.rows)) return;
		const cols = Math.max(2, size.cols);
		const rows = Math.max(1, size.rows);
		if (cols !== this.term.cols || rows !== this.term.rows) this.term.resize(cols, rows);
	}

	focus(): void {
		if (this.opened) this.term.focus();
	}

	/** Brings the terminal in line with the settings (and the theme in effect) after either changed. */
	override applySettings(): void {
		const settings = settingsStore.get();
		const options = this.term.options;
		options.theme = terminalTheme(currentTheme());
		this.showCursorColour();
		options.cursorStyle = settings.cursorStyle;
		this.applyCursorBlink();
		options.scrollback = settings.scrollback;
		if (options.fontSize !== settings.fontSize) {
			options.fontSize = settings.fontSize;
			this.fitNow();
		}
		this.assist.refresh();
	}

	/** The theme's cursor colour, for the dark half of the cursor's blink (styles/terminal.css). */
	private showCursorColour(): void {
		const colour = this.term.options.theme?.cursor;
		if (colour) this.element.style.setProperty("--term-cursor", colour);
	}

	/** The blinking cursor setting, by whichever renderer draws the terminal (see blink). */
	private applyCursorBlink(): void {
		const on = settingsStore.get().cursorBlink;
		this.term.options.cursorBlink = on && this.webgl;
		this.blink.set(on, !this.webgl);
	}

	/**
	 * What the program in the terminal asks of the cursor's blink, as xterm.js itself reads it, for CursorBlink: DECSCUSR
	 * (`ESC [ n SP q`, as neovim and vi modes send it), the blink mode (`ESC [ ? 12 h/l`), and the resets that undo
	 * both (DECSTR, RIS). Every handler returns false: xterm.js still handles the sequence (the cursor's shape, and its
	 * blink under WebGL).
	 */
	private followCursorRequests(): void {
		const { parser } = this.term;
		const mode12 = (params: (number | number[])[], on: boolean) => {
			if (params.includes(12)) this.blink.blinkMode(on);
			return false;
		};
		const reset = () => {
			this.blink.program(null);
			return false;
		};
		parser.registerCsiHandler({ intermediates: " ", final: "q" }, params => {
			this.blink.program(decscusrBlink(params));
			return false;
		});
		parser.registerCsiHandler({ prefix: "?", final: "h" }, params => mode12(params, true));
		parser.registerCsiHandler({ prefix: "?", final: "l" }, params => mode12(params, false));
		parser.registerCsiHandler({ intermediates: "!", final: "p" }, reset);
		parser.registerEscHandler({ final: "c" }, reset);
	}

	/** The cursor blinks only while the terminal has the keyboard (xterm.js draws an outline otherwise). */
	private watchFocus(): void {
		const input = this.term.textarea;
		if (!input) return;
		input.addEventListener("focus", () => this.blink.focus(true));
		input.addEventListener("blur", () => this.blink.focus(false));
		this.blink.focus(document.activeElement === input);
		this.applyCursorBlink();
	}

	/**
	 * Keys the app keeps for itself never reach the shell. Most are acted on by the app's window-level handler (see
	 * App.tsx); the ones that only make sense inside a terminal are handled here.
	 */
	private handleKey(event: KeyboardEvent): boolean {
		// What autocomplete or the password offer shows takes its keys first (and only while it is shown).
		if (this.assist.handleKey(event)) return false;
		const shortcut = matchShortcut(event, isMac);
		if (!shortcut) return true;
		// Without a keychain the shortcut is not the app's: the key goes on to the shell (with a sign-in hint where the
		// service has a keychain the person cannot use yet).
		if (shortcut.id === "keychainPassword" && !keychainUsable()) {
			if (event.type === "keydown") this.assist.openPicker();
			return true;
		}
		// With AI suggestions off the chord is not the app's either.
		if (shortcut.id === "aiAssist" && !aiOn()) return true;
		// Paste is the browser's own: it fires a paste event, which the listener in the constructor takes.
		if (event.type !== "keydown" || shortcut.native) return false;
		if (shortcut.terminalOnly) {
			// On macOS ⌘C with nothing selected has no other meaning here either; swallow it all the same.
			event.preventDefault();
			this.runTerminalShortcut(shortcut.id);
		}
		return false;
	}

	private runTerminalShortcut(id: ShortcutId): void {
		const size = settingsStore.get().fontSize;
		if (id === "copy") void this.copySelection();
		else if (id === "fontBigger") updateSettings({ fontSize: size + 1 });
		else if (id === "fontSmaller") updateSettings({ fontSize: size - 1 });
		else if (id === "fontReset") updateSettings({ fontSize: FONT_SIZE.fallback });
		else if (id === "keychainPassword") this.assist.openPicker();
		else if (id === "aiAssist") this.ai.start();
	}

	/**
	 * A key of the key bar, with the sticky modifiers that are on. It goes in through xterm's own input path, exactly
	 * as a typed key: the shell gets it as typed, and the terminal assist counts it as typed (so the keychain picker
	 * still sees that something was typed since it opened).
	 */
	pressKey(key: BarKey): void {
		// Esc while the password offer or the suggestion list is shown closes it, as the keyboard's Esc does.
		if (key === "escape" && !this.modifiers.armed() && this.assist.escape()) return;
		const sequence = keySequence(key, this.modifiers.consume(), this.term.modes.applicationCursorKeysMode);
		this.ownInput(() => this.term.input(sequence, true));
	}

	/**
	 * While the key bar's Ctrl or Alt is on, the next character typed on the keyboard is sent with it (Ctrl+C...),
	 * through the same input path. A key that already carries a modifier of its own is left alone.
	 *
	 * Text a phone keyboard inserts in one go that holds a line break or another control character (its clipboard, a
	 * text expansion) is a paste, not a key: it goes through paste(), which asks first, whether a modifier is on or not.
	 */
	private listenForModifiedKeys(): void {
		const take = (event: Event, text: string) => {
			event.preventDefault();
			event.stopPropagation();
			const modified = modifyText(text, this.modifiers.consume());
			this.ownInput(() => this.term.input(modified, true));
		};
		this.element.addEventListener(
			"keydown",
			event => {
				if (!this.modifiers.armed() || event.ctrlKey || event.metaKey || event.altKey || event.isComposing) return;
				if ([...event.key].length === 1) take(event, event.key);
			},
			true,
		);
		// Phone keyboards often send no usable keydown (key "Unidentified"), only the text that is about to go in.
		this.element.addEventListener(
			"beforeinput",
			event => {
				const text = event.data ?? event.dataTransfer?.getData("text/plain") ?? null;
				const route = insertRoute(event.inputType, text, this.modifiers.armed());
				if (route === "modified") take(event, text!);
				if (route !== "paste") return;
				event.preventDefault();
				event.stopPropagation();
				this.holdForPaste(text!);
			},
			true,
		);
	}

	/**
	 * Every byte xterm.js produces passes here on its way to the shell: the one place nothing reaches the shell around.
	 * What the page sends itself (a key of the bar, a key with the latched Ctrl or Alt, a paste once it is allowed)
	 * passes as it is. The rest passes when it is one key's worth or text without control characters (typing,
	 * however fast, and composed words, which take a latched Ctrl or Alt here). Anything else came from the terminal's
	 * textarea and no key types it: a keyboard's clipboard or a text expansion with a line break or another control
	 * character in it, however the keyboard got it there (committed by a composition, or found by xterm.js in its
	 * textarea after a keydown). It is held back and handed to paste(), which asks first.
	 */
	private fromTerminal(data: string): void {
		const route = this.ownInputDepth > 0 ? "pass" : terminalDataRoute(data, this.modifiers.armed());
		if (route === "pass") this.forward(data);
		else if (route === "modified") this.forward(modifyText(data, this.modifiers.consume()));
		else this.holdForPaste(data);
	}

	/**
	 * Text no key types, from the keyboard: to the paste path, which asks first. The same text arriving again before its
	 * question is answered (by two of xterm.js's paths, or a keyboard's beforeinput and then its composition) is asked
	 * about once.
	 */
	private holdForPaste(text: string): void {
		const same = (a: string, b: string) => a.replace(/\r\n?/g, "\n") === b.replace(/\r\n?/g, "\n");
		if (this.held !== null && same(this.held, text)) return;
		this.held = text;
		// Cleared a task later: xterm.js's own timers (setTimeout 0) can bring the same text again right after a paste that
		// needed no question.
		void this.paste(text).finally(() =>
			setTimeout(() => {
				if (this.held === text) this.held = null;
			}, 0),
		);
	}

	/** Sends input on to the shell, and tells whoever follows what was typed (the terminal assist). */
	private forward(data: string): void {
		this.connection?.write(data);
		this.blink.typed();
		for (const listener of this.inputListeners) listener(data);
	}

	/** Input that reaches the shell from the terminal, after the gate. */
	onInput(listener: (data: string) => void): { dispose(): void } {
		this.inputListeners.add(listener);
		return { dispose: () => this.inputListeners.delete(listener) };
	}

	/** Runs `send`, whose input the page made itself: the gate lets it through. xterm.js fires onData synchronously. */
	private ownInput(send: () => void): void {
		this.ownInputDepth++;
		try {
			send();
		} finally {
			this.ownInputDepth--;
		}
	}

	/** Ctrl or Alt left on does not carry over into the keychain picker, nor out of it. */
	private releaseModifiersOnPicker(): void {
		let picker = this.assist.state.picker;
		this.assist.store.subscribe(() => {
			const now = this.assist.state.picker;
			if (now !== picker) this.modifiers.reset();
			picker = now;
		});
	}

	async copySelection(): Promise<boolean> {
		const text = this.term.getSelection();
		if (!text) return false;
		try {
			await navigator.clipboard.writeText(text);
			return true;
		} catch {
			return false;
		}
	}

	/** Pastes the clipboard (see paste). False when the browser refused to hand it over. */
	async pasteClipboard(): Promise<boolean> {
		let text: string;
		try {
			text = await navigator.clipboard.readText();
		} catch {
			return false;
		}
		await this.paste(text);
		return true;
	}

	/**
	 * Pastes `text` as if typed (bracketed when the shell asked for that). Text a shell would act on is shown first
	 * and pasted only on a yes: line breaks while "Confirm multi-line paste" is on, and always Esc or another control
	 * character, since Esc can end bracketed paste early and have the rest run. Nothing is taken out of the text.
	 */
	async paste(text: string): Promise<void> {
		if (text === "") return;
		// Ctrl or Alt left on from the key bar is not applied to a paste, and goes off (asked about or not).
		this.modifiers.reset();
		if (pasteNeedsConfirm(text, settingsStore.get().confirmMultilinePaste)) {
			const { lines, control } = classifyPaste(text);
			const where = `${this.state.user}@${this.target.name}`;
			const count = lines === 1 ? "1 line" : `${lines} lines`;
			const yes = await confirm({
				title: `Paste ${count} into ${where}?`,
				body: control
					? "This text contains control characters (shown as symbols such as ␛ for Esc). A terminal acts on them: they can run or change commands."
					: "Each line break (⏎) is Enter: unless the shell takes a paste as one block, it runs each line as it arrives.",
				preview: pastePreview(text),
				confirmLabel: "Paste",
				danger: control,
			});
			if (!yes || this.disposed) return;
		}
		this.ownInput(() => this.term.paste(text));
		this.focus();
	}

	private ring(): void {
		if (settingsStore.get().bell !== "visual") return;
		if (this.bellTimer) clearTimeout(this.bellTimer);
		this.store.patch({ bell: true });
		this.bellTimer = setTimeout(() => this.store.patch({ bell: false }), 220);
	}

	/** The whole buffer (scrollback and screen) as plain text, wrapped lines joined, trailing blank lines removed. */
	bufferText(): string {
		const buffer = this.term.buffer.active;
		const lines: string[] = [];
		for (let i = 0; i < buffer.length; i++) {
			const line = buffer.getLine(i);
			if (!line) continue;
			const text = line.translateToString(true);
			if (line.isWrapped && lines.length > 0) lines[lines.length - 1] += text;
			else lines.push(text);
		}
		while (lines.at(-1) === "") lines.pop();
		return lines.join("\n") + "\n";
	}

	private writeNotice(text: string): void {
		this.term.write(`\r\n\x1b[0m\x1b[2m${text}\x1b[0m\r\n`);
	}

	// --- connection ---

	/** Where the server offers AI suggestions, the relay is told this tab's handle: its requests name the session by it. */
	protected override relayURLFor(url: string): string {
		if (!assistConfigStore.get()) return url;
		const withHandle = new URL(url);
		withHandle.searchParams.set("assist", this.assistHandle);
		return withHandle.toString();
	}

	protected connectionShape(): ConnectionShape {
		return { term: "xterm-256color", cols: this.term.cols, rows: this.term.rows };
	}

	protected showBanner(text: string): void {
		this.term.write(`\x1b[2m${text.replace(/\r?\n/g, "\r\n")}\x1b[0m`);
	}

	protected receive(chunk: Uint8Array): void {
		const length = chunk.length;
		if (!this.front && !this.state.unread) this.store.patch({ unread: true });
		this.flow.written(length);
		this.writesPending++;
		this.term.write(chunk, () => {
			this.writesPending = Math.max(0, this.writesPending - 1);
			this.flow.processed(length);
		});
	}

	protected ready(again: boolean): void {
		// A new shell starts with no key half typed.
		this.modifiers.reset();
		if (again) {
			// A new shell on an old screen: leave any full-screen program's modes, then mark the seam.
			// (Leaving the alternate screen restores the saved cursor, so only do it when a program was actually in it.)
			const leaveAlternate = this.term.buffer.active.type === "alternate" ? "\x1b[?1049l" : "";
			this.term.write(`${leaveAlternate}\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?25h\x1b[0m`);
			this.writeNotice(`— reconnected ${formatClock()} —`);
		}
		this.connection?.resize(this.term.cols, this.term.rows);
		const first = this.startWith;
		this.startWith = null;
		if (first !== null) this.connection?.write(encoder.encode(first));
	}

	protected connectionGone(): void {
		this.flow.reset();
		this.writesPending = 0;
	}

	setFindOpen(open: boolean): void {
		this.store.patch({ findOpen: open });
		if (!open) {
			this.search.clearDecorations();
			this.term.clearSelection();
			this.focus();
		}
	}

	/**
	 * Sends text as if typed (snippets, "open terminal here", a suggestion, a password from the keychain). False when
	 * there is no live shell to send it to. Ctrl or Alt left on from the key bar is not applied to it, and goes off.
	 */
	send(text: string): boolean {
		this.modifiers.reset();
		if (!this.connection || this.state.status !== "connected") return false;
		this.connection.write(encoder.encode(text));
		return true;
	}

	override setFront(front: boolean): void {
		// Ctrl or Alt left on stays with the tab it was pressed in: none is on when a tab comes to the front.
		if (front !== this.front) this.modifiers.reset();
		super.setFront(front);
	}

	override dispose(): void {
		if (this.disposed) return;
		super.dispose();
		if (this.fitTimer) clearTimeout(this.fitTimer);
		if (this.bellTimer) clearTimeout(this.bellTimer);
		this.assist.dispose();
		this.blink.dispose();
		this.ai.dispose();
		this.touch.dispose();
		this.observer?.disconnect();
		this.term.dispose();
		this.element.remove();
	}
}
