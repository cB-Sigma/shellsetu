/**
 * What a terminal tab offers while the person types, on top of xterm.js: autocomplete (ghost text and a list) and,
 * at a password prompt, the keychain. Everything here only shows things; text reaches the shell only when the person
 * accepts a suggestion or picks a keychain entry, and then exactly as if typed (never with Enter).
 */
import type { Terminal } from "@xterm/xterm";
import { keychainUsable } from "../keychain/store";
import { settingsStore } from "../lib/settings";
import { createStore } from "../lib/store";
import type { ExecOptions, ExecResult } from "../ssh/api";
import type { LookupId } from "./lookup";
import { loadCatalogue } from "./catalogue";
import { hasControl } from "./lookup";
import { folderFromOsc7, LineTracker, shellMark, type CursorLine, type TerminalView } from "./line";
import { detectPasswordPrompt, folderFromPrompt, isShellPrompt } from "./prompt";
import { commandProblem } from "./command";
import { Suggester, type Suggestion } from "./suggester";

/** Where on the terminal something is drawn, in CSS pixels from the top left of the terminal's area. */
export interface CellBox {
	left: number;
	top: number;
	height: number;
	/** From the cursor to the right edge of the grid. */
	width: number;
}

export interface AssistState {
	/** A password prompt is on the cursor's line and the keychain can fill it: the bar offering it. */
	offer: { prompt: string; at: CellBox } | null;
	suggestions: readonly Suggestion[];
	/** The rest of the best suggestion, shown after the cursor. */
	ghost: string | null;
	/** The list of suggestions is open (Tab), and which one is chosen. */
	open: boolean;
	selected: number;
	at: CellBox | null;
	/**
	 * The keychain picker is open: for the prompt that was detected (null when there was none), and the token that
	 * names this opening: a password fetched for an earlier one is never typed.
	 */
	picker: { prompt: string | null; token: number } | null;
}

const NOTHING: AssistState = { offer: null, suggestions: [], ghost: null, open: false, selected: 0, at: null, picker: null };
const NO_SUGGESTIONS = { suggestions: [], ghost: null, open: false, selected: 0 } as const;
/** What update() shows when nothing is to be shown (the keychain picker is not its to change). */
const NOTHING_SHOWN = { ...NO_SUGGESTIONS, at: null, offer: null } as const;

/** What the assist needs of its tab. */
export interface AssistHost {
	readonly term: Terminal;
	readonly element: HTMLElement;
	/** Types text into the shell; false when there is no live shell. */
	send(text: string): boolean;
	/** Input that reaches the shell from the terminal (what is typed); the terminal's own onData when not given. */
	onInput?(listener: (data: string) => void): { dispose(): void };
	exec(lookup: LookupId, options?: ExecOptions): Promise<ExecResult>;
	/** True while output handed to the terminal has not been parsed yet. */
	outputPending(): boolean;
	/** Says something briefly (a toast). */
	notify(message: string): void;
	/** True where this service has a keychain set up at all (whether or not the person can use it now). */
	keychainService(): boolean;
}

/** Where the grid is drawn: measured once, and again only after something was resized. */
interface Geometry {
	area: Element;
	cols: number;
	rows: number;
	left: number;
	top: number;
	cellWidth: number;
	cellHeight: number;
}

/** What a fill did: typed it, dropped it (the picker it was for is gone), or why it typed nothing. */
export type FillOutcome = { done: "typed" } | { done: "dropped" } | { done: "refused"; reason: string };

/** What the terminal looked like when the picker opened: a fill types only into the same place. */
interface PickerGuard {
	token: number;
	row: number;
	cursorX: number;
	before: string;
	alternate: boolean;
	prompt: string | null;
	keys: number;
	/** Output parses (onWriteParsed) so far: any output since the picker opened, even one that looks the same. */
	parsed: number;
}

const CHANGED = "The terminal changed since the picker opened, so nothing was typed. Open it again at the prompt.";
const SHELL_LINE = "This is a shell's command line, not a password prompt: a password typed here would show and could be kept in the shell's history. Nothing was typed.";
const FULL_SCREEN = "A full-screen program has the terminal: there a password's letters could act as commands. Nothing was typed.";
const CONTROL = "This password contains a control character (Tab, Esc or the like), which the terminal would act on as a key. Nothing was typed.";
const UNCONFIRMED = "No password prompt was detected on this line: confirm that you want it typed anyway.";
const NOT_CONNECTED = "The terminal is not connected, so nothing was typed.";
const AI_FULL_SCREEN = "A full-screen program has the terminal, so nothing was typed. Copy the command instead.";
const AI_PASSWORD = "This looks like a password prompt, so nothing was typed. Copy the command instead.";
const AI_NOT_EMPTY = "A suggestion is typed only onto an empty command line the page is sure of. Clear the line with Ctrl+C (or copy the command instead).";

/** How long after an AI suggestion was typed with Enter another Enter is kept from the shell. */
export const ENTER_HOLD_MS = 300;
const ENTER_HOLD_STALE_MS = 2000;

/** What an AI request may be made of (TerminalAssist.aiSource). */
export interface AiSource {
	/** The terminal's selection; "" when there is none. */
	selection: string;
	/** The command line up to the cursor, when the page is sure of it. */
	line: string | null;
	alternate: boolean;
	/** The shell's folder, when it said or its prompt shows it. */
	folder: string | null;
}

/** The most of the cursor's line looked at: a line wrapped over a whole screen is cut to its last part. */
export const MAX_LINE = 4096;

/**
 * A key is not followed by an update of its own: its echo is output, and output brings one. Only a key that brings no
 * output at all (a password prompt, a key the shell ignores) is caught up with this long after the last key.
 */
export const KEY_SETTLE_MS = 250;

/** The longest time one suggestion computation took in this tab, in milliseconds (read by the e2e suite). */
export interface AssistStats {
	computeMaxMs: number;
	computeCount: number;
}

export class TerminalAssist {
	readonly store = createStore<AssistState>(NOTHING);
	readonly stats: AssistStats = { computeMaxMs: 0, computeCount: 0 };
	private readonly tracker = new LineTracker();
	private readonly suggester: Suggester;
	private frame: number | null = null;
	private settleTimer: ReturnType<typeof setTimeout> | null = null;
	private geometry: Geometry | null = null;
	private resizes: ResizeObserver | null = null;
	private readonly watched = new WeakSet<Element>();
	private readonly reported = new WeakSet<Element>();
	/** The prompt line the person dismissed with Esc: not offered again until another prompt comes. */
	private dismissed: string | null = null;
	/** The line on which Esc closed the list: Tab goes to the shell there. */
	private declined: string | null = null;
	/** The line the list was opened for. */
	private openedFor: string | null = null;
	/** The folder the shell last reported (OSC 7 or 633;P), which beats what the prompt shows, for autocomplete. */
	private shellFolder: string | null = null;
	/** The key event whose keydown was taken here: its keypress and keyup are kept from the terminal too. */
	private swallowed: string | null = null;
	private readonly disposers: Array<{ dispose(): void }> = [];
	/** Keys the person typed in this tab, counted: a fill checks that none came since the picker opened. */
	private keys = 0;
	private parsed = 0;
	private disposed = false;
	private guard: PickerGuard | null = null;
	private nextToken = 1;
	/** Autocomplete was on when the settings were last looked at. */
	private enabled = settingsStore.get().autocomplete;
	/** Something outside the assist is placed at the cursor (the AI panel): `at` is kept up to date for it. */
	private cursorWanted = false;
	/** The Enter that typed an AI suggestion (holdEnter): while held, repeating or just after, not the shell's. */
	private enterHold: { down: boolean; since: number } | null = null;

	constructor(private readonly host: AssistHost) {
		this.suggester = new Suggester({
			exec: (lookup, stdin) => host.exec(lookup, { stdin, maxBytes: 1 << 20, timeoutSeconds: 10 }),
			catalogue: loadCatalogue,
			onChange: () => this.schedule(),
		});
		const { term } = host;
		this.disposers.push(
			host.onInput ? host.onInput(data => this.typed(data)) : term.onData(data => this.typed(data)),
			term.onWriteParsed(() => {
				this.parsed++;
				this.schedule();
			}),
			term.onResize(() => this.schedule()),
			term.onScroll(() => this.schedule()),
			term.parser.registerOscHandler(133, data => this.mark(data)),
			term.parser.registerOscHandler(633, data => this.mark(data)),
			term.parser.registerOscHandler(7, data => this.folder(data)),
		);
	}

	get state(): AssistState {
		return this.store.get();
	}

	// --- what the terminal reports ---

	/** What the terminal shows; the cursor's line is read only when something asks for it, and then once. */
	private view(): TerminalView {
		const { term } = this.host;
		let line: CursorLine | null = null;
		return {
			alternate: term.buffer.active.type === "alternate",
			applicationCursor: term.modes.applicationCursorKeysMode,
			get line() {
				line ??= cursorLine(term);
				return line;
			},
		};
	}

	/**
	 * A key on its way to the shell (it has been sent already). Only the line tracker hears of it here: nothing on
	 * screen changed yet, so what is shown is brought up to date in the frame that draws the echo (output schedules
	 * that), not before. A frame asked for here, in the key's own event, would be one Chromium holds every task behind
	 * until it is drawn (DeferRendererTasksAfterInput): the echo's WebSocket message too, so it would be drawn a frame
	 * later.
	 */
	private typed(data: string): void {
		this.keys++;
		const entered = this.tracker.input(data, !this.host.outputPending(), this.view());
		if (entered && settingsStore.get().autocomplete) this.suggester.remember(entered);
		// The password offer and the open list answer the key itself (typing hides the offer), echo or not.
		if (this.state.offer || this.state.open) this.schedule();
		if (this.settleTimer !== null) clearTimeout(this.settleTimer);
		// Straight from the timer: no frame is asked for unless something shown changes.
		this.settleTimer = setTimeout(() => {
			this.settleTimer = null;
			if (!this.disposed) this.update();
		}, KEY_SETTLE_MS);
	}

	private mark(data: string): boolean {
		const mark = shellMark(data);
		if (mark?.kind === "prompt") this.tracker.promptStarts();
		else if (mark?.kind === "commandLine") this.tracker.commandLineStarts(this.view());
		else if (mark?.kind === "runs") this.tracker.commandRuns();
		else if (mark?.kind === "finished") this.tracker.commandFinished();
		else if (mark?.kind === "folder") this.shellReports(mark.path);
		this.schedule();
		// Other handlers (and xterm itself) may want the sequence too.
		return false;
	}

	/**
	 * A folder the shell reported (OSC 7, 633;P). Autocomplete takes the last one, as it always did: it only completes
	 * names there. What goes to the AI service is the tracker's, taken only at a trusted prompt.
	 */
	private shellReports(folder: string): void {
		this.shellFolder = folder;
		this.tracker.reportFolder(folder);
	}

	private folder(data: string): boolean {
		const folder = folderFromOsc7(data);
		if (folder) this.shellReports(folder);
		return false;
	}

	/**
	 * Brings what is shown up to date in the next frame, the one that draws the output that asked for it (the echo of
	 * a key); many reasons in one frame cost one update.
	 */
	private schedule(): void {
		if (this.frame !== null || this.disposed) return;
		this.frame = requestAnimationFrame(() => {
			this.frame = null;
			this.update();
		});
	}

	private update(): void {
		const buffer = this.host.term.buffer.active;
		// Scrolled back: nothing is shown over the scrollback.
		const view = buffer.viewportY === buffer.baseY ? this.view() : null;
		const prompt = view && !view.alternate ? this.promptFor(view) : null;
		const line = view && prompt === null ? this.tracker.current(view) : null;
		const current = this.state;
		const found = this.suggestionsFor(line, view, current);
		// Where the cursor is matters only while something is shown there: with nothing shown, a key changes nothing.
		const shown = prompt !== null || found.ghost !== null || found.open || this.cursorWanted;
		const at = shown ? this.cursorBox() : null;
		const next = at ? { ...current, ...found, at, offer: prompt === null ? null : { prompt, at } } : { ...current, ...NOTHING_SHOWN };
		// Called for every frame with output: the store, and what renders it, only hear of a real change.
		if (!sameState(current, next)) this.store.set(next);
	}

	/**
	 * Whether something placed at the cursor is open (the AI panel, which reads `at`): while it is, `at` follows the
	 * cursor even with nothing of the assist's own shown. Brought up to date at once, so it opens in its place.
	 */
	wantCursor(wanted: boolean): void {
		if (wanted === this.cursorWanted) return;
		this.cursorWanted = wanted;
		if (!this.disposed) this.update();
	}

	/** The password prompt the bar offers the keychain for, or null. */
	private promptFor(view: TerminalView): string | null {
		// At the shell's own line (its marks say so) a password prompt is background output, never a question.
		if (this.tracker.typedSinceEnter || this.tracker.atShellLine || !keychainUsable()) return null;
		const prompt = detectPasswordPrompt(view.line.before, view.line.after);
		if (!prompt) {
			this.dismissed = null;
			return null;
		}
		const key = `${this.cursorRow()} ${prompt}`;
		return key === this.dismissed ? null : prompt;
	}

	private suggestionsFor(line: string | null, view: TerminalView | null, state: AssistState): Pick<AssistState, "suggestions" | "ghost" | "open" | "selected"> {
		const settings = settingsStore.get();
		// Nothing can be shown with ghost text off (Tab and → act only on it), so nothing is looked up either.
		if (line === null || view === null || !settings.autocomplete || !settings.ghostText) return NO_SUGGESTIONS;
		if (line !== this.declined) this.declined = null;
		const before = view.line.before;
		this.suggester.folder = this.shellFolder ?? folderFromPrompt(before.slice(0, Math.max(0, before.length - line.length)));
		const started = performance.now();
		const suggestions = this.suggester.suggest(line);
		this.measure(performance.now() - started);
		const open = state.open && line === this.openedFor && suggestions.length > 0;
		return { suggestions, ghost: settings.ghostText ? (suggestions[0]?.insert ?? null) : null, open, selected: open ? Math.min(state.selected, suggestions.length - 1) : 0 };
	}

	private measure(ms: number): void {
		this.stats.computeCount++;
		this.stats.computeMaxMs = Math.max(this.stats.computeMaxMs, ms);
	}

	private cursorRow(): number {
		const buffer = this.host.term.buffer.active;
		return buffer.baseY + buffer.cursorY;
	}

	/** The cursor's cell, from where the grid is drawn: no layout is read for it but after a resize. */
	private cursorBox(): CellBox | null {
		const { term } = this.host;
		const grid = this.gridGeometry();
		if (!grid) return null;
		const { cursorX, cursorY } = term.buffer.active;
		return { left: grid.left + cursorX * grid.cellWidth, top: grid.top + cursorY * grid.cellHeight, height: grid.cellHeight, width: Math.max(0, term.cols - cursorX) * grid.cellWidth };
	}

	/**
	 * Where the grid is drawn in the terminal's area, and its cells' size. Reading that forces the browser to lay the
	 * page out, so it is read once and kept until the terminal, its grid or its area is resized (a new font size, a
	 * new grid, a banner above it) or moves to another area.
	 */
	private gridGeometry(): Geometry | null {
		const { term, element } = this.host;
		const area = element.closest(".term-area");
		const kept = this.geometry;
		if (kept?.area === area && kept.cols === term.cols && kept.rows === term.rows) return kept;
		const screen = element.querySelector(".xterm-screen");
		if (!screen || !area || term.cols === 0 || term.rows === 0) return null;
		const grid = screen.getBoundingClientRect();
		const origin = area.getBoundingClientRect();
		this.geometry = { area, cols: term.cols, rows: term.rows, left: grid.left - origin.left, top: grid.top - origin.top, cellWidth: grid.width / term.cols, cellHeight: grid.height / term.rows };
		this.watchSize([element, screen, area]);
		return this.geometry;
	}

	/** Forgets the grid's geometry whenever one of `elements` is resized (each is watched once). */
	private watchSize(elements: Element[]): void {
		if (typeof ResizeObserver === "undefined") return;
		// Its first report of each element is the size just measured: only later ones are resizes.
		this.resizes ??= new ResizeObserver(entries => {
			let resized = false;
			for (const { target } of entries) {
				if (this.reported.has(target)) resized = true;
				else this.reported.add(target);
			}
			if (!resized) return;
			this.geometry = null;
			this.schedule();
		});
		for (const element of elements) {
			if (this.watched.has(element)) continue;
			this.watched.add(element);
			this.resizes.observe(element);
		}
	}

	// --- keys ---

	/**
	 * Keys the assist takes for itself before the terminal sees them; false lets the terminal have the key. Only
	 * while something is shown: Esc (the offer or the list), → (ghost text at the end of the line), Tab (opens the
	 * list), and inside the open list ↑ ↓ Tab Enter.
	 */
	handleKey(event: KeyboardEvent): boolean {
		if (this.heldEnter(event)) {
			event.preventDefault();
			return true;
		}
		if (event.type !== "keydown") return this.swallowed === event.code;
		this.swallowed = null;
		const taken = !event.ctrlKey && !event.altKey && !event.metaKey && this.keyDown(event);
		if (taken) {
			this.swallowed = event.code;
			event.preventDefault();
		}
		return taken;
	}

	private keyDown(event: KeyboardEvent): boolean {
		const state = this.state;
		if (event.key === "Escape") return this.escape();
		if (state.open) return this.listKey(event, state);
		if (event.shiftKey) return false;
		// → and Tab are taken only while the grey suggestion is on screen; otherwise they are the shell's.
		if (!ghostShown(state)) return false;
		if (event.key === "ArrowRight") return this.accept(state.suggestions[0]);
		if (event.key === "Tab") return this.openList();
		return false;
	}

	/**
	 * Esc: closes the password offer or the open list, whichever is shown (the keyboard's Esc, or the key bar's). False
	 * when neither is: the key is the shell's.
	 */
	escape(): boolean {
		const state = this.state;
		if (state.offer) {
			this.dismissOffer();
			return true;
		}
		if (!state.open) return false;
		this.declined = this.currentLine();
		this.store.patch({ open: false, selected: 0 });
		return true;
	}

	private listKey(event: KeyboardEvent, state: AssistState): boolean {
		const count = state.suggestions.length;
		const step = (delta: number) => this.store.patch({ selected: (state.selected + delta + count) % count });
		if (event.key === "ArrowDown") step(1);
		else if (event.key === "ArrowUp") step(-1);
		else if (event.key === "Tab") step(event.shiftKey ? -1 : 1);
		else if (event.key === "Enter") return this.accept(state.suggestions[state.selected]);
		else return false;
		return true;
	}

	private openList(): boolean {
		const line = this.currentLine();
		if (line === null || line === this.declined) return false;
		this.openedFor = line;
		this.store.patch({ open: true, selected: 0 });
		return true;
	}

	private currentLine(): string | null {
		return this.tracker.current(this.view());
	}

	/** Types the rest of a suggestion into the shell, as if typed (no Enter). */
	accept(suggestion: Suggestion | undefined): boolean {
		if (!suggestion) return false;
		const line = this.currentLine();
		this.store.patch({ open: false, selected: 0, ghost: null, suggestions: [] });
		// The line is now what was there and what is typed: a suggestion for the old line is not inserted again.
		this.tracker.typedByPage(line === null ? null : line + suggestion.insert);
		this.host.send(suggestion.insert);
		this.host.term.focus();
		return true;
	}

	/** Chooses a suggestion of the open list with the pointer. */
	choose(index: number): void {
		this.accept(this.state.suggestions[index]);
	}

	// --- AI suggestions (suggest/ai.ts) ---

	/**
	 * The person pressed Enter on an AI suggestion, which typed it and gave the terminal the keyboard: that Enter, held
	 * or repeating, and any Enter in the next moment, would run what was just typed without a decision of its own.
	 * They are kept from the shell until the key is let go and ENTER_HOLD_MS have passed.
	 */
	holdEnter(now = performance.now()): void {
		this.enterHold = { down: true, since: now };
	}

	private heldEnter(event: KeyboardEvent, now = performance.now()): boolean {
		const hold = this.enterHold;
		if (!hold || event.key !== "Enter") return false;
		if (event.type === "keyup") {
			hold.down = false;
			return true;
		}
		// A keyup that never came (the window lost the focus) holds for ENTER_HOLD_STALE_MS at most.
		const down = hold.down && now - hold.since < ENTER_HOLD_STALE_MS;
		if (event.repeat || down || now - hold.since < ENTER_HOLD_MS) return true;
		this.enterHold = null;
		return false;
	}

	/** What an AI request may be made of, read now: never anything of the alternate screen. */
	aiSource(): AiSource {
		const { term } = this.host;
		const view = this.view();
		const line = this.currentLine();
		const prompt = line === null ? view.line.before : view.line.before.slice(0, view.line.before.length - line.length);
		return { selection: term.getSelection(), line, alternate: view.alternate, folder: this.tracker.folder ?? folderFromPrompt(prompt) };
	}

	/**
	 * Types a command the AI service suggested, which the person chose, without Enter: only onto an empty command line
	 * the page is sure of (no password prompt or offer, no picker, no full-screen program, no output pending) and only
	 * a command without line breaks, control or invisible characters. Returns why nothing was typed, or null.
	 */
	insertCommand(command: string): string | null {
		const problem = commandProblem(command);
		if (problem) return problem;
		const view = this.view();
		if (view.alternate) return AI_FULL_SCREEN;
		if (this.state.picker || this.state.offer || detectPasswordPrompt(view.line.before, view.line.after)) return AI_PASSWORD;
		if (!this.tracker.emptyLine(view, !this.host.outputPending())) return AI_NOT_EMPTY;
		if (!this.host.send(command)) return NOT_CONNECTED;
		this.tracker.typedOnEmptyLine(view, command);
		this.host.term.focus();
		this.schedule();
		return null;
	}

	// --- the keychain ---

	/** Hides the password offer (Esc, or its close button) until another prompt comes. */
	dismissOffer(): void {
		const offer = this.state.offer;
		if (!offer) return;
		this.dismissed = `${this.cursorRow()} ${offer.prompt}`;
		this.store.patch({ offer: null });
		this.host.term.focus();
	}

	/**
	 * Opens the keychain picker (the offer's button, or the shortcut at any time), and notes where the cursor is: the
	 * password is typed only if nothing has moved by the time it arrives. False when there is no keychain.
	 */
	openPicker(): boolean {
		if (!keychainUsable()) {
			// A service without a keychain says nothing: the key is simply the shell's there.
			if (this.host.keychainService()) this.host.notify("Your Keychain isn't available: sign in to use it.");
			return false;
		}
		const view = this.view();
		const buffer = this.host.term.buffer.active;
		const noPrompt = this.tracker.typedSinceEnter || this.tracker.atShellLine || view.alternate;
		const detected = noPrompt ? null : detectPasswordPrompt(view.line.before, view.line.after);
		const prompt = this.state.offer?.prompt ?? detected;
		const token = this.nextToken++;
		this.guard = { token, row: this.cursorRow(), cursorX: buffer.cursorX, before: view.line.before, alternate: view.alternate, prompt, keys: this.keys, parsed: this.parsed };
		this.store.patch({ picker: { prompt, token }, offer: null });
		return true;
	}

	/** Closes the picker; the keyboard goes back to the terminal, and a password still on its way is dropped. */
	closePicker(): void {
		this.guard = null;
		this.store.patch({ picker: null });
		this.host.term.focus();
		this.schedule();
	}

	/**
	 * Types a password the person picked into the shell, without Enter; the caller drops it right after. Only for the
	 * picker that is open (`token`), only into the place it was opened at (same row, column and text, nothing typed
	 * since, no output since and none pending, no full-screen program, the prompt still there), and only a password
	 * without control characters. With no prompt detected: never at a shell's prompt or command line, and elsewhere
	 * only with `noPromptConfirmed` (the picker's second question). Whatever is typed is never remembered.
	 */
	fill(token: number, password: string, noPromptConfirmed = false): FillOutcome {
		const guard = this.openGuard(token);
		if (!guard) return { done: "dropped" };
		const reason = hasControl(password) ? CONTROL : this.moved(guard, noPromptConfirmed);
		if (reason) return { done: "refused", reason };
		this.tracker.secretTyped();
		const sent = this.host.send(password);
		this.guard = null;
		this.store.patch({ picker: null, offer: null });
		this.host.term.focus();
		return sent ? { done: "typed" } : { done: "refused", reason: NOT_CONNECTED };
	}

	/**
	 * The checks of `fill` that do not need the password, with nothing typed: the picker asks this before it asks
	 * Vault (or asks the person to confirm), so a refusal that is certain costs no Vault request. `fill` checks again.
	 */
	precheck(token: number, noPromptConfirmed: boolean): string | null {
		const guard = this.openGuard(token);
		return guard ? this.moved(guard, noPromptConfirmed) : CHANGED;
	}

	/** The guard of the picker opening `token`, while that picker is still the open one. */
	private openGuard(token: number): PickerGuard | null {
		const guard = this.guard;
		return guard?.token === token && this.state.picker?.token === token ? guard : null;
	}

	/** Why the terminal is no longer the place the picker was opened at; null when it still is. */
	private moved(guard: PickerGuard, noPromptConfirmed: boolean): string | null {
		// Output not drawn yet, or drawn since (even the same text again): what is on screen is not what was chosen at.
		if (this.host.outputPending() || this.parsed !== guard.parsed) return CHANGED;
		const view = this.view();
		if (view.alternate || guard.alternate) return FULL_SCREEN;
		// Defence in depth: `before` is cut to MAX_LINE and counts wide characters as one, so the same text does not
		// prove the same place; the row and column do.
		const same = this.cursorRow() === guard.row && this.host.term.buffer.active.cursorX === guard.cursorX && view.line.before === guard.before && this.keys === guard.keys;
		if (!same) return CHANGED;
		// The shell's marks say it is at its own line: whatever looks like a prompt there, and confirmed or not.
		if (this.tracker.atShellLine) return SHELL_LINE;
		if (guard.prompt) return detectPasswordPrompt(view.line.before, view.line.after) ? null : CHANGED;
		// No prompt detected: never at anything that looks like a shell, and elsewhere only when the person confirmed.
		if (isShellPrompt(view.line.before) || this.tracker.current(view) !== null) return SHELL_LINE;
		return noPromptConfirmed ? null : UNCONFIRMED;
	}

	/**
	 * Settings changed (autocomplete or ghost text switched, the font size...): show what they now allow. Autocomplete
	 * switched off stops every lookup of this tab, waiting or running, and lets go of what was read: with it off, no
	 * command is started on the server at all.
	 */
	refresh(): void {
		const { autocomplete, ghostText } = settingsStore.get();
		const enabled = autocomplete && ghostText;
		if (!enabled && this.enabled) {
			this.suggester.forget();
			this.store.patch({ suggestions: [], ghost: null, open: false, selected: 0 });
		}
		this.enabled = enabled;
		// A new font size changes the grid's cells before anything reports a resize: measure it again.
		this.geometry = null;
		this.schedule();
	}

	dispose(): void {
		this.disposed = true;
		this.guard = null;
		if (this.frame !== null) cancelAnimationFrame(this.frame);
		if (this.settleTimer !== null) clearTimeout(this.settleTimer);
		this.resizes?.disconnect();
		for (const disposer of this.disposers) disposer.dispose();
		this.suggester.dispose();
		this.store.set(NOTHING);
	}
}

/**
 * The cursor's line as xterm shows it: wrapped rows joined, split at the cursor. At most MAX_LINE characters on each
 * side (and the rows that hold them) are read, so a line wrapped over the whole scrollback costs no more than that.
 */
export function cursorLine(term: Pick<Terminal, "buffer" | "cols">): CursorLine {
	const buffer = term.buffer.active;
	const row = buffer.baseY + buffer.cursorY;
	const rows = Math.ceil(MAX_LINE / Math.max(1, term.cols));
	let start = row;
	while (start > 0 && row - start < rows && buffer.getLine(start)?.isWrapped) start--;
	let before = "";
	for (let i = start; i < row; i++) before += buffer.getLine(i)?.translateToString(false) ?? "";
	const current = buffer.getLine(row);
	before += current?.translateToString(false, 0, buffer.cursorX) ?? "";
	let after = current?.translateToString(true, buffer.cursorX) ?? "";
	for (let i = row + 1; i <= row + rows && buffer.getLine(i)?.isWrapped; i++) after += buffer.getLine(i)?.translateToString(true) ?? "";
	return { before: before.slice(-MAX_LINE), after: after.slice(0, MAX_LINE) };
}

/** True while the grey suggestion is on screen (as TerminalAssist draws it). */
export function ghostShown(state: AssistState): boolean {
	return state.ghost !== null && state.at !== null && state.offer === null;
}

function sameBox(a: CellBox | null, b: CellBox | null): boolean {
	if (a === null || b === null) return a === b;
	return a.left === b.left && a.top === b.top && a.height === b.height && a.width === b.width;
}

function sameSuggestions(a: readonly Suggestion[], b: readonly Suggestion[]): boolean {
	return a.length === b.length && a.every((item, i) => item.insert === b[i].insert && item.label === b[i].label && item.kind === b[i].kind);
}

/** Whether two states show the same thing. */
function sameState(a: AssistState, b: AssistState): boolean {
	const offers = a.offer === null || b.offer === null ? a.offer === b.offer : a.offer.prompt === b.offer.prompt && sameBox(a.offer.at, b.offer.at);
	return offers && sameBox(a.at, b.at) && a.ghost === b.ghost && a.open === b.open && a.selected === b.selected && a.picker === b.picker && sameSuggestions(a.suggestions, b.suggestions);
}
