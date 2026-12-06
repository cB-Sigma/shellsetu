/**
 * Which command line the person is typing, for autocomplete: what they typed since the last Enter, checked against
 * what the terminal shows on the cursor's line.
 *
 * Two ways to know where the typing starts:
 * - shell integration: a shell that marks its prompt (OSC 133 or OSC 633, "B" = the command line starts here) says
 *   exactly where; the mark "C" (the command runs) ends the line;
 * - otherwise a heuristic: the cursor's position when the first key of a line is pressed while no output is pending,
 *   with what stands in front of it taken as the prompt (it must look like a shell's).
 * With shell integration the marks also say when the shell itself is at its command line (B, or A, with no C since):
 * then nothing on the line is a password prompt, whatever it looks like. That holds only once the shell has sent a C,
 * since a shell that sends only B never says when a command runs.
 * Either way the line is the text between the prompt and the cursor, and it counts only when the cursor is at the end
 * of the line and, as far as the keys typed tell, the text is what was typed. Anything else is "uncertain" and gives
 * no line, and so no suggestion: the alternate screen (vim, less, htop), application cursor keys without shell
 * integration, a history search (Ctrl+R), a password that is not echoed, a prompt that is not a shell's.
 */
import { hasControl } from "./lookup";
import { isShellPrompt } from "./prompt";

/** The cursor's line as the terminal shows it: wrapped rows joined, split at the cursor. */
export interface CursorLine {
	before: string;
	after: string;
}

/** What the tracker needs to know about the terminal, read at the moment it is asked. */
export interface TerminalView {
	alternate: boolean;
	applicationCursor: boolean;
	line: CursorLine;
}

const ENTER = "\r";
const INTERRUPTS: ReadonlySet<string> = new Set(["\x03", "\x07"]);
const SEARCHES: ReadonlySet<string> = new Set(["\x12", "\x13"]);
const ERASE: ReadonlySet<string> = new Set(["\x7f", "\b"]);

type KeyKind = "enter" | "interrupt" | "search" | "erase" | "printable" | "other";

function keyKind(data: string): KeyKind {
	if (data.includes(ENTER)) return "enter";
	if (INTERRUPTS.has(data)) return "interrupt";
	if (SEARCHES.has(data)) return "search";
	if (ERASE.has(data)) return "erase";
	return data !== "" && !hasControl(data) ? "printable" : "other";
}

export class LineTracker {
	/** The text in front of the command line; null while it is not known. */
	private prompt: string | null = null;
	/** What was typed since the line started; null after a key whose effect on the line is not known (Tab, arrows). */
	private typed: string | null = "";
	private typedAny = false;
	/** A history search is open (Ctrl+R): no line until Enter or an interrupt. */
	private searching = false;
	/** The shell marks its prompts (OSC 133/633): only the marks set where a line starts. */
	private integrated = false;
	/** A password was typed onto this line by the page: it is never read, returned or remembered. */
	private secret = false;
	/** A command is running: the shell sent C, and no A or B since. */
	private running = false;
	/** The shell has sent C at least once, so it says when commands run, not only where lines start. */
	private seenRun = false;
	/** The shell has marked a prompt (A or B) with no C since: it sits at its prompt, so it may say its folder. */
	private marked = false;
	/**
	 * What the person typed since their last Enter or interrupt, by the same rules as `typed`, but kept across the
	 * shell's marks: output can forge a B (a background job, a log line), never a key. Not empty: the line is not.
	 */
	private sincePrompt: string | null = "";
	/**
	 * The marks come from the shell itself, not from output that copies them (a file someone cats): they came before the
	 * person's first Enter (the shell's own first prompt), or a C was the first mark after an Enter pressed at a marked
	 * prompt, as a shell sends it. Forged marks need two outputs in a row, the second starting with a C, to pass.
	 */
	private trusted = false;
	/** The person has pressed Enter or an interrupt at least once. */
	private entered = false;
	/** The person pressed Enter at a marked prompt, and no mark came since: a C now is the shell's. */
	private awaitingRun = false;
	/** The folder the shell reported in this prompt cycle (OSC 7, 633;P); forgotten when a command runs or ends. */
	private reportedFolder: string | null = null;

	/** True when the person has pressed a key since the last Enter (or interrupt). */
	get typedSinceEnter(): boolean {
		return this.typedAny;
	}

	/**
	 * True while the shell's marks say it sits at its own prompt or command line (A or B since the last C): no program
	 * runs that could ask for a password, so a password prompt drawn there is background output, not a question.
	 */
	get atShellLine(): boolean {
		return this.integrated && this.seenRun && !this.running;
	}

	/**
	 * True while the shell's marks say it sits at its prompt (A or B, and no C since): the only time a folder it
	 * reports (OSC 7, 633;P) is taken. Output can forge the marks too, so the folder is also shown before it is sent.
	 */
	get atPrompt(): boolean {
		return this.trusted && this.marked && !this.running;
	}

	/** The folder the shell reported at this prompt, or null. */
	get folder(): string | null {
		return this.reportedFolder;
	}

	/**
	 * The shell reports its folder (OSC 7, 633;P): taken only at a trusted prompt, and only until the next command runs
	 * or ends, or the person presses Enter, so a folder forged by output lasts at most to the shell's next mark.
	 */
	reportFolder(path: string): void {
		if (this.atPrompt) this.reportedFolder = path;
	}

	/** True once the shell has marked a prompt: lines come from its marks only. */
	get shellIntegration(): boolean {
		return this.integrated;
	}

	/**
	 * Keys the person typed (xterm's onData), before they reach the shell. `quiet` says no output is pending, so `view`
	 * shows what the shell has drawn so far. Returns the command line that Enter just ended, when it was certain.
	 */
	input(data: string, quiet: boolean, view: TerminalView): string | null {
		const kind = keyKind(data);
		if (kind === "enter" || kind === "interrupt") {
			const entered = kind === "enter" ? this.current(view) : null;
			this.awaitingRun = kind === "enter" && this.marked && !this.running;
			this.entered = true;
			this.reportedFolder = null;
			this.reset();
			this.sincePrompt = "";
			return entered?.trim() ? entered : null;
		}
		this.typedAny = true;
		this.sincePrompt = afterKey(this.sincePrompt, kind, data);
		if (kind === "search") this.searching = true;
		if (this.prompt === null && !this.integrated && quiet) {
			this.prompt = view.line.before;
			this.typed = "";
		}
		this.typed = afterKey(this.typed, kind, data);
		return null;
	}

	private reset(): void {
		this.secret = false;
		this.prompt = null;
		this.typed = "";
		this.typedAny = false;
		this.searching = false;
	}

	/** OSC 133;A or 633;A: the shell draws its prompt; no command runs (fish sends A and C, and no B). */
	promptStarts(): void {
		this.promptMark();
	}

	/** A, B or D: the shell is (back) at its prompt. Before the person's first Enter, that is the shell's own. */
	private promptMark(): void {
		if (!this.entered) this.trusted = true;
		this.awaitingRun = false;
		this.running = false;
		this.marked = true;
	}

	/** OSC 133;B or 633;B: the command line starts at the cursor. */
	commandLineStarts(view: TerminalView): void {
		this.integrated = true;
		this.promptMark();
		this.reset();
		this.prompt = view.line.before;
	}

	/** OSC 133;D or 633;D: the command ended; the prompt comes next, and the folder is reported anew. */
	commandFinished(): void {
		this.promptMark();
		this.reportedFolder = null;
	}

	/** OSC 133;C or 633;C: the command runs; there is no command line until the next prompt. */
	commandRuns(): void {
		if (this.awaitingRun) this.trusted = true;
		this.awaitingRun = false;
		this.reportedFolder = null;
		this.integrated = true;
		this.running = true;
		this.marked = false;
		this.seenRun = true;
		this.reset();
	}

	/**
	 * Text typed by the page on the person's behalf (an accepted suggestion). `line` is what the line now is, when
	 * known; otherwise it is read from the screen.
	 */
	typedByPage(line: string | null = null): void {
		this.typedAny = true;
		this.typed = line;
		this.sincePrompt = line;
	}

	/** The page typed a password onto this line: until the line ends, there is no line to read or remember. */
	secretTyped(): void {
		this.typedAny = true;
		this.typed = null;
		this.sincePrompt = null;
		this.secret = true;
	}

	/**
	 * True when the command line is certainly empty, the only place an AI suggestion is typed: with shell integration
	 * the marks say a command line started and nothing is on it; without, nothing was typed since the last Enter and
	 * the cursor stands at the end of a line that looks like a shell's prompt, as the first key of a line would find
	 * it. Never while output is pending, in a history search, after a password fill or on the alternate screen, and
	 * never while the person's own keys since their last Enter (or interrupt) left something on the line, whatever
	 * marks came since.
	 */
	emptyLine(view: TerminalView, quiet: boolean): boolean {
		if (!quiet || this.secret || this.searching || view.alternate || this.sincePrompt !== "") return false;
		// Marks that output may have forged do not make a line empty.
		if (this.integrated && !this.trusted) return false;
		if (this.prompt !== null) return this.current(view) === "";
		if (this.integrated || this.typedAny || view.applicationCursor) return false;
		return isShellPrompt(view.line.before) && view.line.after.trim() === "";
	}

	/** The page typed `text` onto an empty line (emptyLine): the line is now that text, as if typed. */
	typedOnEmptyLine(view: TerminalView, text: string): void {
		this.prompt ??= view.line.before;
		this.typedAny = true;
		this.typed = text;
		this.sincePrompt = text;
	}

	/** The command line up to the cursor, or null when it is not certain. */
	current(view: TerminalView): string | null {
		if (this.secret || this.searching || view.alternate || this.prompt === null) return null;
		if (view.applicationCursor && !this.integrated) return null;
		if (!this.integrated && !isShellPrompt(this.prompt)) return null;
		const { before, after } = view.line;
		if (after.trim() !== "" || !before.startsWith(this.prompt)) return null;
		const line = before.slice(this.prompt.length);
		if (this.typed !== null && line !== this.typed) return null;
		return line;
	}
}

/** A record of typed text after one more key: printable keys add, an erase takes one away, anything else is unknown. */
function afterKey(typed: string | null, kind: KeyKind, data: string): string | null {
	if (typed === null) return null;
	if (kind === "printable") return typed + data;
	if (kind === "erase") return [...typed].slice(0, -1).join("");
	return null;
}

/** The longest folder taken from the shell (OSC 7, 633;P) or its prompt; a longer one is not used. */
export const MAX_FOLDER = 1024;

/** What a shell-integration sequence says. */
export type ShellMark = { kind: "prompt" } | { kind: "commandLine" } | { kind: "runs" } | { kind: "finished" } | { kind: "folder"; path: string };

/** OSC 133 (FinalTerm) and OSC 633 (VS Code) payloads → what they mark; null for anything else. */
export function shellMark(data: string): ShellMark | null {
	const [code, ...rest] = data.split(";");
	if (code === "A") return { kind: "prompt" };
	if (code === "B") return { kind: "commandLine" };
	if (code === "C") return { kind: "runs" };
	if (code === "D") return { kind: "finished" };
	const property = rest.join(";");
	const folder = code === "P" && property.startsWith("Cwd=") ? plainFolder(property.slice(4)) : null;
	return folder === null ? null : { kind: "folder", path: folder };
}

/** OSC 7 payload `file://host/path` (percent-encoded) → the folder; null for anything else. */
export function folderFromOsc7(data: string): string | null {
	// Percent-encoded, a folder of MAX_FOLDER characters may take three times as many.
	const match = /^file:\/\/[^/]{0,255}(\/[^\n]{0,3072})$/.exec(data);
	if (!match) return null;
	try {
		return plainFolder(decodeURIComponent(match[1]));
	} catch {
		return null;
	}
}

/** An absolute folder of at most MAX_FOLDER characters without control characters, or null. */
function plainFolder(path: string): string | null {
	return path.startsWith("/") && path.length <= MAX_FOLDER && !hasControl(path) ? path : null;
}
