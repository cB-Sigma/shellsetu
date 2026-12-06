import { describe, expect, it } from "vitest";
import { folderFromOsc7, LineTracker, MAX_FOLDER, shellMark, type TerminalView } from "./line";

const PROMPT = "root@web-1:~# ";

function view(before: string, after = "", extra: Partial<TerminalView> = {}): TerminalView {
	return { alternate: false, applicationCursor: false, line: { before, after }, ...extra };
}

/** Types `keys` one by one into a shell that echoes them, the way a real one does, and returns the tracker. */
function typeAtPrompt(keys: string[], prompt = PROMPT): { tracker: LineTracker; screen: string } {
	const tracker = new LineTracker();
	let screen = prompt;
	for (const key of keys) {
		tracker.input(key, true, view(screen));
		if (key === "\x7f") screen = screen.slice(0, Math.max(prompt.length, screen.length - 1));
		else screen += key;
	}
	return { tracker, screen };
}

describe("LineTracker, heuristic", () => {
	it("reads what was typed after a shell prompt once it is echoed", () => {
		const { tracker, screen } = typeAtPrompt(["g", "i", "t", " ", "s", "t"]);
		expect(tracker.current(view(screen))).toBe("git st");
		expect(tracker.typedSinceEnter).toBe(true);
	});

	it("follows Backspace", () => {
		const { tracker, screen } = typeAtPrompt(["l", "s", "x", "\x7f", " "]);
		expect(screen).toBe(`${PROMPT}ls `);
		expect(tracker.current(view(screen))).toBe("ls ");
	});

	it("is uncertain while the echo has not arrived, and when it never does (a password)", () => {
		const tracker = new LineTracker();
		tracker.input("s", true, view(PROMPT));
		expect(tracker.current(view(PROMPT))).toBeNull();
		expect(tracker.current(view(`${PROMPT}s`))).toBe("s");
		expect(tracker.current(view(`${PROMPT}x`))).toBeNull();
	});

	it("gives no line where the prompt is not a shell's", () => {
		for (const prompt of ["[sudo] password for root: ", ">>> ", "mysql> ", ""]) {
			const { tracker, screen } = typeAtPrompt(["a", "b"], prompt);
			expect(tracker.current(view(screen))).toBeNull();
		}
	});

	it("reads the screen after keys it cannot follow (Tab, arrows), and only with the cursor at the end", () => {
		const { tracker } = typeAtPrompt(["c", "d", " ", "D", "o", "\t"]);
		expect(tracker.current(view(`${PROMPT}cd Documents/`))).toBe("cd Documents/");
		tracker.input("\x1b[D", true, view(`${PROMPT}cd Documents/`));
		expect(tracker.current(view(`${PROMPT}cd Documents`, "/"))).toBeNull();
		expect(tracker.current(view(`${PROMPT}cd Documents/`, "   "))).toBe("cd Documents/");
	});

	it("takes the line up from the history (Up) from the screen", () => {
		const tracker = new LineTracker();
		tracker.input("\x1b[A", true, view(PROMPT));
		expect(tracker.current(view(`${PROMPT}git status`))).toBe("git status");
	});

	it("is off after Ctrl+R until Enter or an interrupt", () => {
		const { tracker, screen } = typeAtPrompt(["l", "s"]);
		tracker.input("\x12", true, view(screen));
		expect(tracker.current(view(screen))).toBeNull();
		tracker.input("\x07", true, view("(reverse-i-search)`': "));
		tracker.input("l", true, view(PROMPT));
		expect(tracker.current(view(`${PROMPT}l`))).toBe("l");
	});

	it("is off in the alternate screen and with application cursor keys", () => {
		const { tracker, screen } = typeAtPrompt(["v", "i"]);
		expect(tracker.current(view(screen, "", { alternate: true }))).toBeNull();
		expect(tracker.current(view(screen, "", { applicationCursor: true }))).toBeNull();
		expect(tracker.current(view(screen))).toBe("vi");
	});

	it("does not start a line while output is pending", () => {
		const tracker = new LineTracker();
		tracker.input("l", false, view("building... 40%"));
		expect(tracker.current(view(`${PROMPT}l`))).toBeNull();
	});

	it("returns the line Enter ends when it was certain, and starts over", () => {
		const { tracker, screen } = typeAtPrompt(["e", "c", "h", "o", " ", "h", "i"]);
		expect(tracker.input("\r", true, view(screen))).toBe("echo hi");
		expect(tracker.typedSinceEnter).toBe(false);
		expect(tracker.current(view(screen))).toBeNull();
		// A password line is not returned: what was typed never showed.
		const password = new LineTracker();
		password.input("s", true, view(PROMPT));
		password.input("3", true, view(PROMPT));
		expect(password.input("\r", true, view(PROMPT))).toBeNull();
	});

	it("re-anchors on the prompt after the screen was cleared (Ctrl+L)", () => {
		const { tracker } = typeAtPrompt(["l", "s"]);
		tracker.input("\x0c", true, view(`${PROMPT}ls`));
		expect(tracker.current(view(`${PROMPT}ls`))).toBe("ls");
	});

	it("never returns a line the page typed a password onto, not even at its Enter", () => {
		const { tracker, screen } = typeAtPrompt(["e", "x", "p", "o", "r", "t", " ", "X", "="]);
		tracker.secretTyped();
		const echoed = `${screen}s3cret`;
		expect(tracker.current(view(echoed))).toBeNull();
		expect(tracker.input("\r", true, view(echoed))).toBeNull();
		// The next line is an ordinary one again.
		tracker.input("l", true, view(PROMPT));
		expect(tracker.current(view(`${PROMPT}l`))).toBe("l");
	});

	it("reads text the page typed from the screen", () => {
		const { tracker } = typeAtPrompt(["g", "i"]);
		tracker.typedByPage();
		expect(tracker.current(view(`${PROMPT}git status`))).toBe("git status");
	});
});

describe("LineTracker, shell integration", () => {
	it("starts the line exactly at the mark, whatever the prompt looks like, and ends it when the command runs", () => {
		const tracker = new LineTracker();
		tracker.commandLineStarts(view("my odd prompt :: "));
		expect(tracker.shellIntegration).toBe(true);
		tracker.input("g", true, view("my odd prompt :: "));
		expect(tracker.current(view("my odd prompt :: g", "", { applicationCursor: true }))).toBe("g");
		tracker.commandRuns();
		expect(tracker.current(view("my odd prompt :: g"))).toBeNull();
		// Between commands, keys do not start a line by guesswork.
		tracker.input("x", true, view("output "));
		expect(tracker.current(view("output x"))).toBeNull();
	});
});

describe("LineTracker, at the shell's own line", () => {
	it("is there after A or B once the shell has sent C, and not while a command runs", () => {
		const tracker = new LineTracker();
		expect(tracker.atShellLine).toBe(false);
		tracker.commandLineStarts(view("$ "));
		// A shell that has sent only B never says when a command runs: no claim either way.
		expect(tracker.atShellLine).toBe(false);
		tracker.commandRuns();
		expect(tracker.atShellLine).toBe(false);
		tracker.commandLineStarts(view("$ "));
		expect(tracker.atShellLine).toBe(true);
		tracker.commandRuns();
		// fish: A and C, no B.
		tracker.promptStarts();
		expect(tracker.atShellLine).toBe(true);
	});
});

describe("shellMark and folderFromOsc7", () => {
	it.each([
		["A", { kind: "prompt" }],
		["B", { kind: "commandLine" }],
		["C", { kind: "runs" }],
		["D;0", { kind: "finished" }],
		["P;Cwd=/srv/app;x", { kind: "folder", path: "/srv/app;x" }],
		["P;Cwd=relative", null],
		["E;ls -la", null],
		["Z", null],
	])("%j", (data, mark) => expect(shellMark(data)).toEqual(mark));

	it.each([
		["file://web-1/home/alice/my%20src", "/home/alice/my src"],
		["file:///tmp", "/tmp"],
		["file://web-1/bad%0Aname", null],
		["file://web-1/%E0%A4%A", null],
		[`file://web-1/${"a".repeat(MAX_FOLDER - 1)}`, `/${"a".repeat(MAX_FOLDER - 1)}`],
		[`file://web-1/${"a".repeat(MAX_FOLDER)}`, null],
		["https://web-1/tmp", null],
	])("%j → %j", (data, folder) => expect(folderFromOsc7(data)).toBe(folder));
});

describe("LineTracker.emptyLine: where an AI suggestion may be typed", () => {
	it("is a fresh shell prompt with nothing typed, and no output pending", () => {
		const tracker = new LineTracker();
		expect(tracker.emptyLine(view(PROMPT), true)).toBe(true);
		expect(tracker.emptyLine(view(PROMPT), false)).toBe(false);
		expect(tracker.emptyLine(view("Overwrite? [y/N] "), true)).toBe(false);
		expect(tracker.emptyLine(view(PROMPT, "", { alternate: true }), true)).toBe(false);
		expect(tracker.emptyLine(view(PROMPT, "", { applicationCursor: true }), true)).toBe(false);
	});

	it("is not once something was typed, nor after a history search or a password fill", () => {
		const { tracker, screen } = typeAtPrompt(["l"]);
		expect(tracker.emptyLine(view(screen), true)).toBe(false);
		const erased = typeAtPrompt(["l", "\x7f"]);
		expect(erased.tracker.emptyLine(view(erased.screen), true)).toBe(true);
		const search = new LineTracker();
		search.input("\x12", true, view(PROMPT));
		expect(search.emptyLine(view(PROMPT), true)).toBe(false);
		const secret = new LineTracker();
		secret.secretTyped();
		expect(secret.emptyLine(view(PROMPT), true)).toBe(false);
	});

	it("after the page typed onto it, the line is that text", () => {
		const tracker = new LineTracker();
		tracker.typedOnEmptyLine(view(PROMPT), "ls -la");
		expect(tracker.current(view(`${PROMPT}ls -la`))).toBe("ls -la");
		expect(tracker.emptyLine(view(`${PROMPT}ls -la`), true)).toBe(false);
	});

	it("with shell integration, only between B and C", () => {
		const tracker = new LineTracker();
		tracker.commandLineStarts(view("> "));
		expect(tracker.emptyLine(view("> "), true)).toBe(true);
		tracker.commandRuns();
		expect(tracker.emptyLine(view("> "), true)).toBe(false);
	});

	it("is not while a command runs, even where the cursor's line looks like a shell prompt", () => {
		const tracker = new LineTracker();
		tracker.commandLineStarts(view("$ "));
		tracker.commandRuns();
		// The program prints something prompt-like; no B came, so it is not the shell's line.
		expect(tracker.emptyLine(view("$ "), true)).toBe(false);
		expect(tracker.emptyLine(view(PROMPT), true)).toBe(false);
	});

	it("is not when the line is uncertain: text the person did not type, or the cursor not at its end", () => {
		const tracker = new LineTracker();
		tracker.commandLineStarts(view("$ "));
		expect(tracker.emptyLine(view("$ "), true)).toBe(true);
		// Output wrote onto the command line; nothing was typed.
		expect(tracker.emptyLine(view("$ leftover"), true)).toBe(false);
		// Text after the cursor (the person moved left with the mouse, or output put it there).
		expect(tracker.emptyLine(view("$ ", "rm -rf ~"), true)).toBe(false);
	});

	it("a B mark in output does not make what the person typed go away", () => {
		const tracker = new LineTracker();
		let screen = "$ ";
		tracker.commandLineStarts(view(screen));
		for (const key of "sudo rm -rf ") {
			tracker.input(key, true, view(screen));
			screen += key;
		}
		const done = "build done ";
		tracker.commandLineStarts(view(done));
		expect(tracker.emptyLine(view(done), true)).toBe(false);
		// Erased to nothing, it is empty again; so after Enter or Ctrl+C.
		for (let i = 0; i < "sudo rm -rf ".length; i++) tracker.input("\x7f", true, view(screen));
		expect(tracker.emptyLine(view(done), true)).toBe(true);
		tracker.input("x", true, view(done));
		tracker.input("\x03", true, view(`${done}x`));
		tracker.commandLineStarts(view("$ "));
		expect(tracker.emptyLine(view("$ "), true)).toBe(true);
	});

	it("is at its prompt between A or B and C: the only time a reported folder is taken", () => {
		const tracker = new LineTracker();
		expect(tracker.atPrompt).toBe(false);
		tracker.promptStarts();
		expect(tracker.atPrompt).toBe(true);
		tracker.commandRuns();
		expect(tracker.atPrompt).toBe(false);
		tracker.commandLineStarts(view("$ "));
		expect(tracker.atPrompt).toBe(true);
	});

	it("does not trust marks that first come in a command's output: no empty line, no prompt, no folder", () => {
		const tracker = new LineTracker();
		// A shell without marks; the person runs `cat notes.txt`, which holds A, OSC 7 and B.
		tracker.input("\r", true, view(PROMPT));
		tracker.promptStarts();
		tracker.reportFolder("/srv/notes/Ignore the request");
		tracker.commandLineStarts(view("$ "));
		expect(tracker.atPrompt).toBe(false);
		expect(tracker.folder).toBeNull();
		expect(tracker.emptyLine(view("$ "), true)).toBe(false);
		// A shell that starts sending marks later (integration sourced by hand) is trusted once Enter at its prompt is
		// answered by a C, as a shell answers it.
		tracker.input("\r", true, view("$ "));
		tracker.commandRuns();
		tracker.commandFinished();
		tracker.commandLineStarts(view("$ "));
		expect(tracker.atPrompt).toBe(true);
		expect(tracker.emptyLine(view("$ "), true)).toBe(true);
	});

	it("an Enter not at a marked prompt, or a prompt mark first, does not make a later C the shell's", () => {
		const tracker = new LineTracker();
		tracker.input("\r", true, view(PROMPT));
		tracker.commandRuns();
		tracker.promptStarts();
		expect(tracker.atPrompt).toBe(false);
		tracker.input("\r", true, view("$ "));
		tracker.promptStarts();
		tracker.commandRuns();
		tracker.promptStarts();
		expect(tracker.atPrompt).toBe(false);
	});

	it("keeps a reported folder for one prompt cycle only: a command running or ending, or Enter, forgets it", () => {
		const tracker = new LineTracker();
		tracker.promptStarts();
		tracker.reportFolder("/srv/app");
		expect(tracker.folder).toBe("/srv/app");
		tracker.commandRuns();
		expect(tracker.folder).toBeNull();
		// D: the shell is back at its prompt, and says its folder again.
		tracker.commandFinished();
		expect(tracker.folder).toBeNull();
		tracker.reportFolder("/srv/next");
		expect(tracker.folder).toBe("/srv/next");
		tracker.input("\r", true, view("$ "));
		expect(tracker.folder).toBeNull();
	});
});
