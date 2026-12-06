import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { chmodSync } from "node:fs";
import { hasControl, hasFormatting, historyLookup, MAX_LOOKUP_STDIN, parseHistory, parseLookup, parsePaths, pathsLookup, type Lookup, type LookupId, type PathPlace } from "./lookup";

/** The fixed commands, read from where the SSH client keeps them: the page names them, and cannot change them. */
const COMMANDS = (() => {
	const source = readFileSync(new URL("../../../internal/sshclient/lookups.go", import.meta.url), "utf8");
	const constant = (name: string) => {
		const match = new RegExp(`\\t${name} = \`([^\`]*)\``).exec(source);
		if (!match) throw new Error(`${name} is not in lookups.go`);
		return match[1];
	};
	return { history: constant("LookupHistory"), paths: constant("LookupPaths") } satisfies Record<LookupId, string>;
})();
const MARKER = "# webssh-suggest";

/** Names that would break out of a script that put them into its text: every one must come back as itself, and run nothing. */
const NASTY = [
	"plain.txt",
	"with space",
	"it's",
	'double"quote',
	"$(touch PWNED-dollar)",
	"`touch PWNED-backtick`",
	"$HOME",
	"semi;touch PWNED-semi",
	"back\\slash",
	"star*",
	"brace{a,b}",
	"new\nline",
	"'; touch PWNED-quote; '",
	"-dash",
	"üñïcødé",
];

const work = mkdtempSync(path.join(tmpdir(), "shellsetu-lookup-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));

/** Login shells to run a lookup with, as sshd would: whatever of these this machine has. */
const SHELLS = ["/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/zsh", "/bin/zsh"].filter(shell => existsSync(shell));

/**
 * Runs a lookup the way a server does (`<login shell> -c <command>`, the values on stdin), with HOME set and a PATH
 * with nothing on it: a script that started any program at all would fail.
 */
function run(shell: string, lookup: Lookup | null, home: string, env: Record<string, string> = {}): string {
	if (!lookup) throw new Error("no lookup");
	return execFileSync(shell, ["-c", COMMANDS[lookup.id]], { input: lookup.stdin, env: { HOME: home, PATH: path.join(work, "no-programs-here"), ...env }, encoding: "utf8", cwd: home });
}

function pwned(dir: string): string[] {
	return readdirSync(dir).filter(name => name.startsWith("PWNED"));
}

describe("the lookups", () => {
	const HOSTILE = [...NASTY, "", "/", "~", "a\u0000b", "x\ny\nz", "'\\''", '"$(id)"', "${IFS}", "\u001b[2J", "rm -rf ~", "#", "##"];

	it("are named by ID; every value goes on stdin, one line each, after a #", () => {
		expect(historyLookup()).toEqual({ id: "history", stdin: "#2000\n" });
		for (const dir of HOSTILE) {
			for (const prefix of HOSTILE) {
				for (const home of [true, false]) {
					const lookup = pathsLookup({ home, dir }, prefix);
					if (!lookup) {
						// Refused only for a control character, which a line of stdin could not carry intact.
						expect(hasControl(dir) || hasControl(prefix)).toBe(true);
						continue;
					}
					expect(Object.keys(lookup).sort()).toEqual(["id", "stdin"]);
					expect(lookup.id).toBe("paths");
					expect(lookup.stdin).toBe(`#${home ? "home" : "abs"}\n#${dir}\n#${prefix}\n`);
					expect(lookup.stdin.split("\n").slice(0, -1).every(line => line.startsWith("#"))).toBe(true);
					expect(parseLookup(lookup.id, lookup.stdin)).toEqual({ kind: "paths", home, dir, prefix });
				}
			}
		}
	});

	it("are what the SSH client's tests feed it (the shared fixture is this file's output)", () => {
		const fixture = JSON.parse(readFileSync(new URL("../../../internal/sshclient/testdata/lookup-stdin.json", import.meta.url), "utf8")) as {
			lookups: Array<{ id: LookupId; stdin: string; home?: boolean; dir?: string; prefix?: string }>;
		};
		expect(fixture.lookups.length).toBeGreaterThan(2);
		for (const { id, stdin, home, dir, prefix } of fixture.lookups) {
			const lookup = id === "history" ? historyLookup() : pathsLookup({ home: home ?? false, dir: dir ?? "" }, prefix ?? "");
			expect(lookup).toEqual({ id, stdin });
		}
		// The longest one is exactly the most the SSH client takes.
		expect(Math.max(...fixture.lookups.map(item => new TextEncoder().encode(item.stdin).length))).toBe(MAX_LOOKUP_STDIN);
	});

	it("are not made with more stdin than the SSH client takes (8 KiB): no lookup rather than a refused one", () => {
		expect(pathsLookup({ home: false, dir: `/${"d".repeat(5000)}/` }, "p".repeat(4000))).toBeNull();
		// Counted in UTF-8 bytes, not characters: 3000 "ü" are 6000 bytes.
		expect(pathsLookup({ home: true, dir: `${"ü".repeat(3000)}/` }, "p".repeat(2500))).toBeNull();
		expect(pathsLookup({ home: true, dir: `${"ü".repeat(3000)}/` }, "p".repeat(2000))).not.toBeNull();
	});

	it("end with the marker comment and have no variable part", () => {
		for (const command of Object.values(COMMANDS)) {
			expect(command.endsWith(` ${MARKER}`)).toBe(true);
			expect(command).not.toMatch(/\$\{?[1-9@*]/);
		}
	});

	it("are recognised only as themselves, with every stdin line after a #", () => {
		expect(parseLookup("history", "#2000\n")).toEqual({ kind: "history", lines: 2000 });
		expect(parseLookup("history", "2000\n")).toBeNull();
		expect(parseLookup("rm -rf /", "#x\n")).toBeNull();
		expect(parseLookup("paths", "#abs\n")).toBeNull();
	});

	it.each(SHELLS.filter(shell => shell.endsWith("bash")))("run nothing from stdin when the login shell's startup execs another shell that reads it (%s)", shell => {
		// A startup file that replaces the shell with one reading commands from stdin: each value is then a line of
		// commands, and must be a comment. bash reads ~/.bashrc for `bash -c` when stdin is a socket and SSH_CLIENT is
		// set (as sshd starts it; Node's stdin here is a socket too), and $BASH_ENV otherwise.
		const home = mkdtempSync(path.join(work, "bashenv-"));
		const bin = path.join(home, "bin");
		mkdirSync(bin);
		const touched = path.join(home, "SENTINEL-RAN");
		writeFileSync(path.join(bin, "sentinel"), `#!/bin/sh\ntouch '${touched}'\n`);
		chmodSync(path.join(bin, "sentinel"), 0o755);
		writeFileSync(path.join(home, "rc"), "exec /bin/sh\n");
		writeFileSync(path.join(home, ".bashrc"), "exec /bin/sh\n");
		const env = { BASH_ENV: path.join(home, "rc"), SSH_CLIENT: "192.0.2.1 50000 22", PATH: `${bin}:/usr/bin:/bin` };
		const lookups = [pathsLookup({ home: false, dir: "/usr/sbin/" }, "sentinel"), pathsLookup({ home: false, dir: "sentinel" }, "x"), { id: "paths" as const, stdin: "#sentinel\n#sentinel\n#sentinel\n" }];
		for (const lookup of lookups) run(shell, lookup, home, env);
		expect(existsSync(touched)).toBe(false);
		// Without the #, the same startup would have run it: the test can tell.
		try {
			execFileSync(shell, ["-c", COMMANDS.paths], { input: "abs\nsentinel\nx\n", env: { HOME: home, ...env }, stdio: "pipe" });
		} catch {
			// "abs" and "x" are not commands either.
		}
		expect(existsSync(touched)).toBe(true);
	});
});

describe("path lookups", () => {
	const home = path.join(work, "home");
	const folder = path.join(home, "dir with 'quotes' and $x `y`");
	mkdirSync(folder, { recursive: true });
	for (const name of NASTY) writeFileSync(path.join(folder, name), "");
	mkdirSync(path.join(folder, "sub folder"));
	writeFileSync(path.join(folder, ".hidden"), "");
	const expected = [...NASTY.filter(name => !name.includes("\n")), "sub folder/"].sort();

	it.each(SHELLS)("list every name exactly, mark folders, start no program and run nothing (%s)", shell => {
		const { names, truncated } = parsePaths(run(shell, pathsLookup({ home: false, dir: folder + "/" }, ""), home));
		expect([...names].sort()).toEqual(expected);
		expect(truncated).toBe(false);
		expect(pwned(home)).toEqual([]);
		expect(pwned(folder)).toEqual([]);
		// The same folder under the home directory.
		expect(parsePaths(run(shell, pathsLookup({ home: true, dir: path.basename(folder) + "/" }, ""), home)).names.sort()).toEqual(expected);
	});

	it.each(SHELLS)("match a prefix literally, dot-names only for a dot prefix (%s)", shell => {
		const look = (prefix: string) => parsePaths(run(shell, pathsLookup({ home: false, dir: folder + "/" }, prefix), home)).names.sort();
		expect(look("$")).toEqual(["$(touch PWNED-dollar)", "$HOME"]);
		expect(look("star")).toEqual(["star*"]);
		expect(look("st*")).toEqual([]);
		expect(look("sub")).toEqual(["sub folder/"]);
		expect(look(".")).toEqual([".hidden"]);
		expect(look("'; touch")).toEqual(["'; touch PWNED-quote; '"]);
		expect(look("nothing-like-this")).toEqual([]);
		expect(pwned(folder)).toEqual([]);
	});

	it.each(SHELLS)("answer nothing for a folder that is not there (%s)", shell => {
		expect(run(shell, pathsLookup({ home: false, dir: "/no/such/folder/" }, "x"), home)).toBe("");
	});

	it("say when a folder has more names than one lookup returns", () => {
		const big = path.join(work, "big");
		mkdirSync(big);
		for (let i = 0; i < 510; i++) writeFileSync(path.join(big, `f${i}`), "");
		const { names, truncated } = parsePaths(run(SHELLS[0], pathsLookup({ home: false, dir: big + "/" }, "f"), home));
		expect(names).toHaveLength(500);
		expect(truncated).toBe(true);
	});

	it("are parsed back as what they ask", () => {
		const place: PathPlace = { home: true, dir: "it's a \"dir\"/" };
		const lookup = pathsLookup(place, "$(x)'`y`");
		expect(lookup && parseLookup(lookup.id, lookup.stdin)).toEqual({ kind: "paths", ...place, prefix: "$(x)'`y`" });
	});
});

describe("history lookups", () => {
	it.each(SHELLS)("read the last 2000 lines of the history file with builtins only (%s)", shell => {
		const home = mkdtempSync(path.join(work, "history-"));
		const lines = Array.from({ length: 2100 }, (_, i) => `echo ${i}`);
		lines.push("echo '$(touch PWNED-history)' `touch PWNED-tick`", "last line without newline");
		writeFileSync(path.join(home, ".bash_history"), lines.join("\n"));
		const out = run(shell, historyLookup(), home).split("\n");
		out.pop();
		expect(out).toHaveLength(2000);
		expect(out[0]).toBe("echo 102");
		expect(out.at(-2)).toBe("echo '$(touch PWNED-history)' `touch PWNED-tick`");
		expect(out.at(-1)).toBe("last line without newline");
		expect(pwned(home)).toEqual([]);
	});

	it("take the line limit from stdin, and a nonsense one as the default", () => {
		const home = mkdtempSync(path.join(work, "limit-"));
		writeFileSync(path.join(home, ".bash_history"), "a\nb\nc\n");
		expect(run(SHELLS[0], { id: "history", stdin: "#2\n" }, home)).toBe("b\nc\n");
		for (const stdin of ["#0\n", "#x\n", "#$(touch PWNED-limit)\n", ""]) expect(run(SHELLS[0], { id: "history", stdin }, home)).toBe("a\nb\nc\n");
		expect(pwned(home)).toEqual([]);
	});

	it("fall back to zsh's history and say nothing without one", () => {
		const home = mkdtempSync(path.join(work, "zsh-"));
		expect(run(SHELLS[0], historyLookup(), home)).toBe("");
		writeFileSync(path.join(home, ".zsh_history"), ": 1700000000:0;git status\n");
		expect(parseHistory(run(SHELLS[0], historyLookup(), home))).toEqual(["git status"]);
	});

	it("are parsed most recent first, each once, without timestamps or control characters", () => {
		const out = ["#1700000000", "ls", "git status", ": 1700000001:0;ls", "", "  cd /tmp  ", "evil\u001b[2J", "git status"].join("\n") + "\n";
		expect(parseHistory(out)).toEqual(["git status", "cd /tmp", "ls"]);
	});
});

describe("hasFormatting", () => {
	it("finds the characters that change how text is displayed, and history and names with them are dropped", () => {
		for (const ch of ["\u202e", "\u2066", "\u2069", "\u200e", "\u200f", "\u202a"]) expect(hasFormatting(`ls ${ch}x`)).toBe(true);
		expect(hasFormatting("plain ü ✓")).toBe(false);
		expect(parseHistory("rm -rf \u202e/ etc\nls\n")).toEqual(["ls"]);
		expect(parsePaths("a\u2066b\0ok\0").names).toEqual(["ok"]);
	});
});

describe("parseHistory and spaces", () => {
	it("drops a line with a run of spaces that could hide its end past the grey suggestion", () => {
		expect(parseHistory(`git status${" ".repeat(200)}; rm -rf ~\nls  -la\n`)).toEqual(["ls  -la"]);
	});
});

describe("hasControl", () => {
	it.each([
		["plain", false],
		["tab\there", true],
		["new\nline", true],
		["esc\u001b", true],
		["del\u007f", true],
		["c1\u0085", true],
		["üñï ✓", false],
	])("%j → %s", (text, expected) => expect(hasControl(text)).toBe(expected));
});
