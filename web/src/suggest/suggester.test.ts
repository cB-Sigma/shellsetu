import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ExecResult } from "../ssh/api";
import { buildCatalogue, catalogueMatches, type Catalogue, type CatalogueNode } from "./catalogue";
import { parseLookup, type LookupId } from "./lookup";

const HISTORY_LOOKUP = "history";
const PATHS_LOOKUP = "paths";
import { HISTORY_TTL, LOOKUP_DELAY, RETRY_DELAY, MAX_SUGGESTIONS, placeOf, Suggester, type Suggestion } from "./suggester";
import { escapeWord, isLiteralWord, lineWords } from "./words";

const CATALOGUE = buildCatalogue(JSON.parse(readFileSync(new URL("./catalogue.json", import.meta.url), "utf8")) as { commands: CatalogueNode[] });

/** A server with a history file and some folders, answering lookups the way the real scripts do. */
class FakeServer {
	history = ["ls -la", "git status", "git commit -m 'wip'", "systemctl restart nginx", "git status"];
	folders: Record<string, string[]> = { "~/": ["notes/", "notes.txt", "my file", ".profile"], "/etc/": ["nginx/", "hosts", "hostname"] };
	lines: string[] = [];
	refuse = false;
	pending: Array<() => void> = [];
	/** Answers are held until release(), to see that lookups run one at a time. */
	hold = false;

	/** The stdin of each lookup, beside its command in `lines`. */
	inputs: string[] = [];
	/** The status every lookup ends with. */
	status = 0;
	/** How many of the next lookups run out of time. */
	timeouts = 0;
	/** The code the next lookups are rejected with (refuse must be set). */
	rejection = "error";

	exec = (line: LookupId, stdin: string): Promise<ExecResult> => {
		this.lines.push(line);
		this.inputs.push(stdin);
		if (this.refuse) return Promise.reject(Object.assign(new Error("refused to open a session"), { code: this.rejection }));
		const asked = parseLookup(line, stdin);
		let stdout = "";
		if (asked?.kind === "history") stdout = this.history.join("\n") + "\n";
		else if (asked?.kind === "paths") stdout = (this.folders[`${asked.home ? "~/" : ""}${asked.dir}`] ?? []).filter(name => name.startsWith(asked.prefix)).map(name => `${name}\0`).join("");
		const result = { stdout, stderr: "", code: this.status, truncated: false, timedOut: this.timeouts > 0 };
		if (this.timeouts > 0) this.timeouts--;
		if (!this.hold) return Promise.resolve(result);
		return new Promise(resolve => this.pending.push(() => resolve(result)));
	};

	release(): void {
		for (const answer of this.pending.splice(0)) answer();
	}
}

async function settle(): Promise<void> {
	for (let i = 0; i < 5; i++) await Promise.resolve();
}

function make(server: FakeServer, catalogue: Catalogue | null = CATALOGUE) {
	let now = 1000000;
	const changes = vi.fn();
	const suggester = new Suggester({
		exec: server.exec,
		catalogue: () => (catalogue ? Promise.resolve(catalogue) : new Promise<Catalogue>(() => undefined)),
		onChange: changes,
		now: () => now,
	});
	return { suggester, changes, advance: (ms: number) => (now += ms) };
}

const labels = (list: Suggestion[]) => list.map(item => item.label);

describe("Suggester", () => {
	beforeEach(() => vi.useFakeTimers());
	afterEach(() => vi.useRealTimers());

	it("suggests from the server's history, most recent first, once it is read", async () => {
		const server = new FakeServer();
		const { suggester, changes } = make(server);
		expect(suggester.suggest("git")).toEqual([]);
		await settle();
		expect(changes).toHaveBeenCalled();
		const list = suggester.suggest("git");
		expect(labels(list).slice(0, 2)).toEqual(["git status", "git commit -m 'wip'"]);
		expect(list[0]).toMatchObject({ insert: " status", kind: "history" });
		expect(server.lines).toEqual([HISTORY_LOOKUP]);
	});

	it("reads the history once, and again only after a few minutes", async () => {
		const server = new FakeServer();
		const { suggester, advance } = make(server);
		for (const line of ["g", "gi", "git", "git s"]) {
			suggester.suggest(line);
			await settle();
		}
		expect(server.lines.filter(line => line === HISTORY_LOOKUP)).toHaveLength(1);
		advance(HISTORY_TTL + 1);
		suggester.suggest("git");
		await settle();
		expect(server.lines.filter(line => line === HISTORY_LOOKUP)).toHaveLength(2);
	});

	it("puts commands typed in this tab first", async () => {
		const server = new FakeServer();
		const { suggester } = make(server);
		suggester.suggest("x");
		await settle();
		suggester.remember("git log --oneline");
		expect(labels(suggester.suggest("git "))[0]).toBe("git log --oneline");
	});

	it("looks paths up after a pause in typing, one lookup at a time, and keeps them for a while", async () => {
		const server = new FakeServer();
		server.hold = true;
		const { suggester } = make(server);
		suggester.suggest("cat ~/n");
		suggester.suggest("cat ~/no");
		// The history lookup runs; the path lookup waits for the pause and then for the history lookup.
		vi.advanceTimersByTime(LOOKUP_DELAY + 10);
		expect(server.lines).toHaveLength(1);
		server.release();
		await settle();
		expect(server.lines).toHaveLength(2);
		expect(server.lines[1]).toBe(PATHS_LOOKUP);
		expect(parseLookup(server.lines[1], server.inputs[1])).toEqual({ kind: "paths", home: true, dir: "", prefix: "no" });
		server.release();
		await settle();
		const list = suggester.suggest("cat ~/not");
		expect(labels(list)).toEqual(["notes/", "notes.txt"]);
		expect(list[0]).toMatchObject({ insert: "es/", kind: "path" });
		// Typing on in the same folder is answered from what was read: no new lookup.
		vi.advanceTimersByTime(LOOKUP_DELAY * 4);
		expect(server.lines).toHaveLength(2);
	});

	it("never looks up on every keystroke", async () => {
		const server = new FakeServer();
		const { suggester } = make(server);
		suggester.suggest("x");
		await settle();
		for (const line of ["ls /", "ls /e", "ls /et", "ls /etc", "ls /etc/", "ls /etc/h", "ls /etc/ho"]) {
			suggester.suggest(line);
			vi.advanceTimersByTime(LOOKUP_DELAY / 3);
		}
		vi.advanceTimersByTime(LOOKUP_DELAY);
		await settle();
		expect(server.lines.filter(line => line === PATHS_LOOKUP)).toHaveLength(1);
		expect(labels(suggester.suggest("ls /etc/ho"))).toEqual(["hosts", "hostname"]);
	});

	it("escapes the rest of a name as it is typed, and relative names need the folder", async () => {
		const server = new FakeServer();
		const { suggester } = make(server);
		suggester.folder = "~";
		suggester.suggest("vim m");
		vi.advanceTimersByTime(LOOKUP_DELAY + 1);
		await settle();
		await settle();
		expect(suggester.suggest("vim m")[0]).toMatchObject({ label: "my file", insert: "y\\ file" });
		suggester.folder = null;
		expect(suggester.suggest("vim m")).toEqual([]);
	});

	it("turns itself off, quietly, when the server refuses a lookup", async () => {
		const server = new FakeServer();
		server.refuse = true;
		const { suggester, changes } = make(server);
		suggester.suggest("git");
		await settle();
		expect(suggester.off).toBe(true);
		expect(changes).toHaveBeenCalled();
		expect(suggester.suggest("git")).toEqual([]);
		expect(server.lines).toHaveLength(1);
	});

	it("asks no path lookup the SSH client would refuse (over 8 KiB of stdin), and stays on", async () => {
		const server = new FakeServer();
		// As the SSH client does: more than 8 KiB of stdin is refused, which turns autocomplete off.
		const exec = server.exec;
		server.exec = (line, stdin) => (new TextEncoder().encode(stdin).length > 8192 ? Promise.reject(Object.assign(new Error("not valid: too long"), { code: "error" })) : exec(line, stdin));
		const { suggester } = make(server);
		suggester.suggest("x");
		await settle();
		suggester.suggest(`cat /${"d".repeat(5000)}/${"p".repeat(4000)}`);
		vi.advanceTimersByTime(LOOKUP_DELAY + 1);
		await settle();
		expect(server.lines).toEqual([HISTORY_LOOKUP]);
		expect(suggester.off).toBe(false);
		// Paths are still looked up for an ordinary line.
		suggester.suggest("cat /etc/h");
		vi.advanceTimersByTime(LOOKUP_DELAY + 1);
		await settle();
		expect(server.lines).toEqual([HISTORY_LOOKUP, PATHS_LOOKUP]);
	});

	it("turns itself off when the login shell cannot run a lookup (a status other than 0)", async () => {
		const server = new FakeServer();
		server.status = 127;
		const { suggester } = make(server);
		suggester.suggest("git");
		await settle();
		expect(suggester.off).toBe(true);
	});

	it("forget() cancels what waits, throws away a running lookup's answer and the history, and starts afresh", async () => {
		const server = new FakeServer();
		server.hold = true;
		const { suggester } = make(server);
		suggester.suggest("cat ~/n");
		suggester.remember("git log --oneline");
		expect(server.lines).toEqual([HISTORY_LOOKUP]);
		// The history lookup is running and a path lookup waits for the pause: autocomplete is switched off.
		suggester.forget();
		vi.advanceTimersByTime(LOOKUP_DELAY * 4);
		server.release();
		await settle();
		vi.advanceTimersByTime(LOOKUP_DELAY * 4);
		await settle();
		expect(server.lines).toEqual([HISTORY_LOOKUP]);
		// Nothing of what was read or typed is kept.
		server.hold = false;
		expect(suggester.suggest("git l").filter(item => item.kind === "history")).toEqual([]);
		// Switched on again: the history is read afresh.
		await settle();
		expect(server.lines).toEqual([HISTORY_LOOKUP, HISTORY_LOOKUP]);
		expect(labels(suggester.suggest("git")).slice(0, 1)).toEqual(["git status"]);
	});

	it("only a miss, not off: a lookup that timed out or lost its connection is tried again later", async () => {
		const server = new FakeServer();
		server.timeouts = 1;
		const { suggester, advance } = make(server);
		suggester.suggest("git");
		await settle();
		expect(suggester.off).toBe(false);
		suggester.suggest("git");
		await settle();
		expect(server.lines).toHaveLength(1);
		advance(RETRY_DELAY + 1);
		suggester.suggest("git");
		await settle();
		expect(server.lines).toHaveLength(2);
		expect(labels(suggester.suggest("git"))[0]).toBe("git status");
		server.refuse = true;
		server.rejection = "connection_lost";
		advance(HISTORY_TTL + 1);
		suggester.suggest("git");
		await settle();
		expect(suggester.off).toBe(false);
	});

	it("waits before another path lookup after one timed out", async () => {
		const server = new FakeServer();
		const { suggester, advance } = make(server);
		suggester.suggest("x");
		await settle();
		server.timeouts = 1;
		suggester.suggest("cat /etc/h");
		vi.advanceTimersByTime(LOOKUP_DELAY + 1);
		await settle();
		const paths = () => server.lines.filter(line => line === PATHS_LOOKUP).length;
		expect(paths()).toBe(1);
		suggester.suggest("cat /etc/ho");
		vi.advanceTimersByTime(LOOKUP_DELAY + 1);
		await settle();
		expect(paths()).toBe(1);
		advance(RETRY_DELAY + 1);
		suggester.suggest("cat /etc/hos");
		vi.advanceTimersByTime(LOOKUP_DELAY + 1);
		await settle();
		expect(paths()).toBe(2);
	});

	it("does not remember a line that starts with a space", () => {
		const { suggester } = make(new FakeServer());
		suggester.remember(" export TOKEN=secret");
		suggester.remember("echo kept");
		expect(labels(suggester.suggest("e"))).toContain("echo kept");
		expect(labels(suggester.suggest("e")).some(label => label.includes("TOKEN"))).toBe(false);
	});

	it("suggests from the catalogue: commands, subcommands, options", async () => {
		const server = new FakeServer();
		server.history = [];
		const { suggester } = make(server);
		suggester.suggest("x");
		await settle();
		expect(suggester.suggest("systemctl rest")[0]).toMatchObject({ label: "restart", insert: "art ", kind: "subcommand" });
		expect(labels(suggester.suggest("git com"))).toContain("commit");
		expect(suggester.suggest("journalctl --fol")[0]).toMatchObject({ label: "--follow", kind: "option" });
		expect(labels(suggester.suggest("kubec"))).toEqual(["kubectl"]);
		expect(suggester.suggest("")).toEqual([]);
		expect(suggester.suggest("   ")).toEqual([]);
	});

	it("offers at most eight, each resulting line once", async () => {
		const server = new FakeServer();
		server.history = Array.from({ length: 40 }, (_, i) => `echo ${i}`);
		const { suggester } = make(server);
		suggester.suggest("echo");
		await settle();
		const list = suggester.suggest("echo");
		expect(list).toHaveLength(MAX_SUGGESTIONS);
		expect(new Set(list.map(item => item.insert)).size).toBe(MAX_SUGGESTIONS);
	});

	it("computes suggestions well under a frame", async () => {
		const server = new FakeServer();
		server.history = Array.from({ length: 2000 }, (_, i) => `command-${i % 300} --flag ${i}`);
		const { suggester } = make(server);
		suggester.suggest("x");
		await settle();
		const lines = ["c", "command-1", "git ch", "kubectl get po", "docker run --", "systemctl st", "ls -", "tar -x"];
		const started = performance.now();
		const rounds = 200;
		for (let i = 0; i < rounds; i++) for (const line of lines) suggester.suggest(line);
		const each = (performance.now() - started) / (rounds * lines.length);
		expect(each).toBeLessThan(1);
	});
});

describe("placeOf", () => {
	it.each([
		["~/src/a", null, { place: { home: true, dir: "src/" }, prefix: "a" }],
		["~/", null, { place: { home: true, dir: "" }, prefix: "" }],
		["/etc/ng", null, { place: { home: false, dir: "/etc/" }, prefix: "ng" }],
		["/", null, { place: { home: false, dir: "/" }, prefix: "" }],
		["src/a", "/srv", { place: { home: false, dir: "/srv/src/" }, prefix: "a" }],
		["a", "/", { place: { home: false, dir: "/" }, prefix: "a" }],
		["a", "~/x", { place: { home: true, dir: "x/" }, prefix: "a" }],
		["a", "~", { place: { home: true, dir: "" }, prefix: "a" }],
		["a", null, null],
		["~root/x", null, null],
		["$HOME/x", null, null],
		["'quoted", "/", null],
		["a\\ b", "/", null],
		["*.txt", "/", null],
	])("%j in %j", (word, folder, expected) => expect(placeOf(word, folder)).toEqual(expected));
});

describe("words", () => {
	it.each([
		["git com", { words: ["git"], partial: "com" }],
		["git ", { words: ["git"], partial: "" }],
		["  ls  -la /e", { words: ["ls", "-la"], partial: "/e" }],
		["cat x | gre", { words: [], partial: "gre" }],
		["make && sudo systemctl rest", { words: ["sudo", "systemctl"], partial: "rest" }],
		["a; b", { words: [], partial: "b" }],
		["", { words: [], partial: "" }],
	])("lineWords(%j)", (line, expected) => expect(lineWords(line)).toEqual(expected));

	it("escapes what a shell would not take literally", () => {
		expect(escapeWord("my file (1) & 'it' $x `y` ~z")).toBe("my\\ file\\ \\(1\\)\\ \\&\\ \\'it\\'\\ \\$x\\ \\`y\\`\\ \\~z");
		expect(escapeWord("plain-name_1.txt")).toBe("plain-name_1.txt");
	});

	it.each([
		["~/src", true],
		["/etc/x.conf", true],
		["a~b", false],
		["$x", false],
		["'a", false],
		["a b", false],
	])("isLiteralWord(%j) is %s", (word, literal) => expect(isLiteralWord(word)).toBe(literal));
});

describe("catalogue", () => {
	it("knows the commands it promises, with Fig's licence notice", () => {
		const data = JSON.parse(readFileSync(new URL("./catalogue.json", import.meta.url), "utf8")) as { notice: string };
		expect(data.notice).toMatch(/MIT License/);
		for (const name of ["git", "docker", "kubectl", "systemctl", "journalctl", "ls", "cd", "tar", "ssh", "rsync", "curl", "apt", "dnf", "yum", "mysql", "psql", "redis-cli", "nginx"]) expect(CATALOGUE.byName.has(name)).toBe(true);
		expect(CATALOGUE.names.length).toBeGreaterThan(100);
		// Nothing a shell would take as a pattern, and no option written with an en dash.
		const words: string[] = [];
		const walk = (node: CatalogueNode) => {
			words.push(...node.n, ...(node.o ?? []).flatMap(option => option.n));
			node.s?.forEach(walk);
		};
		CATALOGUE.byName.forEach(walk);
		expect(words.filter(word => /[?*[\]\u2013\u2014]/.test(word))).toEqual([]);
	});

	it("follows subcommands and inherits persistent options", () => {
		const tiny = buildCatalogue({ commands: [{ n: ["tool"], o: [{ n: ["--global"], p: 1 }, { n: ["--top"] }], s: [{ n: ["sub"], f: 1, o: [{ n: ["-x", "--extra"], d: "Extra" }], s: [{ n: ["deep"] }] }] }] });
		expect(catalogueMatches(tiny, ["tool", "sub"], "--").hits.map(hit => hit.word)).toEqual(["--extra", "--global"]);
		expect(catalogueMatches(tiny, ["tool", "sub"], "d").hits).toEqual([{ word: "deep", kind: "subcommand", description: undefined }]);
		expect(catalogueMatches(tiny, ["tool", "sub"], "").files).toBe(true);
		expect(catalogueMatches(tiny, ["tool"], "su").hits.map(hit => hit.word)).toEqual(["sub"]);
		expect(catalogueMatches(tiny, ["tool"], "sub").hits).toEqual([]);
		expect(catalogueMatches(tiny, ["other"], "x")).toEqual({ hits: [], files: false });
		expect(catalogueMatches(tiny, [], "to").hits.map(hit => hit.word)).toEqual(["tool"]);
	});
});
