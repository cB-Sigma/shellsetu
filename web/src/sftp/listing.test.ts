import { describe, expect, it } from "vitest";
import { matchScore } from "../lib/match";
import type { FileEntry } from "../ssh/api";
import { encodeText, openText, previewKind, rangeBetween, sortEntries } from "./listing";

const entry = (name: string, extra: Partial<FileEntry> = {}): FileEntry => ({ name, path: `/d/${name}`, kind: "file", size: 0, mode: 0o644, modeText: "-rw-r--r--", modified: 0, uid: 0, gid: 0, ...extra });

describe("sortEntries", () => {
	const entries = [
		entry("b.txt", { size: 30, modified: 3 }),
		entry("a10.txt", { size: 10, modified: 1 }),
		entry("a2.txt", { size: 20, modified: 2 }),
		entry(".hidden"),
		entry("zeta", { kind: "directory" }),
		entry("link", { kind: "symlink", linkIsDirectory: true }),
		entry("Alpha", { kind: "directory" }),
	];
	const names = (list: FileEntry[]) => list.map(e => e.name);

	it("puts folders (and links to folders) first and sorts names naturally", () => {
		expect(names(sortEntries(entries, { key: "name", descending: false }, false))).toEqual(["Alpha", "link", "zeta", "a2.txt", "a10.txt", "b.txt"]);
	});

	it("keeps folders first when descending, and shows hidden files on request", () => {
		expect(names(sortEntries(entries, { key: "name", descending: true }, true))).toEqual(["zeta", "link", "Alpha", "b.txt", "a10.txt", "a2.txt", ".hidden"]);
	});

	it("sorts by size and by time", () => {
		expect(names(sortEntries(entries, { key: "size", descending: true }, false)).slice(3)).toEqual(["b.txt", "a2.txt", "a10.txt"]);
		expect(names(sortEntries(entries, { key: "modified", descending: false }, false)).slice(3)).toEqual(["a10.txt", "a2.txt", "b.txt"]);
	});

	it("does not change the list it was given", () => {
		const before = names(entries);
		sortEntries(entries, { key: "size", descending: true }, true);
		expect(names(entries)).toEqual(before);
	});
});

describe("previewKind", () => {
	it("previews images up to the limit, text by default, and nothing for binaries", () => {
		expect(previewKind({ name: "logo.SVG", size: 900 })).toEqual({ kind: "image", mime: "image/svg+xml" });
		expect(previewKind({ name: "huge.png", size: 11 * 1024 * 1024 }).kind).toBe("none");
		expect(previewKind({ name: "nginx.conf", size: 900 }).kind).toBe("text");
		expect(previewKind({ name: ".bashrc", size: 900 }).kind).toBe("text");
		expect(previewKind({ name: "backup.tar.gz", size: 900 }).kind).toBe("none");
		expect(previewKind({ name: "core.4121", size: 900 }).kind).toBe("none");
	});
});

describe("openText", () => {
	const utf8 = (text: string) => new TextEncoder().encode(text);
	const opened = (data: Uint8Array, truncated = false) => {
		const result = openText(data, truncated);
		if (result.kind !== "text") throw new Error("not text");
		return result;
	};

	it("opens plain UTF-8 for editing, and saving it unedited gives back the same bytes", () => {
		for (const text of ["", "one line\n", "no newline at the end", "tabs\tand ünïcödé, 日本語, 😀\n\n\ntrailing blank lines\n\n", "x".repeat(20_000) + "é\n"]) {
			const data = utf8(text);
			const result = opened(data);
			expect(result.readOnly).toBeNull();
			expect(result.text).toBe(text);
			expect(encodeText(result.text)).toEqual(data);
		}
	});

	it("saves an edit as exactly the edited text in UTF-8 with LF", () => {
		const result = opened(utf8("port = 22\n# naïve\n"));
		const edited = result.text.replace("22", "2222") + "last line without newline";
		expect([...encodeText(edited)]).toEqual([...utf8("port = 2222\n# naïve\nlast line without newline")]);
	});

	it("refuses to edit a file with a byte that is not UTF-8, wherever it is", () => {
		const data = utf8("a".repeat(9000) + "X" + "b".repeat(100));
		data[9000] = 0xe9; // "é" in Latin-1
		const result = opened(data);
		expect(result.readOnly).toBe("Not valid UTF-8");
		expect(result.text).toHaveLength(data.length);
		expect(result.text[9000]).toBe("\ufffd");
		expect(opened(new Uint8Array([0xff, 0xfe, 0x41])).readOnly).toBe("Not valid UTF-8");
		// A character cut short at the end of a whole file is not valid either.
		expect(opened(utf8("é").subarray(0, 1)).readOnly).toBe("Not valid UTF-8");
	});

	it("refuses Windows line endings and a lone carriage return", () => {
		expect(opened(utf8("a\r\nb\r\n")).readOnly).toBe("Windows line endings");
		expect(opened(utf8("a\r\nb\r\n")).text).toBe("a\r\nb\r\n");
		expect(opened(utf8("x".repeat(9000) + "\r\n")).readOnly).toBe("Windows line endings");
		expect(opened(utf8("progress\rbar\n")).readOnly).toBe("Windows line endings");
	});

	it("refuses a byte-order mark and keeps it in the text", () => {
		const result = opened(new Uint8Array([0xef, 0xbb, 0xbf, ...utf8("{}\n")]));
		expect(result.readOnly).toBe("Starts with a byte-order mark");
		expect(result.text).toBe("\ufeff{}\n");
		// Further in, U+FEFF is an ordinary character that round-trips.
		expect(opened(utf8("a\ufeffb")).readOnly).toBeNull();
	});

	it("refuses a file that was only read in part, even cut inside a character", () => {
		expect(opened(utf8("the first part"), true).readOnly).toBe("Too large to edit here");
		const cut = utf8("abc é").subarray(0, 5);
		expect(opened(cut, true)).toEqual({ kind: "text", text: "abc ", readOnly: "Too large to edit here" });
	});

	it("shows nothing for a file with a NUL byte", () => {
		expect(openText(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0, 1, 2]), false)).toEqual({ kind: "binary" });
		const late = utf8("a".repeat(9000) + "b");
		late[9000] = 0;
		expect(openText(late, false)).toEqual({ kind: "binary" });
	});
});

describe("rangeBetween", () => {
	it("is inclusive in both directions", () => {
		expect(rangeBetween(2, 5)).toEqual([2, 3, 4, 5]);
		expect(rangeBetween(5, 2)).toEqual([2, 3, 4, 5]);
		expect(rangeBetween(3, 3)).toEqual([3]);
	});
});

describe("matchScore", () => {
	it("needs every word and prefers names that start with the query", () => {
		expect(matchScore("", "prod-web-1")).toBeGreaterThan(0);
		expect(matchScore("db prod", "prod-db-1", "10.20.0.21")).toBeGreaterThan(0);
		expect(matchScore("prod nope", "prod-db-1")).toBe(0);
		expect(matchScore("10.20", "prod-db-1", "10.20.0.21")).toBeGreaterThan(0);
		expect(matchScore("stage", "stage-server-1")).toBeGreaterThan(matchScore("stage", "old-stage-1"));
	});
});
