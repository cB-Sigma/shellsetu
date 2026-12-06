import { describe, expect, it } from "vitest";
import { baseName, breadcrumbs, extension, isValidName, joinPath, normalizePath, parentPath, planUpload, resolveInput, shellQuote } from "./paths";

describe("paths", () => {
	it("normalizes", () => {
		expect(normalizePath("/var//log/../www/")).toBe("/var/www");
		expect(normalizePath("/../..")).toBe("/");
		expect(normalizePath("")).toBe("/");
		expect(normalizePath("/a/./b")).toBe("/a/b");
	});

	it("joins, and finds parents and names", () => {
		expect(joinPath("/", "etc")).toBe("/etc");
		expect(joinPath("/var/log", "nginx")).toBe("/var/log/nginx");
		expect(parentPath("/var/log")).toBe("/var");
		expect(parentPath("/var")).toBe("/");
		expect(parentPath("/")).toBe("/");
		expect(baseName("/var/log/syslog")).toBe("syslog");
		expect(baseName("/")).toBe("/");
	});

	it("reads extensions the way a file manager does", () => {
		expect(extension("notes.TAR.GZ")).toBe("gz");
		expect(extension(".bashrc")).toBe("");
		expect(extension("Makefile")).toBe("");
	});

	it("builds breadcrumbs", () => {
		expect(breadcrumbs("/")).toEqual([{ label: "/", path: "/" }]);
		expect(breadcrumbs("/var/log/")).toEqual([
			{ label: "/", path: "/" },
			{ label: "var", path: "/var" },
			{ label: "log", path: "/var/log" },
		]);
	});

	it("resolves what was typed in the path field", () => {
		expect(resolveInput("~", "/var", "/root")).toBe("/root");
		expect(resolveInput("~/x/../y", "/var", "/root")).toBe("/root/y");
		expect(resolveInput("log", "/var", "/root")).toBe("/var/log");
		expect(resolveInput("..", "/var/log", "/root")).toBe("/var");
		expect(resolveInput(" /etc/ ", "/var", "/root")).toBe("/etc");
		expect(resolveInput("", "/var", "/root")).toBe("/var");
	});

	it("rejects names that are not a single path element", () => {
		expect(isValidName("a b.txt")).toBe(true);
		for (const bad of ["", ".", "..", "a/b", "a\0b"]) expect(isValidName(bad), JSON.stringify(bad)).toBe(false);
	});
});

describe("shellQuote", () => {
	it("leaves plain paths alone", () => {
		expect(shellQuote("/var/log/app-1.log")).toBe("/var/log/app-1.log");
	});

	it("quotes anything a shell would interpret", () => {
		expect(shellQuote("/tmp/my files")).toBe("'/tmp/my files'");
		expect(shellQuote("/tmp/$HOME;rm -rf ~")).toBe("'/tmp/$HOME;rm -rf ~'");
		expect(shellQuote("/tmp/it's")).toBe("'/tmp/it'\\''s'");
		expect(shellQuote("")).toBe("''");
		expect(shellQuote("/tmp/new\nline")).toBe("'/tmp/new\nline'");
	});
});

describe("planUpload", () => {
	it("lists the folders to create, parents first, each once", () => {
		const plan = planUpload([
			{ file: 1, relativePath: "site/css/a.css" },
			{ file: 2, relativePath: "site/index.html" },
			{ file: 3, relativePath: "site/css/deep/b.css" },
			{ file: 4, relativePath: "readme.txt" },
		]);
		expect(plan.folders).toEqual(["site", "site/css", "site/css/deep"]);
		expect(plan.files.map(entry => entry.file)).toEqual([1, 2, 3, 4]);
	});

	it("leaves out paths that could escape the target folder", () => {
		const plan = planUpload([
			{ file: 1, relativePath: "../etc/passwd" },
			{ file: 2, relativePath: "a//b" },
			{ file: 3, relativePath: "/abs" },
			{ file: 4, relativePath: "ok/file" },
		]);
		expect(plan.folders).toEqual(["ok"]);
		expect(plan.files.map(entry => entry.file)).toEqual([4]);
	});
});
