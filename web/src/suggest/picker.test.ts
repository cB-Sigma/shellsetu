import { describe, expect, it } from "vitest";
import type { IdentitySummary } from "../keychain/model";
import { pickerOrder, pickerSections } from "./picker";

const id = (n: number) => `${"a".repeat(19)}${n}`;

const IDENTITIES: IdentitySummary[] = [
	{ id: id(1), label: "Ops admin", user: "admin", kind: "password" },
	{ id: id(2), label: "Deploy key", user: "deploy", kind: "key", key: id(9) },
	{ id: id(3), label: "Web root", user: "root", kind: "password" },
	{ id: id(4), label: "DB backup", user: "postgres", kind: "password" },
	{ id: id(5), label: "Root via key", user: "root", kind: "key", key: id(9) },
];

describe("pickerSections", () => {
	it("lists the identities with a password, those of this server first, keys never", () => {
		const sections = pickerSections(IDENTITIES, new Set([id(3), id(5)]));
		expect(sections.forServer.map(entry => entry.label)).toEqual(["Web root"]);
		expect(sections.others.map(entry => entry.label)).toEqual(["Ops admin", "DB backup"]);
		expect(pickerOrder(sections).map(entry => entry.id)).toEqual([id(3), id(1), id(4)]);
	});

	it("keeps keychain order within a section", () => {
		const sections = pickerSections(IDENTITIES, new Set([id(4), id(1)]));
		expect(sections.forServer.map(entry => entry.label)).toEqual(["Ops admin", "DB backup"]);
		expect(sections.others.map(entry => entry.label)).toEqual(["Web root"]);
	});

	it("searches label and user name, every word, case aside", () => {
		const search = (query: string) => pickerOrder(pickerSections(IDENTITIES, new Set([id(3)]), query)).map(entry => entry.label);
		expect(search("ROOT")).toEqual(["Web root"]);
		expect(search("postgres")).toEqual(["DB backup"]);
		expect(search("  ad  min ")).toEqual(["Ops admin"]);
		expect(search("web admin")).toEqual([]);
		expect(search("deploy")).toEqual([]);
		expect(search("")).toEqual(["Web root", "Ops admin", "DB backup"]);
	});

	it("is empty for an empty keychain", () => {
		expect(pickerSections([], new Set([id(1)]))).toEqual({ forServer: [], others: [] });
	});
});
