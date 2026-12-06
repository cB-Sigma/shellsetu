import { describe, expect, it } from "vitest";
import { hasPermission, parseOctal, permissionBit, symbolic, toOctal, withPermission } from "./chmod";

describe("permission bits", () => {
	it("maps each checkbox to its bit", () => {
		expect(permissionBit("owner", "read")).toBe(0o400);
		expect(permissionBit("owner", "write")).toBe(0o200);
		expect(permissionBit("owner", "execute")).toBe(0o100);
		expect(permissionBit("group", "read")).toBe(0o040);
		expect(permissionBit("group", "execute")).toBe(0o010);
		expect(permissionBit("other", "write")).toBe(0o002);
		expect(permissionBit("other", "execute")).toBe(0o001);
	});

	it("reads and switches single permissions", () => {
		expect(hasPermission(0o644, "owner", "write")).toBe(true);
		expect(hasPermission(0o644, "group", "write")).toBe(false);
		expect(withPermission(0o644, "owner", "execute", true)).toBe(0o744);
		expect(withPermission(0o755, "other", "read", false)).toBe(0o751);
		expect(withPermission(0o644, "owner", "read", true)).toBe(0o644);
	});

	it("keeps the special bits when a permission changes", () => {
		expect(withPermission(0o4755, "other", "execute", false)).toBe(0o4754);
	});
});

describe("octal text", () => {
	it("formats with three digits, four when special bits are set", () => {
		expect(toOctal(0o644)).toBe("644");
		expect(toOctal(0o7)).toBe("007");
		expect(toOctal(0o4755)).toBe("4755");
		// File type bits above the permissions are not part of it.
		expect(toOctal(0o100644)).toBe("644");
	});

	it("parses three or four octal digits and nothing else", () => {
		expect(parseOctal("644")).toBe(0o644);
		expect(parseOctal(" 0755 ")).toBe(0o755);
		expect(parseOctal("4755")).toBe(0o4755);
		for (const bad of ["", "64", "888", "rwx", "12345", "6 4 4", "-644"]) expect(parseOctal(bad), bad).toBeNull();
	});
});

describe("symbolic", () => {
	it("prints what ls -l prints", () => {
		expect(symbolic(0o755)).toBe("rwxr-xr-x");
		expect(symbolic(0o640)).toBe("rw-r-----");
		expect(symbolic(0)).toBe("---------");
		expect(symbolic(0o4755)).toBe("rwsr-xr-x");
		expect(symbolic(0o2644)).toBe("rw-r-Sr--");
		expect(symbolic(0o1777)).toBe("rwxrwxrwt");
	});
});
