/** Unix permission bits for the permissions dialog: between the nine checkboxes, the octal field and the mode number. */

export type PermissionClass = "owner" | "group" | "other";
export type PermissionKind = "read" | "write" | "execute";

export const CLASSES: readonly PermissionClass[] = ["owner", "group", "other"];
export const KINDS: readonly PermissionKind[] = ["read", "write", "execute"];

/** The bit of one checkbox: owner read is 0o400, other execute is 0o001. */
export function permissionBit(who: PermissionClass, kind: PermissionKind): number {
	const shift = (2 - CLASSES.indexOf(who)) * 3;
	return (4 >> KINDS.indexOf(kind)) << shift;
}

export function hasPermission(mode: number, who: PermissionClass, kind: PermissionKind): boolean {
	return (mode & permissionBit(who, kind)) !== 0;
}

/** `mode` with one permission switched on or off; setuid, setgid and sticky bits are kept. */
export function withPermission(mode: number, who: PermissionClass, kind: PermissionKind, on: boolean): number {
	const bit = permissionBit(who, kind);
	return on ? mode | bit : mode & ~bit;
}

/** 0o644 → "644"; special bits show as a fourth digit: 0o4755 → "4755". */
export function toOctal(mode: number): string {
	const bits = mode & 0o7777;
	return bits.toString(8).padStart(bits > 0o777 ? 4 : 3, "0");
}

/** "644", "0644" or "4755" → the mode; null for anything that is not three or four octal digits. */
export function parseOctal(text: string): number | null {
	const trimmed = text.trim();
	return /^[0-7]{3,4}$/.test(trimmed) ? Number.parseInt(trimmed, 8) : null;
}

/** The nine letters `ls -l` prints after the type, with s/S and t/T for the special bits: 0o755 → "rwxr-xr-x". */
export function symbolic(mode: number): string {
	const letters = [...CLASSES].flatMap(who => KINDS.map(kind => (hasPermission(mode, who, kind) ? "rwx"[KINDS.indexOf(kind)] : "-")));
	const special: [number, number, string][] = [
		[0o4000, 2, "s"],
		[0o2000, 5, "s"],
		[0o1000, 8, "t"],
	];
	for (const [bit, index, letter] of special) {
		if (mode & bit) letters[index] = letters[index] === "x" ? letter : letter.toUpperCase();
	}
	return letters.join("");
}
