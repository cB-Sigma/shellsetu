/** Small non-secret preferences in localStorage (never keys or certificates). */

function read<T>(key: string, fallback: T): T {
	try {
		const raw = globalThis.localStorage?.getItem(key);
		return raw == null ? fallback : (JSON.parse(raw) as T);
	} catch {
		return fallback;
	}
}

function write(key: string, value: unknown): void {
	try {
		globalThis.localStorage?.setItem(key, JSON.stringify(value));
	} catch {
		// Blocked or full storage only costs the preference.
	}
}

export const DEFAULT_USER = "root";

/** A login name sshd would accept; keeps obviously wrong input out of the connect call. */
export function isValidUser(user: string): boolean {
	return /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}\$?$/.test(user);
}

export const getNumber = (key: string, fallback: number): number => {
	const value = read<unknown>(`shellsetu.${key}`, fallback);
	return typeof value === "number" && Number.isFinite(value) ? value : fallback;
};
export const setNumber = (key: string, value: number) => write(`shellsetu.${key}`, value);
export const getFlag = (key: string, fallback: boolean): boolean => read<unknown>(`shellsetu.${key}`, fallback) === true;
export const setFlag = (key: string, value: boolean) => write(`shellsetu.${key}`, value);
