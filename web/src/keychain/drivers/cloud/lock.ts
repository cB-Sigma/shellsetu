/**
 * Writes of one person's cloud keychain, one at a time: across this browser's tabs with Web Locks, in this tab only
 * where the browser has none (every browser this page supports has them; the fallback is for others, and tests).
 */
import { KeychainError } from "../../errors";

/** Runs `run` while no other write of this person's keychain runs (in this browser). */
export type Exclusive = <T>(run: () => Promise<T>) => Promise<T>;

export function writeLock(name: string, locks: LockManager | undefined = globalThis.navigator?.locks): Exclusive {
	let queue: Promise<unknown> = Promise.resolve();
	return <T>(run: () => Promise<T>): Promise<T> => {
		const next = queue.then(() => (locks ? underWebLock(locks, name, run) : run()));
		queue = next.catch(() => undefined);
		return next;
	};
}

/** Runs `run` holding the Web Lock `name`; a browser that refuses the lock (site data blocked) is said to, plainly. */
async function underWebLock<T>(locks: LockManager, name: string, run: () => Promise<T>): Promise<T> {
	let started = false;
	try {
		return await locks.request(name, () => {
			started = true;
			return run();
		});
	} catch (error) {
		if (started) throw error;
		throw new KeychainError("refused", "This browser does not let the page keep its tabs' saves apart (it blocks this site's data), so nothing was saved. Allow this site's data in the browser's settings, then try again.");
	}
}
