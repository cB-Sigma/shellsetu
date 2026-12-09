/**
 * What `run` returns, as a promise, or what it throws, as a rejection with that same value: the promise an async
 * function that never awaits would give, for functions that must return a promise but have nothing to wait for. `run`
 * is called at once, as an async function's body is.
 */
export function settle<T>(run: () => T | PromiseLike<T>): Promise<T> {
	return new Promise<T>(resolve => resolve(run())); // NOSONAR: not Promise.resolve(run()), which would throw at once instead of rejecting
}
