import { useSyncExternalStore } from "react";

/** A minimal observable store: state is replaced, never mutated, so selectors can compare by reference. */
export interface Store<T> {
	get(): T;
	set(next: T | ((previous: T) => T)): void;
	patch(partial: Partial<T>): void;
	subscribe(listener: () => void): () => void;
}

export function createStore<T>(initial: T): Store<T> {
	let state = initial;
	const listeners = new Set<() => void>();
	const set = (next: T | ((previous: T) => T)) => {
		const value = typeof next === "function" ? (next as (previous: T) => T)(state) : next;
		if (Object.is(value, state)) return;
		state = value;
		// A copy: a listener may subscribe or unsubscribe while the others are being told.
		const current = [...listeners];
		for (const listener of current) listener();
	};
	return {
		get: () => state,
		set,
		patch: partial => set({ ...state, ...partial }),
		subscribe(listener) {
			listeners.add(listener);
			return () => listeners.delete(listener);
		},
	};
}

/** Reads a store in a component. The selector must return a stable reference for unchanged state. */
export function useStore<T>(store: Store<T>): T;
export function useStore<T, S>(store: Store<T>, selector: (state: T) => S): S;
export function useStore<T, S>(store: Store<T>, selector?: (state: T) => S) {
	return useSyncExternalStore(store.subscribe, () => (selector ? selector(store.get()) : store.get()));
}
