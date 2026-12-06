import { afterEach, describe, expect, it } from "vitest";
import { markStale, orStale, staleBuildStore, watchForStaleBuild } from "./staleBuild";

const Panel = () => null;
const Placeholder = () => null;

afterEach(() => staleBuildStore.set(false));

describe("orStale", () => {
	it("passes a module that loads through and leaves the build current", async () => {
		const loaded = await orStale(() => Promise.resolve({ default: Panel }), Placeholder)();
		expect(loaded.default).toBe(Panel);
		expect(staleBuildStore.get()).toBe(false);
	});

	it("renders the placeholder and marks the build stale when the old chunk is gone (404)", async () => {
		const missing = () => Promise.reject(new TypeError("Failed to fetch dynamically imported module: /assets/FilesPanel-0ld0ld.js"));
		const loaded = await orStale(missing, Placeholder)();
		expect(loaded.default).toBe(Placeholder);
		expect(staleBuildStore.get()).toBe(true);
	});
});

describe("watchForStaleBuild", () => {
	it("marks the build stale on Vite's preload error, and stops when asked", () => {
		const target = new EventTarget();
		const stop = watchForStaleBuild(target);
		target.dispatchEvent(new Event("other"));
		expect(staleBuildStore.get()).toBe(false);
		target.dispatchEvent(new Event("vite:preloadError"));
		expect(staleBuildStore.get()).toBe(true);
		staleBuildStore.set(false);
		stop();
		target.dispatchEvent(new Event("vite:preloadError"));
		expect(staleBuildStore.get()).toBe(false);
	});

	it("never reloads the page by itself", () => {
		let reloads = 0;
		const original = globalThis.location;
		Object.defineProperty(globalThis, "location", { value: { reload: () => reloads++ }, configurable: true });
		try {
			markStale();
			const target = new EventTarget();
			watchForStaleBuild(target)();
			expect(reloads).toBe(0);
		} finally {
			Object.defineProperty(globalThis, "location", { value: original, configurable: true });
		}
	});
});

describe("markStale", () => {
	it("says nothing about a new build to a browser that knows it is offline", () => {
		const original = Object.getOwnPropertyDescriptor(globalThis, "navigator");
		Object.defineProperty(globalThis, "navigator", { value: { onLine: false }, configurable: true });
		try {
			markStale();
			expect(staleBuildStore.get()).toBe(false);
		} finally {
			if (original) Object.defineProperty(globalThis, "navigator", original);
		}
	});
});
