import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { WebSSH } from "./api";
import { whenReady } from "./loader";

const client = { version: "test" } as WebSSH;

/** The page's document, as far as visibility goes. */
class FakeDocument extends EventTarget {
	visibilityState: DocumentVisibilityState = "visible";
	set(state: DocumentVisibilityState): void {
		this.visibilityState = state;
		this.dispatchEvent(new Event("visibilitychange"));
	}
}
const page = new FakeDocument();

beforeEach(() => {
	vi.useFakeTimers();
	vi.stubGlobal("document", page);
	page.set("visible");
	vi.stubGlobal("webssh", undefined);
});

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe("waiting for the SSH client to start", () => {
	it("resolves when the client says it is ready, without any timer left behind", async () => {
		const ready = whenReady(15_000);
		expect(typeof globalThis.onWebSSHReady).toBe("function");
		vi.stubGlobal("webssh", client);
		globalThis.onWebSSHReady?.();
		await expect(ready.promise).resolves.toBe(client);
		expect(globalThis.onWebSSHReady).toBeUndefined();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("resolves when the client was ready before anyone asked", async () => {
		const ready = whenReady(15_000);
		vi.stubGlobal("webssh", client);
		ready.check();
		await expect(ready.promise).resolves.toBe(client);
	});

	it("gives up after the time limit in a page that is shown", async () => {
		const ready = whenReady(15_000);
		const failed = expect(ready.promise).rejects.toThrow("did not start in time");
		await vi.advanceTimersByTimeAsync(15_000);
		await failed;
	});

	it("counts only the time the page is shown: hidden time stands still, and a brief look does not end it", async () => {
		page.set("hidden");
		const ready = whenReady(15_000);
		let failed = false;
		ready.promise.catch(() => (failed = true));
		await vi.advanceTimersByTimeAsync(10 * 60_000);
		page.set("visible");
		await vi.advanceTimersByTimeAsync(10_000);
		page.set("hidden");
		await vi.advanceTimersByTimeAsync(10 * 60_000);
		page.set("visible");
		await vi.advanceTimersByTimeAsync(4_000);
		expect(failed).toBe(false);
		await vi.advanceTimersByTimeAsync(1_000);
		expect(failed).toBe(true);
	});

	it("starts when the client does, after a long time hidden", async () => {
		page.set("hidden");
		const ready = whenReady(15_000);
		await vi.advanceTimersByTimeAsync(10 * 60_000);
		vi.stubGlobal("webssh", client);
		globalThis.onWebSSHReady?.();
		await expect(ready.promise).resolves.toBe(client);
	});

	it("fails when the client exits while starting", async () => {
		const ready = whenReady(15_000);
		ready.exited("The SSH client exited while starting.");
		await expect(ready.promise).rejects.toThrow("exited while starting");
	});
});
