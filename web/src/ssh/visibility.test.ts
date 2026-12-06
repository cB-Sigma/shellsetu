import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import type { SessionState } from "./base";
import { FilesSession } from "./filesSession";
import { setIdentity } from "./identity";
import { createMockWebSSH, demoIdentityFiles, mockControl } from "./mock";
import { followVisibility, holdsLock, pageHidden, resetVisibility } from "./visibility";

const TARGET: Target = { name: "prod-web-1", host: "web-1.example" };

/** The page's document, as far as visibility goes: its state is the test's to set, with the events a browser sends. */
class FakeDocument extends EventTarget {
	visibilityState: DocumentVisibilityState = "visible";
	set(state: DocumentVisibilityState): void {
		this.visibilityState = state;
		this.dispatchEvent(new Event("visibilitychange"));
	}
}
const page = new FakeDocument();
const client = createMockWebSSH();

function waitFor(session: FilesSession, test: (state: SessionState) => boolean): Promise<SessionState> {
	return new Promise(resolve => {
		const check = () => {
			if (!test(session.state)) return false;
			resolve(session.state);
			return true;
		};
		if (check()) return;
		const stop = session.store.subscribe(() => {
			if (check()) stop();
		});
	});
}

const connected = (state: SessionState) => state.status === "connected";

function open(): FilesSession {
	const session = new FilesSession(TARGET, "root");
	session.store.subscribe(() => {
		if (session.state.hostKey) session.answerHostKey(true);
	});
	session.start();
	sessions.push(session);
	return session;
}

beforeAll(async () => {
	vi.stubGlobal("document", page);
	mockControl.delayScale = 0;
	authStore.patch({ status: "off" });
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("webssh", client);
	const identity = demoIdentityFiles();
	setIdentity(identity, await client.inspectIdentity(identity));
});

const sessions: FilesSession[] = [];
afterEach(() => {
	vi.useRealTimers();
	for (const session of sessions.splice(0)) session.dispose();
	page.set("visible");
	resetVisibility();
});

describe("page visibility", () => {
	it("counts a hidden or a frozen page as hidden", () => {
		expect(pageHidden()).toBe(false);
		page.set("hidden");
		expect(pageHidden()).toBe(true);
		page.set("visible");
		const told: boolean[] = [];
		const stop = followVisibility({ setHidden: hidden => told.push(hidden) });
		page.dispatchEvent(new Event("freeze"));
		expect(pageHidden()).toBe(true);
		page.dispatchEvent(new Event("resume"));
		page.set("hidden");
		stop();
		page.set("visible");
		expect(told).toEqual([true, false, true]);
	});

	it("holds a Web Lock while a connection lives, so the browser does not freeze the page (best effort)", async () => {
		const requests: { name: string; mode?: string; released: Promise<unknown> }[] = [];
		vi.stubGlobal("navigator", {
			locks: {
				request: (name: string, options: LockOptions, callback: () => Promise<unknown>) => {
					requests.push({ name, mode: options.mode, released: callback() });
					return Promise.resolve();
				},
			},
		});
		const first = followVisibility({ setHidden: () => undefined });
		const second = followVisibility({ setHidden: () => undefined });
		expect(requests.map(request => [request.name, request.mode])).toEqual([["shellsetu-live-session", "shared"]]);
		first();
		first();
		expect(holdsLock()).toBe(true);
		second();
		expect(holdsLock()).toBe(false);
		await requests[0].released;
	});

	it("tells a connection that starts in a hidden page at once", () => {
		page.set("hidden");
		const told: boolean[] = [];
		followVisibility({ setHidden: hidden => told.push(hidden) })();
		expect(told).toEqual([true]);
	});

	it("tells the SSH client of a live session when its page is hidden and shown, and stops when the connection goes", async () => {
		const session = open();
		await waitFor(session, connected);
		page.set("hidden");
		expect(mockControl.stats.hidden).toBe(true);
		page.set("visible");
		expect(mockControl.stats.hidden).toBe(false);
		session.disconnect();
		page.set("hidden");
		expect(mockControl.stats.hidden).toBe(false);
	});
});

describe("a connection lost while the page is hidden", () => {
	it("is not tried again until the page is shown, then reconnects by itself and says it was lost in the background", async () => {
		const session = open();
		await waitFor(session, connected);
		const connects = mockControl.stats.connects;
		page.set("hidden");
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		mockControl.dropAll();
		const lost = await waitFor(session, state => state.status === "reconnecting");
		expect(lost.reconnect).toMatchObject({ attempt: 1, background: true });
		// The backoff runs out while the page is hidden: the attempt waits for the page instead.
		await vi.advanceTimersByTimeAsync(60_000);
		expect(session.state.reconnect).toEqual({ attempt: 1, at: null, background: true });
		expect(mockControl.stats.connects).toBe(connects);
		vi.useRealTimers();

		page.set("visible");
		expect(session.state.reconnect).toMatchObject({ attempt: 1, background: true });
		await waitFor(session, connected);
		expect(mockControl.stats.connects).toBe(connects + 1);
		expect(session.state.reconnect).toBeNull();
	});

	it("a drop in view reconnects after the backoff as before, without the background note", async () => {
		const session = open();
		await waitFor(session, connected);
		mockControl.dropAll();
		const lost = await waitFor(session, state => state.status === "reconnecting");
		expect(lost.reconnect?.background).toBeUndefined();
		expect(lost.reconnect?.at).not.toBeNull();
		await waitFor(session, connected);
	});

	it("a drop in view that waits for the page because the person switched away during the backoff has no background note", async () => {
		const session = open();
		await waitFor(session, connected);
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		mockControl.dropAll();
		await waitFor(session, state => state.status === "reconnecting");
		page.set("hidden");
		await vi.advanceTimersByTimeAsync(60_000);
		expect(session.state.reconnect).toEqual({ attempt: 1, at: null, background: undefined });
		vi.useRealTimers();
		page.set("visible");
		await waitFor(session, connected);
	});

	it("stops waiting for the page when the person stops the reconnect", async () => {
		const session = open();
		await waitFor(session, connected);
		const connects = mockControl.stats.connects;
		page.set("hidden");
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		mockControl.dropAll();
		await waitFor(session, state => state.status === "reconnecting");
		await vi.advanceTimersByTimeAsync(60_000);
		vi.useRealTimers();
		session.disconnect();
		page.set("visible");
		await new Promise(resolve => setTimeout(resolve, 20));
		expect(session.state.status).toBe("ended");
		expect(mockControl.stats.connects).toBe(connects);
	});
});
