import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import { filesFor } from "../sftp/files";
import type { SessionState } from "./base";
import { FilesSession } from "./filesSession";
import { clearIdentity, setIdentity } from "./identity";
import { createMockWebSSH, demoIdentityFiles, mockControl } from "./mock";
import { kindLabel, sessionLabels } from "./sessions";

const TARGET: Target = { name: "prod-web-1", host: "10.0.0.1" };

/** Resolves once the session's state passes `test`; the states seen on the way are kept for the assertions. */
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

/** A Files tab that answers the host key question with yes, with the steps it went through. */
function open(target: Target = TARGET) {
	const session = new FilesSession(target, "root");
	const steps: string[] = [];
	session.store.subscribe(() => {
		const { step, hostKey } = session.state;
		if (step && steps.at(-1) !== step) steps.push(step);
		if (hostKey) session.answerHostKey(true);
	});
	session.start();
	return { session, steps };
}

const connected = (state: SessionState) => state.status === "connected";

beforeAll(async () => {
	mockControl.delayScale = 0;
	// What the page has around a session: an address, the SSH client (here the mock), no sign-in (the trial) and an
	// identity in memory.
	authStore.patch({ status: "off" });
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	const client = createMockWebSSH();
	vi.stubGlobal("webssh", client);
	const identity = demoIdentityFiles();
	setIdentity(identity, await client.inspectIdentity(identity));
});

const sessions: FilesSession[] = [];
afterEach(() => {
	for (const session of sessions.splice(0)) session.dispose();
	mockControl.failNext = 0;
});

describe("a Files tab's session", () => {
	it("connects without a shell, opening files as its last step, and lists the home folder", async () => {
		const before = mockControl.stats.bytesOut;
		const { session, steps } = open();
		sessions.push(session);
		expect(session.kind).toBe("files");
		const state = await waitFor(session, connected);
		expect(steps).toEqual(["relay", "handshake", "hostkey", "auth", "sftp"]);
		expect(state).toMatchObject({ everConnected: true, error: null, hostKey: null, unread: false, cols: 0, rows: 0 });
		// No shell ran: the mock's shell is what writes output (the greeting and the prompt).
		expect(mockControl.stats.bytesOut).toBe(before);

		const controller = filesFor(session);
		await controller.start();
		expect(controller.state.status).toBe("ready");
		expect(controller.state.path).toBe(controller.state.home);
		expect(controller.state.entries.length).toBeGreaterThan(0);
		expect(filesFor(session)).toBe(controller);
	});

	it("reports latency like a terminal tab", async () => {
		const { session } = open();
		sessions.push(session);
		await waitFor(session, connected);
		const state = await waitFor(session, s => s.latency !== null);
		expect(state.latency).toBeGreaterThan(0);
	});

	it("disconnects quietly, refuses SFTP while it is away, and connects again on request", async () => {
		const { session } = open();
		sessions.push(session);
		await waitFor(session, connected);
		session.disconnect();
		expect(session.state).toMatchObject({ status: "ended", error: { code: "closed" }, everConnected: true });
		await expect(session.sftp()).rejects.toMatchObject({ code: "connection_lost" });
		session.connect();
		await waitFor(session, connected);
		expect(await (await session.sftp()).home()).toBe("/root");
	});

	it("stops with the reason when the first connection fails, and reconnects by itself after a drop", async () => {
		mockControl.failNext = 1;
		const failing = open();
		sessions.push(failing.session);
		const ended = await waitFor(failing.session, state => state.status === "ended");
		expect(ended).toMatchObject({ everConnected: false, error: { code: "relay_unreachable" } });

		const { session } = open();
		sessions.push(session);
		await waitFor(session, connected);
		const live = await session.sftp();
		mockControl.dropAll();
		const lost = await waitFor(session, state => state.status === "reconnecting");
		expect(lost.error?.code).toBe("connection_lost");
		expect(lost.reconnect?.attempt).toBe(1);
		session.reconnectNow();
		await waitFor(session, connected);
		// A new connection has a new SFTP client.
		expect(await session.sftp()).not.toBe(live);
	});

	it("a restored tab waits to be asked, and without an identity says what is missing", async () => {
		const session = new FilesSession(TARGET, "deploy", { restored: true });
		sessions.push(session);
		session.start();
		expect(session.state).toMatchObject({ status: "ended", user: "deploy", error: { local: "restored" } });
		clearIdentity();
		session.connect();
		expect(session.state).toMatchObject({ status: "ended", error: { local: "no_identity" } });
	});
});

describe("tab labels", () => {
	it("number the tabs of one host per kind, so a terminal and a Files tab are both just the host", () => {
		const target = (name: string): Target => ({ name, host: "10.0.0.1" });
		const tabs = [
			{ id: "1", kind: "terminal" as const, target: target("dev") },
			{ id: "2", kind: "files" as const, target: target("dev") },
			{ id: "3", kind: "terminal" as const, target: target("dev") },
			{ id: "4", kind: "files" as const, target: target("other") },
			{ id: "5", kind: "files" as const, target: target("dev") },
		];
		expect([...sessionLabels(tabs).values()]).toEqual(["dev", "dev", "dev (2)", "other", "dev (2)"]);
	});

	it("name a host opened on a port of the person's choosing with that port, counted apart from its own port", () => {
		const dev: Target = { name: "dev", host: "10.0.0.1" };
		const tabs = [
			{ id: "1", kind: "terminal" as const, target: dev, state: { port: 2222 } },
			{ id: "2", kind: "terminal" as const, target: dev, state: { port: null } },
			{ id: "3", kind: "terminal" as const, target: dev, state: { port: 2222 } },
		];
		expect([...sessionLabels(tabs).values()]).toEqual(["dev:2222", "dev", "dev:2222 (2)"]);
	});

	it("say the kind in words where there is no icon", () => {
		expect(kindLabel("files", "dev (2)")).toBe("Files: dev (2)");
		expect(kindLabel("terminal", "dev")).toBe("Terminal: dev");
	});
});
