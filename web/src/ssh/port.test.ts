import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import { knownHostsKey } from "../lib/address";
import { chosenPortFor, choosePort } from "../lib/ports";
import type { WebSSH } from "./api";
import type { SessionState } from "./base";
import { FilesSession } from "./filesSession";
import { createMockWebSSH, MOCK_PASSWORD, mockControl } from "./mock";

// Whether the person is signed in (so the relay is asked for a ticket) is said per test.
const deployment = vi.hoisted(() => ({ jwt: "ada-jwt" as string | null, port: undefined as number | undefined }));
vi.mock("../auth/signIn", async original => ({ ...(await original<typeof import("../auth/signIn")>()), bearerToken: async () => deployment.jwt }));

/** A listed server the mock knows, which the relay lists on port 22. */
const STAGE: Target = { name: "stage-server-1", host: "198.51.100.5", id: "stage-server-1" };
const TICKETS = "/api/v1/relay/tickets";

const mock = createMockWebSSH();
const asked: Record<string, unknown>[] = [];
const opened: string[] = [];
const client: WebSSH = {
	...mock,
	connect(options) {
		opened.push(options.url);
		return mock.connect(options);
	},
};

/** The relay: a ticket for whatever is asked, saying the port asked for (or the one the test says it authorized). */
const relay: typeof fetch = async (input, init) => {
	if (String(input) !== TICKETS) throw new TypeError(`unexpected request to ${String(input)}`);
	const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
	asked.push(body);
	return new Response(JSON.stringify({ success: true, ticket: `ticket-${asked.length}`, port: body.port ?? deployment.port ?? 22 }));
};

/** localStorage as far as the page uses it. */
function memoryStorage() {
	const items = new Map<string, string>();
	return {
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => {
			items.set(key, value);
		},
		removeItem: (key: string) => {
			items.delete(key);
		},
	};
}

function waitFor(session: FilesSession, test: (state: SessionState) => boolean): Promise<SessionState> {
	return new Promise(resolve => {
		const check = () => test(session.state) && (resolve(session.state), true);
		if (check()) return;
		const stop = session.store.subscribe(() => {
			if (check()) stop();
		});
	});
}

const sessions: FilesSession[] = [];
/** A Files tab that trusts the host key it is asked about, and says under which name it was asked. */
function open(target: Target, options: ConstructorParameters<typeof FilesSession>[2] = {}): { session: FilesSession; hostKeys: string[] } {
	// A password login: the server is the mock's, which takes one.
	const session = new FilesSession(target, "root", { login: "password", password: MOCK_PASSWORD, ...options });
	const hostKeys: string[] = [];
	sessions.push(session);
	session.store.subscribe(() => {
		if (session.state.authPrompt) session.answerAuthPrompt([MOCK_PASSWORD]);
		if (!session.state.hostKey) return;
		hostKeys.push(knownHostsKey(session.shownTarget()).key);
		session.answerHostKey(true);
	});
	session.start();
	return { session, hostKeys };
}

const connected = (state: SessionState) => state.status === "connected";

beforeAll(() => {
	mockControl.delayScale = 0;
});

beforeEach(() => {
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("localStorage", memoryStorage());
	vi.stubGlobal("webssh", client);
	vi.stubGlobal("fetch", relay);
	authStore.patch({ status: "off" });
	deployment.jwt = "ada-jwt";
	deployment.port = undefined;
	asked.length = 0;
	opened.length = 0;
});

afterEach(() => {
	for (const session of sessions.splice(0)) session.dispose();
	vi.unstubAllGlobals();
});

describe("a listed server on a port of the person's choosing", () => {
	it("is asked for on that port: in the ticket request, which binds it, and in the address", async () => {
		const { session, hostKeys } = open(STAGE, { port: 2222 });
		await waitFor(session, connected);
		expect(asked).toEqual([{ target: "stage-server-1", port: 2222 }]);
		expect(opened).toEqual(["wss://ssh.example/api/v1/relay?target=stage-server-1&ticket=ticket-1&port=2222"]);
		expect(hostKeys).toEqual(["[stage-server-1]:2222"]);
		expect(session.shownTarget()).toMatchObject({ name: "stage-server-1", port: 2222 });
	});

	it("without sign-in, is asked for in the address alone", async () => {
		deployment.jwt = null;
		const { session } = open(STAGE, { port: 2201 });
		await waitFor(session, connected);
		expect(asked).toEqual([]);
		expect(opened).toEqual(["wss://ssh.example/api/v1/relay?target=stage-server-1&port=2201"]);
	});

	it("is not asked for when none was chosen: the ticket and the address are as they always were", async () => {
		const { session, hostKeys } = open(STAGE);
		await waitFor(session, connected);
		expect(asked).toEqual([{ target: "stage-server-1" }]);
		expect(opened).toEqual(["wss://ssh.example/api/v1/relay?target=stage-server-1&ticket=ticket-1"]);
		expect(hostKeys).toEqual(["stage-server-1"]);
	});

	it("is remembered for the server: the next tab opens there, until the default is chosen again", async () => {
		const first = open(STAGE).session;
		await waitFor(first, connected);
		first.setPort(2222);
		expect(chosenPortFor(STAGE)).toBe(2222);
		first.connect();
		await waitFor(first, connected);
		expect(asked.at(-1)).toEqual({ target: "stage-server-1", port: 2222 });

		const next = open(STAGE).session;
		expect(next.state.port).toBe(2222);
		await waitFor(next, connected);
		expect(asked.at(-1)).toEqual({ target: "stage-server-1", port: 2222 });

		next.setPort(null);
		expect(chosenPortFor(STAGE)).toBeNull();
		expect(open(STAGE).session.state.port).toBeNull();
		// A tab put back after a reload keeps the port it was on, whatever is remembered now.
		choosePort(STAGE, 2201);
		expect(open(STAGE, { restored: true, port: null }).session.state.port).toBeNull();
	});
});
