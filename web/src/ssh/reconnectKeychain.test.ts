// An automatic reconnect reads the keychain in the background (it does not keep the keychain unlocked); a connection the person opens counts as use. Both check the idle deadline first.
import { beforeAll, expect, it, vi } from "vitest";
import { authStore } from "../auth/signIn";
import { FilesSession } from "./filesSession";
import { createMockWebSSH, mockControl } from "./mock";

const calls = vi.hoisted(() => ({ list: [] as string[] }));
vi.mock("../keychain/store", async original => ({
	...(await original<typeof import("../keychain/store")>()),
	checkIdle: () => calls.list.push("checkIdle"),
	credentialFor: async (_ref: unknown, how: { automatic?: boolean } = {}) => {
		calls.list.push(`credentialFor automatic=${String(how.automatic)}`);
		return { kind: "password", label: "Root", user: "root", password: "x" };
	},
}));

beforeAll(() => {
	mockControl.delayScale = 0;
	authStore.patch({ status: "off" });
	vi.stubGlobal("location", new URL("https://ssh.example/"));
	vi.stubGlobal("webssh", createMockWebSSH());
});

it("reads the keychain as use when the person connects, and in the background when it reconnects by itself", async () => {
	const session = new FilesSession({ name: "prod", host: "dev" }, "root", { identity: { id: "abc", label: "Root" } } as never);
	session.store.subscribe(() => {
		if (session.state.hostKey) session.answerHostKey(true);
	});
	session.start();
	await vi.waitFor(() => expect(calls.list.length).toBeGreaterThanOrEqual(2));
	session.connect("auto");
	await vi.waitFor(() => expect(calls.list.length).toBeGreaterThanOrEqual(4));
	session.reconnect(); // the status bar's button: a person's click
	await vi.waitFor(() => expect(calls.list.length).toBeGreaterThanOrEqual(6));
	expect(calls.list.slice(0, 4)).toEqual(["checkIdle", "credentialFor automatic=false", "checkIdle", "credentialFor automatic=true"]);
	session.dispose();
});
