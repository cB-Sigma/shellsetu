/** Where the personal connections are read from, and when they are read again. */
import { describe, expect, it } from "vitest";
import { authStore } from "../auth/signIn";
import { LOCAL_CAPABILITIES } from "../keychain/drivers/local/local";
import { keychainStore } from "../keychain/store";
import { EMPTY_INDEX } from "../keychain/model";
import { followPersonal, personalStore } from "./store";

const browserKeychain = (status: "locked" | "available" | "setup") => ({ status, index: EMPTY_INDEX, orphans: [], driver: "local" as const, capabilities: LOCAL_CAPABILITIES });

describe("following the keychain", () => {
	it("a browser keychain locking and unlocking does not read the list again: it stays in this browser", async () => {
		authStore.patch({ status: "off", user: "", personal: true });
		keychainStore.set(browserKeychain("locked"));
		followPersonal();
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(personalStore.get()).toMatchObject({ status: "ready", where: "browser" });
		const seen: string[] = [];
		const stop = personalStore.subscribe(() => seen.push(personalStore.get().status));
		keychainStore.set(browserKeychain("available"));
		keychainStore.set(browserKeychain("locked"));
		keychainStore.set(browserKeychain("setup"));
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(seen).toEqual([]);
		// Whether there is a keychain at all being found out again does make it wait.
		keychainStore.set({ ...browserKeychain("locked"), status: "checking" });
		expect(personalStore.get().status).toBe("loading");
		stop();
	});
});
