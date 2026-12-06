import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import { chosenPortFor, choosePort, isPort, MAX_PORTS, nameOnPort, onChosenPort, portField, sanitizePorts, withChosenPort } from "./ports";

/** localStorage as far as the page uses it. */
function memoryStorage(initial: Record<string, string> = {}) {
	const items = new Map(Object.entries(initial));
	return {
		items,
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => {
			items.set(key, value);
		},
		removeItem: (key: string) => {
			items.delete(key);
		},
	};
}

const WEB: Target = { name: "web-1", host: "100.64.0.10", id: "peer-1" };
const ALT: Target = { name: "alt-1", host: "100.64.0.12", id: "peer-alt", port: 2200 };
const OWN: Target = { name: "lab", host: "192.0.2.10", id: "addr:192.0.2.10" };

beforeEach(() => {
	vi.stubGlobal("localStorage", memoryStorage());
	authStore.patch({ status: "off" });
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe("the port field", () => {
	it("is a port, empty for the server's own, or not a port", () => {
		expect(portField("2222")).toBe(2222);
		expect(portField(" 22 ")).toBe(22);
		expect(portField("")).toBeNull();
		expect(portField("  ")).toBeNull();
		for (const typed of ["0", "65536", "ssh", "22.5", "-1", "1e3", "123456"]) expect(portField(typed), typed).toBeUndefined();
		expect([1, 65535].every(isPort)).toBe(true);
		expect([0, 65536, 2.5, "22", null].some(isPort)).toBe(false);
	});
});

describe("a port chosen for a listed server", () => {
	it("is remembered per server until the default is chosen again", () => {
		const storage = memoryStorage();
		expect(chosenPortFor(WEB, storage)).toBeNull();
		expect(choosePort(WEB, 2222, storage)).toBe(2222);
		expect(choosePort(ALT, 22, storage)).toBe(22);
		expect(chosenPortFor(WEB, storage)).toBe(2222);
		expect(chosenPortFor(ALT, storage)).toBe(22);
		expect(chosenPortFor({ ...WEB, id: "peer-2" }, storage)).toBeNull();
		// Its own port, or none: back to the default, and nothing kept.
		expect(choosePort(WEB, 22, storage)).toBeNull();
		expect(choosePort(ALT, null, storage)).toBeNull();
		expect(chosenPortFor(WEB, storage)).toBeNull();
		expect(storage.items.size).toBe(0);
	});

	it("is never kept for a connection of the person's own, whose port is part of its address", () => {
		const storage = memoryStorage();
		expect(choosePort(OWN, 2222, storage)).toBeNull();
		expect(chosenPortFor(OWN, storage)).toBeNull();
		expect(onChosenPort(OWN, 2222)).toEqual(OWN);
	});

	it("is kept per signed-in person, and not while nobody is signed in", () => {
		const storage = memoryStorage();
		authStore.patch({ status: "signed_in", user: "ada@example.test" });
		choosePort(WEB, 2222, storage);
		expect([...storage.items.keys()]).toEqual(["shellsetu.ports.v1:ada@example.test"]);
		authStore.patch({ status: "signed_in", user: "bob@example.test" });
		expect(chosenPortFor(WEB, storage)).toBeNull();
		authStore.patch({ status: "signed_out", user: "" });
		expect(choosePort(WEB, 2201, storage)).toBe(2201);
		expect(chosenPortFor(WEB, storage)).toBeNull();
	});

	it("keeps only what is valid from storage, the newest first", () => {
		const entries = [{ id: "a", port: 2222, at: 5 }, { id: "a", port: 2 }, { id: "b", port: 0 }, { id: "", port: 1 }, { id: "c", port: "22" }, { id: "x".repeat(256), port: 1 }, null, 7, { id: "d", port: 65535, at: -1 }];
		// A choice from before they were dated is from time 0: any dated one is newer.
		expect(sanitizePorts(entries)).toEqual([
			{ id: "a", port: 2222, at: 5 },
			{ id: "d", port: 65535, at: 0 },
		]);
		expect(sanitizePorts({ a: 1 })).toEqual([]);
		const many = Array.from({ length: MAX_PORTS + 50 }, (_, i) => ({ id: `s${i}`, port: 2000 + i }));
		expect(sanitizePorts(many)).toHaveLength(MAX_PORTS);
		const scribbled = memoryStorage({ "shellsetu.ports.v1": "{not json" });
		expect(chosenPortFor(WEB, scribbled)).toBeNull();
	});

	it("puts the target on that port, and asks the relay for it", () => {
		expect(onChosenPort(WEB, 2222)).toEqual({ ...WEB, port: 2222, chosenPort: 2222 });
		expect(onChosenPort(ALT, 22)).toEqual({ ...ALT, port: undefined, chosenPort: 22 });
		expect(onChosenPort(ALT, 2200)).toEqual(ALT);
		expect(onChosenPort({ ...WEB, chosenPort: 2222, port: 2222 }, null)).toEqual({ ...WEB, port: 2222 });
		expect(onChosenPort(WEB, undefined)).toEqual(WEB);
		choosePort(WEB, 2201);
		expect(withChosenPort(WEB)).toEqual({ ...WEB, port: 2201, chosenPort: 2201 });
	});

	it("is shown after the server's name", () => {
		expect(nameOnPort("web-1", 2222)).toBe("web-1:2222");
		expect(nameOnPort("web-1", 22)).toBe("web-1:22");
		expect(nameOnPort("web-1", null)).toBe("web-1");
	});
});
