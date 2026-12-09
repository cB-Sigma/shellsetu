import { describe, expect, it } from "vitest";
import { settle } from "./settle";

describe("settle", () => {
	it("runs at once and resolves to what run returns, as an async function would", async () => {
		let ran = false;
		const promise = settle(() => {
			ran = true;
			return 42;
		});
		expect(ran).toBe(true);
		await expect(promise).resolves.toBe(42);
	});

	it("turns a throw into a rejection with the same value, never a synchronous throw", async () => {
		const problem = new TypeError("Failed to fetch");
		let promise: Promise<never> | undefined;
		expect(() => {
			promise = settle(() => {
				throw problem;
			});
		}).not.toThrow();
		await expect(promise).rejects.toBe(problem);
	});

	it("follows a returned promise", async () => {
		await expect(settle(() => Promise.resolve("later"))).resolves.toBe("later");
		await expect(settle(() => Promise.reject(new Error("no")))).rejects.toThrow("no");
	});
});
