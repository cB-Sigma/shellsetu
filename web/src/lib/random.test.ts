import { describe, expect, it } from "vitest";
import { randomFraction, randomInt, randomToken } from "./random";

describe("randomInt", () => {
	it("stays in [0, max) and reaches every value", () => {
		const seen = new Set<number>();
		for (let i = 0; i < 2000; i++) {
			const n = randomInt(7);
			expect(Number.isInteger(n) && n >= 0 && n < 7).toBe(true);
			seen.add(n);
		}
		expect(seen.size).toBe(7);
	});

	it("refuses a max that is not a positive integer up to 2^32", () => {
		for (const max of [0, -1, 1.5, Number.NaN, 2 ** 32 + 1]) expect(() => randomInt(max)).toThrow(RangeError);
		expect(randomInt(1)).toBe(0);
	});
});

describe("randomFraction", () => {
	it("stays in [0, 1)", () => {
		for (let i = 0; i < 1000; i++) {
			const f = randomFraction();
			expect(f >= 0 && f < 1).toBe(true);
		}
	});
});

describe("randomToken", () => {
	it("has the asked length and only 0-9 and a-z", () => {
		expect(randomToken(32)).toMatch(/^[0-9a-z]{32}$/);
		expect(randomToken(0)).toBe("");
	});
});
