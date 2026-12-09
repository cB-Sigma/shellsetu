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

describe("randomInt across the range", () => {
	it("stays in range for powers of two, their neighbours and 2^32", () => {
		for (const max of [1, 2, 3, 4, 5, 255, 256, 257, 2 ** 31 - 1, 2 ** 31, 2 ** 31 + 1, 2 ** 32 - 1, 2 ** 32]) {
			for (let i = 0; i < 200; i++) {
				const n = randomInt(max);
				expect(Number.isInteger(n) && n >= 0 && n < max).toBe(true);
			}
		}
	});

	it("reaches the upper half for a max above 2^31", () => {
		let high = false;
		for (let i = 0; i < 200 && !high; i++) high = randomInt(2 ** 32) >= 2 ** 31;
		expect(high).toBe(true);
	});

	it("is close to even over a small max", () => {
		const counts = [0, 0, 0, 0, 0, 0];
		for (let i = 0; i < 60000; i++) counts[randomInt(6)]++;
		for (const count of counts) expect(Math.abs(count - 10000)).toBeLessThan(600);
	});
});

describe("randomFraction spread", () => {
	it("covers both halves of [0, 1) and varies", () => {
		const values = Array.from({ length: 2000 }, () => randomFraction());
		expect(values.some((f) => f < 0.5) && values.some((f) => f >= 0.5)).toBe(true);
		expect(new Set(values).size).toBe(values.length);
	});
});
