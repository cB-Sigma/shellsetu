import { describe, expect, it } from "vitest";
import { formatBytes, formatDuration, formatSpeed } from "../lib/format";
import { etaSeconds, fraction, SpeedMeter } from "./speed";

describe("SpeedMeter", () => {
	it("reports nothing until there are two samples", () => {
		const meter = new SpeedMeter();
		expect(meter.speed()).toBe(0);
		meter.add(0, 0);
		expect(meter.speed()).toBe(0);
	});

	it("measures bytes per second", () => {
		const meter = new SpeedMeter();
		meter.add(0, 0);
		meter.add(500_000, 500);
		expect(meter.speed()).toBe(1_000_000);
	});

	it("follows the recent rate, not the average since the start", () => {
		const meter = new SpeedMeter(4000);
		for (let t = 0; t <= 10_000; t += 500) meter.add(t * 1000, t); // 1 MB/s for 10 s
		for (let t = 10_500; t <= 16_000; t += 500) meter.add(10_000_000 + (t - 10_000) * 100, t); // then 100 kB/s
		expect(meter.speed()).toBeCloseTo(100_000, -2);
	});

	it("drops to zero when a transfer stalls", () => {
		const meter = new SpeedMeter(4000);
		meter.add(0, 0);
		meter.add(1_000_000, 1000);
		for (let t = 2000; t <= 9000; t += 1000) meter.add(1_000_000, t);
		expect(meter.speed()).toBe(0);
	});
});

describe("etaSeconds and fraction", () => {
	it("computes the time left, or null when it cannot be told", () => {
		expect(etaSeconds(25, 100, 25)).toBe(3);
		expect(etaSeconds(100, 100, 25)).toBe(0);
		expect(etaSeconds(10, undefined, 25)).toBeNull();
		expect(etaSeconds(10, 100, 0)).toBeNull();
	});

	it("clamps progress and treats an empty file as complete", () => {
		expect(fraction(50, 200)).toBe(0.25);
		expect(fraction(300, 200)).toBe(1);
		expect(fraction(0, 0)).toBe(1);
		expect(fraction(5, undefined)).toBeNull();
	});
});

describe("formatting", () => {
	it("formats sizes, speeds and durations", () => {
		expect(formatBytes(0)).toBe("0 B");
		expect(formatBytes(1023)).toBe("1023 B");
		expect(formatBytes(1536)).toBe("1.50 KB");
		expect(formatBytes(268 * 1024 * 1024)).toBe("268 MB");
		expect(formatBytes(1340 * 1024 * 1024)).toBe("1.31 GB");
		expect(formatSpeed(6 * 1024 * 1024)).toBe("6.00 MB/s");
		expect(formatDuration(42)).toBe("42s");
		expect(formatDuration(185)).toBe("3m 05s");
		expect(formatDuration(3720)).toBe("1h 02m");
	});
});
