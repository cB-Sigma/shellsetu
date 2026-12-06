import { describe, expect, it } from "vitest";
import { FlowControl, HIGH_WATERMARK, LOW_WATERMARK } from "./flowControl";

describe("FlowControl", () => {
	it("pauses above the high watermark and resumes below the low one", () => {
		const calls: boolean[] = [];
		const flow = new FlowControl(paused => calls.push(paused));
		const chunk = 64 * 1024;
		for (let i = 0; i < 8; i++) flow.written(chunk);
		expect(calls).toEqual([]); // exactly at the mark: not over it
		flow.written(chunk);
		expect(calls).toEqual([true]);
		flow.written(chunk); // more data in flight does not pause again
		expect(calls).toEqual([true]);
		while (flow.pendingBytes >= LOW_WATERMARK + chunk) flow.processed(chunk);
		expect(calls).toEqual([true]);
		flow.processed(chunk);
		flow.processed(chunk);
		expect(calls).toEqual([true, false]);
		expect([flow.pauses, flow.resumes, flow.isPaused]).toEqual([1, 1, false]);
		expect(HIGH_WATERMARK).toBeGreaterThan(LOW_WATERMARK);
	});

	it("forgets a dead connection without calling into it", () => {
		const calls: boolean[] = [];
		const flow = new FlowControl(paused => calls.push(paused), 10, 5);
		flow.written(20);
		flow.reset();
		expect(calls).toEqual([true]);
		expect(flow.isPaused).toBe(false);
		flow.processed(20); // a late callback from the old connection's data
		expect(calls).toEqual([true]);
		expect(flow.pendingBytes).toBe(0);
	});
});
