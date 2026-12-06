import { describe, expect, it } from "vitest";
import { IdleLock, type Timers } from "./autolock";

/** Timers that run only when told, and a wall clock that is set by hand: a computer that sleeps moves only the clock. */
function fakeTimers() {
	let clock = 1_000_000;
	const pending = new Map<number, { run: () => void; at: number }>();
	let next = 1;
	const timers: Timers = {
		set: (run, ms) => {
			pending.set(next, { run, at: clock + ms });
			return next++;
		},
		clear: handle => pending.delete(handle as number),
		now: () => clock,
	};
	return {
		timers,
		/** Time passes and the timers that are due run, as when the tab is awake. */
		awake(ms: number) {
			clock += ms;
			for (const [handle, timer] of [...pending]) {
				if (timer.at <= clock) {
					pending.delete(handle);
					timer.run();
				}
			}
		},
		/** Time passes and no timer runs: a computer asleep, or a background tab whose timers are held back. */
		asleep(ms: number) {
			clock += ms;
		},
	};
}

describe("the auto-lock", () => {
	it("locks after the minutes without use, counted from the last use", () => {
		const fake = fakeTimers();
		let locks = 0;
		const idle = new IdleLock(1, () => locks++, fake.timers);
		idle.touch();
		fake.awake(50_000);
		idle.touch();
		fake.awake(50_000);
		expect(locks).toBe(0);
		fake.awake(11_000);
		expect(locks).toBe(1);
		expect(idle.armed).toBe(false);
	});

	it("time asleep counts: coming back to the page after the deadline locks at once, though no timer ran", () => {
		const fake = fakeTimers();
		let locks = 0;
		const idle = new IdleLock(15, () => locks++, fake.timers);
		idle.touch();
		fake.asleep(16 * 60_000);
		expect(locks).toBe(0);
		expect(idle.check()).toBe(true);
		expect(locks).toBe(1);
		expect(idle.check()).toBe(false);
		expect(locks).toBe(1);
	});

	it("a use after the deadline locks instead of counting again", () => {
		const fake = fakeTimers();
		let locks = 0;
		const idle = new IdleLock(15, () => locks++, fake.timers);
		idle.touch();
		fake.asleep(15 * 60_000);
		idle.touch();
		expect(locks).toBe(1);
		expect(idle.armed).toBe(false);
	});

	it("a check before the deadline changes nothing", () => {
		const fake = fakeTimers();
		let locks = 0;
		const idle = new IdleLock(15, () => locks++, fake.timers);
		expect(idle.check()).toBe(false);
		idle.touch();
		fake.asleep(14 * 60_000);
		expect(idle.check()).toBe(false);
		expect(idle.armed).toBe(true);
		expect(locks).toBe(0);
	});
});
