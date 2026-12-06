import { describe, expect, it } from "vitest";
import type { SSHErrorCode } from "./api";
import { ALL_ERROR_CODES } from "./errors";
import { backoffSeconds, decideOnClose, isTransient, secondsUntil } from "./reconnect";

describe("backoffSeconds", () => {
	it("waits 1, 2, 4, 8 then 15 seconds, and stays at 15", () => {
		expect([1, 2, 3, 4, 5, 6, 50].map(backoffSeconds)).toEqual([1, 2, 4, 8, 15, 15, 15]);
	});

	it("treats nonsense attempt numbers as the first attempt", () => {
		expect(backoffSeconds(0)).toBe(1);
		expect(backoffSeconds(-3)).toBe(1);
	});
});

describe("decideOnClose", () => {
	const live = { everConnected: true, failedAttempts: 0, stopped: false };

	it("reconnects a session that was up when the path to it breaks", () => {
		for (const code of ["connection_lost", "keepalive_timeout", "relay_unreachable", "target_unreachable"] as const) {
			expect(decideOnClose({ code }, live)).toEqual({ action: "reconnect", attempt: 1, delaySeconds: 1 });
		}
	});

	it("never reconnects after an exit, a close, or a sign-in, host key or identity problem", () => {
		const transient: SSHErrorCode[] = ["connection_lost", "keepalive_timeout", "relay_unreachable", "target_unreachable"];
		for (const code of ALL_ERROR_CODES.filter(code => !transient.includes(code))) {
			expect(decideOnClose({ code }, live), code).toEqual({ action: "stop" });
			expect(isTransient(code), code).toBe(false);
		}
	});

	it("keeps trying without limit, backing off up to 15 seconds", () => {
		const delays: number[] = [];
		for (let failed = 0; failed < 40; failed++) {
			const decision = decideOnClose({ code: "relay_unreachable" }, { ...live, failedAttempts: failed });
			if (decision.action !== "reconnect") throw new Error("stopped retrying");
			expect(decision.attempt).toBe(failed + 1);
			delays.push(decision.delaySeconds);
		}
		expect(delays.slice(0, 6)).toEqual([1, 2, 4, 8, 15, 15]);
		expect(delays.at(-1)).toBe(15);
	});

	it("shows a first connection's failure instead of retrying it", () => {
		expect(decideOnClose({ code: "relay_unreachable" }, { ...live, everConnected: false })).toEqual({ action: "stop" });
	});

	it("stops when the user said stop", () => {
		expect(decideOnClose({ code: "connection_lost" }, { ...live, stopped: true })).toEqual({ action: "stop" });
	});
});

describe("secondsUntil", () => {
	it("rounds up and never goes below zero", () => {
		expect(secondsUntil(10_000, 7_001)).toBe(3);
		expect(secondsUntil(10_000, 9_999)).toBe(1);
		expect(secondsUntil(10_000, 10_000)).toBe(0);
		expect(secondsUntil(10_000, 12_000)).toBe(0);
	});
});
