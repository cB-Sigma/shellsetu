import { describe, expect, it } from "vitest";
import { renewAtSeconds, RenewalPlan, RETRY_SECONDS, retrySeconds } from "./renewal";

describe("renewAtSeconds", () => {
	it("renews a fifth of the lifetime before expiry", () => {
		// 10 minutes: 2 minutes before.
		expect(renewAtSeconds(1000, 1600)).toBe(1600 - 120);
	});

	it("renews at most five minutes before expiry", () => {
		expect(renewAtSeconds(0, 3600)).toBe(3600 - 300);
		expect(renewAtSeconds(0, 86_400)).toBe(86_400 - 300);
	});

	it("renews at least thirty seconds before expiry", () => {
		expect(renewAtSeconds(1000, 1060)).toBe(1030);
		// A certificate shorter than the margin is renewed at once.
		expect(renewAtSeconds(1000, 1020)).toBe(990);
	});

	it("never renews a certificate that does not expire", () => {
		expect(renewAtSeconds(1000, 0)).toBe(Number.POSITIVE_INFINITY);
	});
});

describe("retrySeconds", () => {
	it("grows and then stays at five minutes", () => {
		expect([1, 2, 3, 4, 5, 6, 7, 50].map(retrySeconds)).toEqual([5, 15, 30, 60, 120, 300, 300, 300]);
		expect(retrySeconds(0)).toBe(RETRY_SECONDS[0]);
	});
});

describe("RenewalPlan", () => {
	it("is due at once, then not until the renewal time of what was issued", () => {
		let now = 1_000_000;
		const plan = new RenewalPlan(() => now);
		expect(plan.due()).toBe(true);
		plan.issued(1000, 4600);
		expect(plan.at).toBe(4_300_000);
		expect(plan.due()).toBe(false);
		now = 4_299_999;
		expect(plan.due()).toBe(false);
		now = 4_300_000;
		expect(plan.due()).toBe(true);
	});

	it("waits longer after each failure in a row and starts over after a success", () => {
		let now = 0;
		const plan = new RenewalPlan(() => now);
		const waits: number[] = [];
		for (let i = 0; i < 4; i++) {
			plan.failed();
			waits.push(plan.at - now);
			expect(plan.due()).toBe(false);
			now = plan.at;
			expect(plan.due()).toBe(true);
		}
		expect(waits).toEqual([5000, 15_000, 30_000, 60_000]);
		plan.issued(now / 1000, now / 1000 + 600);
		now = plan.at;
		plan.failed();
		expect(plan.at - now).toBe(5000);
	});

	it("keeps trying past the expiry: an expired certificate is still renewed", () => {
		let now = 0;
		const plan = new RenewalPlan(() => now);
		plan.issued(0, 60);
		expect(plan.due()).toBe(false);
		now = 3_600_000;
		expect(plan.due()).toBe(true);
	});

	it("never asks again within thirty seconds of a certificate, whatever the certificate says", () => {
		let now = 10_000_000;
		const plan = new RenewalPlan(() => now);
		// This clock is an hour ahead of the signer's: the certificate looks expired on arrival.
		plan.issued(now / 1000 - 4200, now / 1000 - 600);
		expect(plan.due()).toBe(false);
		expect(plan.at).toBe(now + 30_000);
		now += 29_999;
		expect(plan.due()).toBe(false);
		now += 1;
		expect(plan.due()).toBe(true);
		// A twenty-second certificate: renewed after thirty, not at once.
		plan.issued(now / 1000, now / 1000 + 20);
		expect(plan.at).toBe(now + 30_000);
	});

	it("wants nothing after stop and something at once after reset", () => {
		const plan = new RenewalPlan(() => 5000);
		plan.stop();
		expect(plan.due()).toBe(false);
		plan.reset();
		expect(plan.due()).toBe(true);
	});
});
