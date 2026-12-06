/** When a signed certificate is renewed: pure decisions, no timers (certificate.ts runs them). */

/** Seconds to wait after the first, second, ... failed attempt in a row; the last one repeats. */
export const RETRY_SECONDS = [5, 15, 30, 60, 120, 300] as const;

/** Delay before the next attempt after `failures` failures in a row (1-based). */
export function retrySeconds(failures: number): number {
	const index = Math.min(Math.max(1, Math.floor(failures)), RETRY_SECONDS.length) - 1;
	return RETRY_SECONDS[index];
}

/**
 * When to renew a certificate valid from `validAfter` to `validBefore` (Unix seconds): a fifth of its lifetime
 * before it expires, but at least 30 seconds and at most 5 minutes before. A certificate that never expires
 * (validBefore 0) is never renewed.
 */
export function renewAtSeconds(validAfter: number, validBefore: number): number {
	if (validBefore <= 0) return Number.POSITIVE_INFINITY;
	const lifetime = Math.max(0, validBefore - validAfter);
	const margin = Math.min(300, Math.max(30, Math.floor(lifetime / 5)));
	return validBefore - margin;
}

/** The least time between a certificate arriving and the next one being asked for. */
export const MIN_GAP_SECONDS = 30;

/** Tracks when the next attempt to get a certificate is due. Times are epoch milliseconds from `now`. */
export class RenewalPlan {
	private failures = 0;
	private nextAt = 0;

	constructor(private readonly now: () => number = Date.now) {}

	/**
	 * A certificate was issued: the next attempt is its renewal, and never sooner than MIN_GAP_SECONDS from now. With
	 * this computer's clock ahead of the signer's, or a very short certificate, the renewal time is already past
	 * when the certificate arrives, and without the floor every tick would ask for another.
	 */
	issued(validAfter: number, validBefore: number): void {
		this.failures = 0;
		this.nextAt = Math.max(renewAtSeconds(validAfter, validBefore) * 1000, this.now() + MIN_GAP_SECONDS * 1000);
	}

	/** An attempt failed: try again after a growing pause. */
	failed(): void {
		this.failures += 1;
		this.nextAt = this.now() + retrySeconds(this.failures) * 1000;
	}

	/** Nothing is wanted any more (signed out). */
	stop(): void {
		this.failures = 0;
		this.nextAt = Number.POSITIVE_INFINITY;
	}

	/** Start over: an attempt is due now. */
	reset(): void {
		this.failures = 0;
		this.nextAt = 0;
	}

	/** True when an attempt should start now. */
	due(): boolean {
		return this.now() >= this.nextAt;
	}

	/** When the next attempt is due. */
	get at(): number {
		return this.nextAt;
	}
}
