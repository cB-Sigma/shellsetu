/** Transfer speed and ETA from progress samples: a sliding window, so the figure is steady but follows changes. */

export const SPEED_WINDOW_MS = 4000;

interface Sample {
	at: number;
	bytes: number;
}

export class SpeedMeter {
	private readonly samples: Sample[] = [];

	constructor(private readonly windowMs = SPEED_WINDOW_MS) {}

	/** Records that `bytes` had been transferred in total at time `at` (ms). */
	add(bytes: number, at: number): void {
		this.samples.push({ at, bytes });
		const cutoff = at - this.windowMs;
		// Keep one sample at or before the cutoff so the window always spans its full width.
		while (this.samples.length > 2 && this.samples[1].at <= cutoff) this.samples.shift();
	}

	/** Bytes per second over the window; 0 until two samples exist. */
	speed(): number {
		if (this.samples.length < 2) return 0;
		const first = this.samples[0];
		const last = this.samples.at(-1) ?? first;
		const elapsed = last.at - first.at;
		return elapsed <= 0 ? 0 : ((last.bytes - first.bytes) / elapsed) * 1000;
	}
}

/** Seconds left, or null when it cannot be told (unknown size, or nothing moving). */
export function etaSeconds(transferred: number, total: number | undefined, speed: number): number | null {
	if (total === undefined || speed <= 0) return null;
	return Math.max(0, (total - transferred) / speed);
}

/** 0..1, or null when the total is unknown. An empty file counts as complete. */
export function fraction(transferred: number, total: number | undefined): number | null {
	if (total === undefined) return null;
	if (total <= 0) return 1;
	return Math.min(1, Math.max(0, transferred / total));
}
