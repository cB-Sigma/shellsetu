/**
 * Watermark flow control for terminal output, after xterm.js's flow-control guide: count the bytes handed to
 * term.write() that its parser has not processed yet, pause the SSH channel above a high watermark and resume below a
 * low one. While paused the client stops reading, SSH's own window fills, and the remote program blocks: a runaway
 * `cat` cannot flood the tab.
 */
export const HIGH_WATERMARK = 512 * 1024;
export const LOW_WATERMARK = 128 * 1024;

export class FlowControl {
	private pending = 0;
	private paused = false;
	/** How often the channel was paused and resumed (for diagnostics and tests). */
	pauses = 0;
	resumes = 0;

	constructor(
		private readonly setPaused: (paused: boolean) => void,
		private readonly high = HIGH_WATERMARK,
		private readonly low = LOW_WATERMARK,
	) {}

	/** A chunk was handed to the terminal. */
	written(bytes: number): void {
		this.pending += bytes;
		if (!this.paused && this.pending > this.high) {
			this.paused = true;
			this.pauses++;
			this.setPaused(true);
		}
	}

	/** The terminal finished parsing a chunk (term.write's callback). */
	processed(bytes: number): void {
		this.pending = Math.max(0, this.pending - bytes);
		if (this.paused && this.pending < this.low) {
			this.paused = false;
			this.resumes++;
			this.setPaused(false);
		}
	}

	/** The connection is gone: forget its state without calling into it. */
	reset(): void {
		this.pending = 0;
		this.paused = false;
	}

	get pendingBytes(): number {
		return this.pending;
	}
	get isPaused(): boolean {
		return this.paused;
	}
}
