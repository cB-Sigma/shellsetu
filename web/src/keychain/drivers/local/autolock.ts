/**
 * When an unlocked browser keychain locks itself: after `minutes` without being used, when the page is left
 * (pagehide), and when another tab of the same person locks (a BroadcastChannel per keychain). Each tab unlocks for
 * itself: the key is never sent between tabs, only the word that they should lock or read again.
 */

export interface Timers {
	set(run: () => void, ms: number): unknown;
	clear(handle: unknown): void;
	/** The wall clock, in milliseconds. */
	now?(): number;
}

const realTimers: Timers = { set: (run, ms) => setTimeout(run, ms), clear: handle => clearTimeout(handle as ReturnType<typeof setTimeout>), now: () => Date.now() };

/**
 * Locks after `minutes` of no `touch`; `stop` while locked. The timer alone is not trusted: a background tab's timers
 * are throttled and a computer that sleeps may not count the time asleep, so the wall clock is compared too, at every
 * use (`touch`) and whenever the page is looked at again (`check`, on visibilitychange, focus and pageshow).
 */
export class IdleLock {
	private handle: unknown = null;
	/** When it locks, by the wall clock; null while not armed. */
	private deadline: number | null = null;

	constructor(
		private readonly minutes: number,
		private readonly onIdle: () => void,
		private readonly timers: Timers = realTimers,
	) {}

	private now(): number {
		return this.timers.now?.() ?? Date.now();
	}

	/** Counts from now: called at every use while unlocked. A use that comes after the deadline locks instead. */
	touch(): void {
		if (this.check()) return;
		this.stop();
		this.deadline = this.now() + this.minutes * 60_000;
		this.handle = this.timers.set(() => this.fire(), this.minutes * 60_000);
	}

	/** Locks now if the deadline has passed by the wall clock; true when it did. */
	check(): boolean {
		if (this.deadline === null || this.now() < this.deadline) return false;
		this.fire();
		return true;
	}

	private fire(): void {
		this.stop();
		this.onIdle();
	}

	stop(): void {
		if (this.handle !== null) this.timers.clear(this.handle);
		this.handle = null;
		this.deadline = null;
	}

	get armed(): boolean {
		return this.handle !== null;
	}
}

/** What the tabs of one person's keychain tell each other. */
export type TabMessage = { type: "lock" } | { type: "changed" };

/** The other tabs of one keychain: `post` tells them, `onMessage` hears them. Not where BroadcastChannel is missing. */
export class TabChannel {
	private readonly channel: BroadcastChannel | null;

	constructor(name: string, onMessage: (message: TabMessage) => void) {
		this.channel = typeof BroadcastChannel === "function" ? new BroadcastChannel(name) : null;
		if (this.channel) {
			this.channel.onmessage = (event: MessageEvent) => {
				const type = (event.data as { type?: unknown } | null)?.type;
				// Only the two words are taken: nothing else another page of this origin could post means anything.
				if (type === "lock" || type === "changed") onMessage({ type });
			};
		}
	}

	post(message: TabMessage): void {
		this.channel?.postMessage(message);
	}

	close(): void {
		this.channel?.close();
	}
}

export function channelName(scope: string): string {
	return `shellsetu-keychain-${scope}`;
}
