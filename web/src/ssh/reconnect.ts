/**
 * Reconnect policy: pure decisions, no timers. The session (session.ts) asks what to do when a connection closes and
 * how long to wait before attempt N.
 */
import type { SSHError, SSHErrorCode } from "./api";

/** Seconds to wait before attempts 1, 2, 3, 4 and every attempt after that. */
export const BACKOFF_SECONDS = [1, 2, 4, 8, 15] as const;

/** Delay before the given attempt (1-based). Grows 1, 2, 4, 8 and stays at 15. */
export function backoffSeconds(attempt: number): number {
	const index = Math.min(Math.max(1, Math.floor(attempt)), BACKOFF_SECONDS.length) - 1;
	return BACKOFF_SECONDS[index];
}

/** Closures that mean "the path to the server broke", as opposed to the server or the user ending the session. */
const TRANSIENT: ReadonlySet<SSHErrorCode> = new Set(["connection_lost", "keepalive_timeout", "relay_unreachable", "target_unreachable"]);

export function isTransient(code: SSHErrorCode): boolean {
	return TRANSIENT.has(code);
}

export type CloseDecision =
	/** Wait `delaySeconds`, then try again as attempt number `attempt`. */
	| { action: "reconnect"; attempt: number; delaySeconds: number }
	/** Stop; show the reason and a manual button. */
	| { action: "stop" };

export interface CloseContext {
	/** The shell has been running at least once in this tab: there is a session worth getting back. */
	everConnected: boolean;
	/** Reconnect attempts made since the shell last ran (0 when the live session just dropped). */
	failedAttempts: number;
	/** The user pressed Stop or Disconnect, or closed the tab. */
	stopped: boolean;
}

/**
 * Only a session that was up and lost its path is brought back automatically, without limit. A first connection that
 * fails shows its error instead (the user is looking at it and can fix the cause), and exits, sign-in failures, host
 * key rejections and identity problems are never retried.
 */
export function decideOnClose(reason: Pick<SSHError, "code">, context: CloseContext): CloseDecision {
	if (context.stopped || !context.everConnected || !isTransient(reason.code)) return { action: "stop" };
	const attempt = context.failedAttempts + 1;
	return { action: "reconnect", attempt, delaySeconds: backoffSeconds(attempt) };
}

/** Whole seconds left until `at` (epoch ms), never below zero, rounded up so the banner never shows "in 0s" early. */
export function secondsUntil(at: number, now: number): number {
	return Math.max(0, Math.ceil((at - now) / 1000));
}
