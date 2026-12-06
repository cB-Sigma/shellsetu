/**
 * What the GCP keychain's two kinds of request share: Google's error, reduced to its code (Secret Manager's
 * `error.status`, e.g. "PERMISSION_DENIED"; STS's OAuth `error`, e.g. "invalid_grant") and the HTTP status. A message
 * of Google's is never shown or kept: only the code, checked to be a plain word.
 */
import { sendTo, type Answer, type Fetch } from "../cloud/request";

export type { Fetch } from "../cloud/request";

/** Google said no to a request (or failed answering it). */
export class GcpError extends Error {
	constructor(
		readonly code: string,
		readonly status: number,
	) {
		super(`${code} (${status})`);
	}

	/** Worth trying again in a moment: Google is busy or failed. */
	get retryable(): boolean {
		return this.status === 429 || this.status >= 500 || BUSY.has(this.code);
	}

	/** Refused for now before anything was done (429, RESOURCE_EXHAUSTED): a request that changes something may be sent again. */
	get throttled(): boolean {
		return this.status === 429 || this.code === "RESOURCE_EXHAUSTED";
	}
}

const BUSY: ReadonlySet<string> = new Set(["RESOURCE_EXHAUSTED", "UNAVAILABLE", "INTERNAL", "DEADLINE_EXCEEDED", "temporarily_unavailable", "server_error"]);

const CODE = /^[A-Za-z_]{1,64}$/;

/** The record in an answer's JSON text; {} for anything else. */
export function jsonRecord(text: string): Record<string, unknown> {
	let parsed: unknown = null;
	try {
		parsed = text ? JSON.parse(text) : null;
	} catch {
		// Not JSON: the status says what happened.
	}
	return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
}

/** Google's error in a JSON answer, as a GcpError: {"error":{"status":"…"}} or {"error":"…"}. */
export function errorOf(answer: Answer): GcpError {
	const { error } = jsonRecord(answer.text);
	const raw = error && typeof error === "object" ? (error as Record<string, unknown>).status : error;
	const code = typeof raw === "string" && CODE.test(raw) ? raw : "UNKNOWN";
	return new GcpError(code, answer.status);
}

/** Sends one request to Google; a KeychainError "unreachable" when it could not be sent or its answer read. */
export function send(fetcher: Fetch, url: string, init: RequestInit): Promise<Answer> {
	return sendTo("Google Cloud", fetcher, url, init);
}
