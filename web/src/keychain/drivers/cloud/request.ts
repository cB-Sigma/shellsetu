/**
 * How a cloud keychain's requests are sent (AWS, GCP): no cookies, no cache, no referrer, and an answer no larger than
 * a keychain can be. Nothing here logs anything.
 */
import { KeychainError } from "../../errors";
import { LIMITS } from "../../model";

export type Fetch = typeof fetch;

/** How every request to the store is made: no cookies, no cache, no referrer. */
export const REQUEST_DEFAULTS: RequestInit = { cache: "no-store", credentials: "omit", mode: "cors", referrerPolicy: "no-referrer" };

export interface Answer {
	status: number;
	text: string;
	headers: Headers;
}

/**
 * Sends one request; rejects with a KeychainError "unreachable" when it could not be sent or its answer read, and
 * "refused" for an answer larger than a keychain can be. `cloud` names the store in those sentences ("AWS").
 */
export async function sendTo(cloud: string, fetcher: Fetch, url: string, init: RequestInit): Promise<Answer> {
	let response: Response;
	let text: string;
	try {
		response = await fetcher(url, { ...REQUEST_DEFAULTS, ...init });
		text = await response.text();
	} catch {
		throw new KeychainError("unreachable", `${cloud} could not be reached from this browser.`);
	}
	if (text.length > LIMITS.answer) throw new KeychainError("refused", `${cloud} answered with more than a keychain can hold.`);
	return { status: response.status, text, headers: response.headers };
}

/** Waits `ms`; drivers take another in tests. */
export const pause = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms));
