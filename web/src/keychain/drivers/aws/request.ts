/**
 * What the AWS keychain's two kinds of request share: reading an answer no larger than a keychain can be, and AWS's
 * error, reduced to the error's type and the HTTP status. Nothing here logs anything, and an AWS message is never
 * shown as it came: only its type, checked to be a plain word.
 */
import { sendTo, type Answer, type Fetch } from "../cloud/request";

export { REQUEST_DEFAULTS, type Fetch } from "../cloud/request";

/** AWS said no to a request (or failed answering it): the error's type, e.g. "ResourceNotFoundException". */
export class AwsError extends Error {
	constructor(
		readonly type: string,
		readonly status: number,
	) {
		super(`${type} (${status})`);
	}

	/** Worth trying again in a moment: AWS is busy or failed. */
	get retryable(): boolean {
		return this.status === 429 || this.status >= 500 || THROTTLED.has(this.type);
	}
}

const THROTTLED: ReadonlySet<string> = new Set(["ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded", "InternalServiceError", "InternalFailure", "ServiceUnavailable", "IDPCommunicationError"]);

const ERROR_TYPE = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;

/** An error type as AWS writes it ("com.amazonaws.secretsmanager#X", "X:http://…", "X"), as "X"; "" when it is not a word. */
export function errorType(raw: string | null | undefined): string {
	const type = (raw ?? "").split("#").at(-1)?.split(":").at(0)?.trim() ?? "";
	return ERROR_TYPE.test(type) ? type : "";
}

/** Sends one request; rejects with a KeychainError "unreachable" when it could not be sent or its answer read. */
export function send(fetcher: Fetch, url: string, init: RequestInit): Promise<Answer> {
	return sendTo("AWS", fetcher, url, init);
}
