/**
 * A Google access token for the keychain: the person's ID token exchanged at Google's STS through the workforce
 * identity pool's OIDC provider (RFC 8693 token exchange), which checks the ID token's issuer, signature and audience
 * and maps the person to principal://iam.googleapis.com/locations/global/workforcePools/<pool>/subject/<subject>. The
 * request is a form POST without an Authorization header: a "simple" request, so the browser sends no preflight. The
 * token is returned to the driver, which keeps it in memory only. Nothing here signs by time: the token is a bearer
 * token, and its lifetime is counted from when it arrived (`expires_in`), whatever this device's clock says.
 */
import { KeychainError } from "../../errors";
import { errorOf, jsonRecord, send, type Fetch } from "./request";

export interface Exchange {
	/** STS's token endpoint (endpoints.ts). */
	url: string;
	pool: string;
	provider: string;
	/** Billed for the exchange and the calls (options.userProject): a project ID or number. */
	quotaProject: string;
	/** The ID token. Sent in the request's body, never in an address. */
	idToken: string;
}

export interface GcpToken {
	accessToken: string;
	/** How long it lasts from now, in ms (expires_in). */
	lifetimeMs: number;
}

/** A token as the page sends it in a header: visible ASCII, bounded (Google documents no maximum). */
const ACCESS_TOKEN = /^[\x21-\x7e]{16,8192}$/;
/** Workforce sessions last 15 minutes to 12 hours. */
const MAX_LIFETIME_S = 12 * 3600;

/** STS's answer → the token; a GcpError for an error answer, a KeychainError for one the page cannot read. */
export function readToken(status: number, text: string): GcpToken {
	if (status !== 200) throw errorOf({ status, text, headers: new Headers() });
	const { access_token: accessToken, token_type: tokenType, expires_in: expiresIn } = jsonRecord(text);
	const valid = typeof accessToken === "string" && ACCESS_TOKEN.test(accessToken) && typeof tokenType === "string" && tokenType.toLowerCase() === "bearer";
	if (!valid || typeof expiresIn !== "number" || !Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > MAX_LIFETIME_S) throw new KeychainError("refused", "Google Cloud answered the sign-in exchange with something this page cannot read.");
	return { accessToken, lifetimeMs: expiresIn * 1000 };
}

/** Exchanges the ID token for an access token. Rejects with a GcpError (STS said no) or a KeychainError. */
export async function exchangeToken(fetcher: Fetch, request: Exchange): Promise<GcpToken> {
	const body = new URLSearchParams({
		grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
		audience: `//iam.googleapis.com/locations/global/workforcePools/${request.pool}/providers/${request.provider}`,
		scope: "https://www.googleapis.com/auth/cloud-platform",
		requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
		subject_token_type: "urn:ietf:params:oauth:token-type:id_token",
		subject_token: request.idToken,
		options: JSON.stringify({ userProject: request.quotaProject }),
	});
	const answer = await send(fetcher, request.url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString() });
	return readToken(answer.status, answer.text);
}
