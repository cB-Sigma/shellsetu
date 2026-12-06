/**
 * Credentials for the keychain: the person's ID token exchanged at STS (AssumeRoleWithWebIdentity, the region's own
 * endpoint) for the keychain role's credentials, for the shortest time STS gives (15 minutes). The request is not
 * signed: the ID token is what proves who asks, and AWS checks it against the account's IAM OIDC provider and the
 * role's trust policy. The credentials are returned to the driver, which keeps them in memory only.
 */
import { KeychainError } from "../../errors";
import { AwsError, errorType, send, type Fetch } from "./request";

export interface AwsCredentials {
	accessKeyId: string;
	secretAccessKey: string;
	sessionToken: string;
	/** Epoch milliseconds. */
	expiresAt: number;
}

/** The shortest a role session can last, in seconds: credentials that leak are useless soonest. */
export const SESSION_SECONDS = 900;

const STS_VERSION = "2011-06-15";

/** One element's text in STS's XML answer, when it is made of `allowed` characters only. */
function element(xml: string, name: string, allowed: RegExp): string {
	const match = new RegExp(`<${name}>([^<]{1,${MAX_ELEMENT}})</${name}>`).exec(xml);
	return match && allowed.test(match[1]) ? match[1] : "";
}

/** The longest element read: AWS documents no maximum for a session token, so a generous bound (16 KiB). */
const MAX_ELEMENT = 16384;
const KEY_ID = /^[A-Z0-9]{16,128}$/;
const BASE64ISH = /^[A-Za-z0-9/+=]{16,16384}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

/** STS's answer → credentials; throws an AwsError for an error answer, a KeychainError for one it cannot read. */
export function readCredentials(status: number, xml: string): AwsCredentials {
	if (status !== 200) throw new AwsError(errorType(element(xml, "Code", /^[\w.]+$/)) || "UnknownError", status);
	const accessKeyId = element(xml, "AccessKeyId", KEY_ID);
	const secretAccessKey = element(xml, "SecretAccessKey", BASE64ISH);
	const sessionToken = element(xml, "SessionToken", BASE64ISH);
	const expiration = element(xml, "Expiration", TIMESTAMP);
	const expiresAt = expiration ? Date.parse(expiration) : Number.NaN;
	if (!accessKeyId || !secretAccessKey || !sessionToken || !Number.isFinite(expiresAt)) throw new KeychainError("refused", "AWS answered the sign-in exchange with something this page cannot read.");
	return { accessKeyId, secretAccessKey, sessionToken, expiresAt };
}

export interface AssumeRole {
	/** The region's STS endpoint (endpoints.ts). */
	url: string;
	roleArn: string;
	/** The ID token. Sent in the request's body, never in an address. */
	webIdentityToken: string;
	sessionName: string;
}

/** Exchanges the ID token for the role's credentials. Rejects with an AwsError (STS said no) or a KeychainError. */
export async function assumeRoleWithWebIdentity(fetcher: Fetch, request: AssumeRole): Promise<AwsCredentials> {
	const body = new URLSearchParams({
		Action: "AssumeRoleWithWebIdentity",
		Version: STS_VERSION,
		RoleArn: request.roleArn,
		RoleSessionName: request.sessionName,
		WebIdentityToken: request.webIdentityToken,
		DurationSeconds: String(SESSION_SECONDS),
	});
	// A form POST without custom headers: a "simple" request, so the browser sends no preflight.
	const answer = await send(fetcher, request.url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString() });
	return readCredentials(answer.status, answer.text);
}
