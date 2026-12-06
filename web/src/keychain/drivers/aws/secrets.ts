/**
 * The three Secrets Manager operations the keychain uses, signed with Signature Version 4 (aws4fetch, on WebCrypto)
 * with the role's short-lived credentials: GetSecretValue, CreateSecret and PutSecretValue, each on the person's one
 * secret by its name. Never ListSecrets or BatchGetSecretValue: those need a policy on every secret of the account,
 * and the policy in docs/KEYCHAIN.md grants each person their own secret only.
 */
import { AwsV4Signer } from "aws4fetch";
import { AwsError, errorType, send, type Fetch } from "./request";
import type { AwsCredentials } from "./sts";

export type SecretsOperation = "GetSecretValue" | "CreateSecret" | "PutSecretValue";

/** Calls one operation; resolves with AWS's answer, rejects with an AwsError (AWS said no) or a KeychainError. */
/** Signature Version 4's time stamp (YYYYMMDDTHHMMSSZ) for epoch milliseconds. */
export function amzDate(ms: number): string {
	return new Date(ms).toISOString().replace(/[:-]|\.\d{3}/g, "");
}

/**
 * Calls one operation; resolves with AWS's answer, rejects with an AwsError (AWS said no) or a KeychainError. `at` is
 * AWS's time as the driver reckons it (epoch milliseconds): the request is signed for that time, not this device's
 * clock, since AWS refuses a signature more than five minutes off its own.
 */
export async function callSecretsManager(fetcher: Fetch, endpoint: { url: string; region: string }, credentials: AwsCredentials, operation: SecretsOperation, input: Record<string, unknown>, at: number): Promise<Record<string, unknown>> {
	const signer = new AwsV4Signer({
		method: "POST",
		url: endpoint.url,
		headers: { "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": `secretsmanager.${operation}` },
		body: JSON.stringify(input),
		accessKeyId: credentials.accessKeyId,
		secretAccessKey: credentials.secretAccessKey,
		sessionToken: credentials.sessionToken,
		service: "secretsmanager",
		region: endpoint.region,
		datetime: amzDate(at),
	});
	const signed = await signer.sign();
	const answer = await send(fetcher, signed.url.toString(), { method: signed.method, headers: signed.headers, body: signed.body });
	let parsed: unknown = null;
	try {
		parsed = answer.text ? JSON.parse(answer.text) : null;
	} catch {
		// Not JSON: the status says what happened.
	}
	const body = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
	if (answer.status === 200) return body;
	const type = errorType(typeof body.__type === "string" ? body.__type : answer.headers.get("x-amzn-ErrorType"));
	throw new AwsError(type || "UnknownError", answer.status);
}
