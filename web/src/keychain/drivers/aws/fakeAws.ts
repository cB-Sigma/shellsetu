/**
 * For tests only (nothing of the app imports this): STS and Secrets Manager as far as the AWS keychain uses them, in
 * memory, under the IAM setup docs/KEYCHAIN.md describes: an ID token is exchanged for 15-minute credentials of the
 * one role, and those credentials reach exactly one secret, `<prefix><sub>/keychain` (by exact name: the fake has no
 * IAM). Requests must carry a Signature Version 4 Authorization header for those credentials, signed within five
 * minutes of the fake's clock, and never cookies. A version's ID is the ClientRequestToken that wrote it, as in AWS,
 * and reads can be made to answer the version before the last (`staleReads`), as AWS's eventually consistent reads can.
 */
import type { AwsKeychainConfig } from "../../../config";
import { settle } from "../../../lib/settle";

export const FAKE_AWS: AwsKeychainConfig = { region: "eu-central-1", roleArn: "arn:aws:iam::123456789012:role/shellsetu-keychain", secretPrefix: "shellsetu/kc/" };

/** An unsigned JWT with these claims: the fake only reads it (AWS would check its signature). */
export function fakeIdToken(claims: Record<string, unknown>): string {
	const part = (value: unknown) => btoa(JSON.stringify(value)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
	return `${part({ alg: "RS256" })}.${part(claims)}.signature`;
}

export const ADA_SUB = "ada-0001";
export const GRACE_SUB = "grace-0002";
export const ADA_TOKEN = fakeIdToken({ sub: ADA_SUB, aud: "page" });
export const GRACE_TOKEN = fakeIdToken({ sub: GRACE_SUB, aud: "page" });

interface Issued {
	sub: string;
	secretAccessKey: string;
	sessionToken: string;
	expiresAt: number;
}

export interface FakeRequest {
	service: "sts" | "secretsmanager";
	operation: string;
	headers: Headers;
	body: string;
	credentials: RequestCredentials | undefined;
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/x-amz-json-1.1" } });
const awsError = (status: number, type: string) => json(status, { __type: type, message: `fake ${type}` });
const stsError = (status: number, code: string) => new Response(`<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code><Message>no</Message></Error></ErrorResponse>`, { status });

/** The longest SecretString Secrets Manager takes. */
const MAX_SECRET = 65536;
const ACCESS_DENIED = "AccessDeniedException";
const NOT_FOUND = "ResourceNotFoundException";
const BAD_PARAMETER = "InvalidParameterException";
const BAD_SIGNATURE = "IncompleteSignatureException";
/** AWS's JSON services answer a signature for a time more than five minutes off with this (not SignatureDoesNotMatch). */
const SKEWED = "InvalidSignatureException";
const MAX_SKEW_MS = 5 * 60_000;

/** A secret's value, as the fake keeps it. */
export interface FakeSecret {
	text: string;
	version: number;
	/** The ClientRequestToken that wrote this version; "v<version>" for one a test set. */
	versionId?: string;
	kmsKeyId?: string;
	/** The version before this one, which a stale read answers; none for the secret's first version. */
	previous?: { text: string; versionId: string };
}

/** A request's field as text: "" for anything that is not a string. */
function text(value: unknown): string {
	return typeof value === "string" ? value : "";
}

/** "20261205T100000Z" → epoch milliseconds. */
function amzTime(stamp: string): number {
	const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(stamp);
	return match ? Date.UTC(+match[1], +match[2] - 1, +match[3], +match[4], +match[5], +match[6]) : Number.NaN;
}

/** A value AWS would not store: not text, too long, or written without an idempotency token. */
function badValue(input: Record<string, unknown>): boolean {
	return typeof input.SecretString !== "string" || input.SecretString.length > MAX_SECRET || typeof input.ClientRequestToken !== "string";
}

export class FakeAws {
	readonly sent: FakeRequest[] = [];
	readonly secrets = new Map<string, FakeSecret>();
	/** ID token → its subject; a token not here is refused (InvalidIdentityToken). */
	readonly people = new Map<string, string>([
		[ADA_TOKEN, ADA_SUB],
		[GRACE_TOKEN, GRACE_SUB],
	]);
	readonly issued = new Map<string, Issued>();
	now = Date.parse("2026-12-05T10:00:00Z");
	offline = false;
	/** The next n requests to Secrets Manager answer ThrottlingException. */
	throttle = 0;
	/** The role's permissions policy lets people create their secret (CreateSecret). */
	mayCreate = true;
	/** The next n GetSecretValue answer the version before the last (or "not found" for a secret's first version). */
	staleReads = 0;
	/** Operations whose next call is carried out but answered with a failure, as when an answer is lost on its way. */
	readonly lostAnswers = new Set<string>();
	/** Operations whose next call is refused with this error type, and not carried out. */
	readonly failWith = new Map<string, string>();
	/** Called before a Secrets Manager request is answered: a test changes the store "from elsewhere" in it. */
	beforeAnswer: (operation: string) => void = () => undefined;
	private serial = 0;

	constructor(readonly settings: AwsKeychainConfig = FAKE_AWS) {}

	readonly fetcher = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => settle(() => {
		if (this.offline) throw new TypeError("Failed to fetch");
		const url = input instanceof Request ? input.url : input.toString();
		const headers = new Headers(init?.headers);
		const body = typeof init?.body === "string" ? init.body : "";
		if (init?.method !== "POST") return new Response("", { status: 405 });
		if (url === `https://sts.${this.settings.region}.amazonaws.com/`) return this.sts(headers, body, init.credentials);
		if (url === `https://secretsmanager.${this.settings.region}.amazonaws.com/`) return this.secretsManager(headers, body, init.credentials);
		return new Response("", { status: 404 });
	});

	/** Credentials of `sub` stop working now, as at the end of their 15 minutes. */
	expireAll(): void {
		for (const issued of this.issued.values()) issued.expiresAt = this.now - 1;
	}

	count(operation: string): number {
		return this.sent.filter(request => request.operation === operation).length;
	}

	secretOf(sub: string): string | undefined {
		return this.secrets.get(`${this.settings.secretPrefix}${sub}/keychain`)?.text;
	}

	private sts(headers: Headers, body: string, credentials: RequestCredentials | undefined): Response {
		const form = new URLSearchParams(body);
		this.sent.push({ service: "sts", operation: form.get("Action") ?? "", headers, body, credentials });
		if (headers.has("authorization")) return stsError(400, "InvalidParameterValue");
		if (form.get("Action") !== "AssumeRoleWithWebIdentity" || form.get("Version") !== "2011-06-15") return stsError(400, "InvalidAction");
		if (form.get("DurationSeconds") !== "900" || !/^[\w+=,.@-]{2,64}$/.test(form.get("RoleSessionName") ?? "")) return stsError(400, "ValidationError");
		const sub = this.people.get(form.get("WebIdentityToken") ?? "");
		if (!sub) return stsError(400, "InvalidIdentityToken");
		if (form.get("RoleArn") !== this.settings.roleArn) return stsError(403, "AccessDenied");
		const accessKeyId = `ASIAFAKE${String(++this.serial).padStart(12, "0")}`;
		const issued: Issued = { sub, secretAccessKey: `secret${this.serial}${"x".repeat(30)}`, sessionToken: `token${this.serial}${"y".repeat(60)}`, expiresAt: this.now + 900_000 };
		this.issued.set(accessKeyId, issued);
		const expiration = new Date(issued.expiresAt).toISOString();
		return new Response(
			`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>${accessKeyId}</AccessKeyId><SecretAccessKey>${issued.secretAccessKey}</SecretAccessKey><SessionToken>${issued.sessionToken}</SessionToken><Expiration>${expiration}</Expiration></Credentials><SubjectFromWebIdentityToken>${sub}</SubjectFromWebIdentityToken></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
			{ status: 200, headers: { "Content-Type": "text/xml" } },
		);
	}

	/** Whose credentials signed the request, or the error to answer with. */
	private signer(headers: Headers): Issued | Response {
		const authorization = headers.get("authorization") ?? "";
		const match = /^AWS4-HMAC-SHA256 Credential=([A-Z0-9]+)\/(\d{8})\/([a-z0-9-]+)\/secretsmanager\/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=[0-9a-f]{64}$/.exec(authorization);
		if (match?.[3] !== this.settings.region || !headers.get("x-amz-date")) return awsError(400, BAD_SIGNATURE);
		const skew = Math.abs(amzTime(headers.get("x-amz-date") ?? "") - this.now);
		if (Number.isNaN(skew) || skew > MAX_SKEW_MS) return awsError(400, SKEWED);
		if (!match[4].split(";").includes("x-amz-target") || !match[4].split(";").includes("x-amz-security-token")) return awsError(400, BAD_SIGNATURE);
		const issued = this.issued.get(match[1]);
		if (issued?.sessionToken === undefined || headers.get("x-amz-security-token") !== issued.sessionToken) return awsError(400, "UnrecognizedClientException");
		if (issued.expiresAt <= this.now) return awsError(400, "ExpiredTokenException");
		return issued;
	}

	private secretsManager(headers: Headers, body: string, credentials: RequestCredentials | undefined): Response {
		const operation = (headers.get("x-amz-target") ?? "").replace("secretsmanager.", "");
		this.sent.push({ service: "secretsmanager", operation, headers, body, credentials });
		if (headers.get("content-type") !== "application/x-amz-json-1.1") return awsError(400, "SerializationException");
		const signer = this.signer(headers);
		if (signer instanceof Response) return signer;
		if (this.throttle > 0) {
			this.throttle--;
			return awsError(400, "ThrottlingException");
		}
		this.beforeAnswer(operation);
		const input = JSON.parse(body) as Record<string, unknown>;
		const name = text(input.SecretId) || text(input.Name);
		// The permissions policy: <prefix>${sub}/keychain and nothing else.
		if (name !== `${this.settings.secretPrefix}${signer.sub}/keychain`) return awsError(400, ACCESS_DENIED);
		return this.operate(operation, name, input);
	}

	private operate(operation: string, name: string, input: Record<string, unknown>): Response {
		const failure = this.failWith.get(operation);
		if (failure && this.failWith.delete(operation)) return awsError(400, failure);
		const answer = this.carryOut(operation, name, input);
		if (answer.status === 200 && this.lostAnswers.delete(operation)) return awsError(500, "InternalServiceError");
		return answer;
	}

	private carryOut(operation: string, name: string, input: Record<string, unknown>): Response {
		const secret = this.secrets.get(name);
		const arn = `arn:aws:secretsmanager:${this.settings.region}:123456789012:secret:${name}-AbCdEf`;
		const token = text(input.ClientRequestToken);
		switch (operation) {
			case "GetSecretValue":
				return this.get(secret, name, arn);
			case "CreateSecret":
				if (!this.mayCreate) return awsError(400, ACCESS_DENIED);
				if (secret) return awsError(400, "ResourceExistsException");
				if (badValue(input)) return awsError(400, BAD_PARAMETER);
				this.secrets.set(name, { text: text(input.SecretString), version: 1, versionId: token, kmsKeyId: typeof input.KmsKeyId === "string" ? input.KmsKeyId : undefined });
				return json(200, { ARN: arn, Name: name, VersionId: token });
			case "PutSecretValue":
				if (!secret) return awsError(400, NOT_FOUND);
				if (badValue(input)) return awsError(400, BAD_PARAMETER);
				// The same token again is the same version (a retry), as in AWS.
				if (secret.versionId === token) return json(200, { ARN: arn, Name: name, VersionId: token });
				secret.previous = { text: secret.text, versionId: versionIdOf(secret) };
				secret.text = text(input.SecretString);
				secret.version++;
				secret.versionId = token;
				return json(200, { ARN: arn, Name: name, VersionId: token });
			default:
				// ListSecrets, BatchGetSecretValue, DeleteSecret…: the policy grants none of them.
				return awsError(400, ACCESS_DENIED);
		}
	}

	private get(secret: FakeSecret | undefined, name: string, arn: string): Response {
		if (secret && this.staleReads > 0) {
			this.staleReads--;
			const { previous } = secret;
			return previous ? json(200, { ARN: arn, Name: name, SecretString: previous.text, VersionId: previous.versionId }) : awsError(400, NOT_FOUND);
		}
		return secret ? json(200, { ARN: arn, Name: name, SecretString: secret.text, VersionId: versionIdOf(secret) }) : awsError(400, NOT_FOUND);
	}
}

function versionIdOf(secret: FakeSecret): string {
	return secret.versionId ?? `v${secret.version}`;
}
