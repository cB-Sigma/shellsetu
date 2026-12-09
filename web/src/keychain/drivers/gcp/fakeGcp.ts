/**
 * For tests only (nothing of the app imports this): Google's STS and Secret Manager as far as the GCP keychain uses
 * them, in memory, under the set-up docs/KEYCHAIN.md describes. An ID token is exchanged for a 15-minute access token
 * of its subject; that token reaches a secret only when the administrator granted that subject on it (`provision`),
 * and every other secret, existing or not, answers 403 as Google does. Versions are numbered 1, 2, 3…; `latest` can be
 * made to lag behind the newest version (`latestLag`), as Google's alias is eventually consistent, while versions read
 * by number are always current. Payloads are checked as Google does (size, CRC32C). Requests must never carry cookies.
 */
import type { GcpKeychainConfig } from "../../../config";
import { crc32c } from "./crc32c";
import { settle } from "../../../lib/settle";

export const FAKE_GCP: GcpKeychainConfig = { project: "shellsetu-test", quotaProject: "shellsetu-test", pool: "shellsetu-people", provider: "entra", secretPrefix: "shellsetu-kc-", subjectClaim: "sub" };

/** An unsigned JWT with these claims: the fake only reads it (STS would check its signature). */
export function fakeIdToken(claims: Record<string, unknown>): string {
	const part = (value: unknown) => btoa(JSON.stringify(value)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
	return `${part({ alg: "RS256" })}.${part(claims)}.signature`;
}

export const ADA_SUB = "ada-0001";
export const GRACE_SUB = "grace-0002";
export const ADA_TOKEN = fakeIdToken({ sub: ADA_SUB, aud: "page" });
export const GRACE_TOKEN = fakeIdToken({ sub: GRACE_SUB, aud: "page" });
/** The project's number, which Google puts in the resource names it answers. */
export const PROJECT_NUMBER = "123456789012";

export interface FakeVersion {
	text: string;
	state: "ENABLED" | "DISABLED" | "DESTROYED";
}

export interface FakeSecret {
	/** Versions by number - 1. */
	versions: FakeVersion[];
	/** The subjects granted the keychain roles on it. */
	members: Set<string>;
}

export interface FakeRequest {
	kind: "sts" | "access" | "add" | "other";
	url: string;
	headers: Headers;
	body: string;
	credentials: RequestCredentials | undefined;
	/** Whose access token it carried ("" for none or an unknown one). */
	sub: string;
}

const MAX_PAYLOAD = 65536;
const LIFETIME_MS = 900_000;
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const googleError = (status: number, code: string) => json(status, { error: { code: status, message: `fake ${code}`, status: code } });
const stsError = (status: number, code: string) => json(status, { error: code, error_description: `fake ${code}` });
const ACCESS = /^\/v1\/projects\/([a-z0-9-]+)\/(?:locations\/([a-z0-9-]+)\/)?secrets\/([\w-]+)\/versions\/(latest|\d+):access$/;
const ADD = /^\/v1\/projects\/([a-z0-9-]+)\/(?:locations\/([a-z0-9-]+)\/)?secrets\/([\w-]+):addVersion$/;

function bytesOf(base64: string): Uint8Array | null {
	try {
		return Uint8Array.from(atob(base64), char => char.codePointAt(0) ?? 0);
	} catch {
		return null;
	}
}

function base64Of(text: string): { data: string; crc: number } {
	const bytes = new TextEncoder().encode(text);
	let binary = "";
	for (const byte of bytes) binary += String.fromCodePoint(byte);
	return { data: btoa(binary), crc: crc32c(bytes) };
}

export class FakeGcp {
	readonly sent: FakeRequest[] = [];
	/** Secrets by ID. */
	readonly secrets = new Map<string, FakeSecret>();
	/** ID token → its subject; a token not here is refused (invalid_grant). */
	readonly people = new Map<string, string>([
		[ADA_TOKEN, ADA_SUB],
		[GRACE_TOKEN, GRACE_SUB],
	]);
	readonly tokens = new Map<string, { sub: string; expiresAt: number }>();
	now = Date.parse("2026-12-05T10:00:00Z");
	offline = false;
	/** The next n Secret Manager requests answer 429 RESOURCE_EXHAUSTED. */
	throttle = 0;
	/** `latest` answers this many versions before the newest (never before the first). */
	latestLag = 0;
	/** Called before an addVersion is carried out: a test adds a version "from another device" in it. */
	beforeAdd: (secretId: string) => void = () => undefined;
	/** Answers of access whose payload a test changes on the way (CRC32C mismatch, another name). */
	tamper: ((body: Record<string, unknown>) => Record<string, unknown>) | null = null;
	private serial = 0;

	constructor(readonly settings: GcpKeychainConfig = FAKE_GCP) {}

	readonly fetcher = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => settle(() => {
		if (this.offline) throw new TypeError("Failed to fetch");
		const url = new URL(input instanceof Request ? input.url : input.toString());
		const headers = new Headers(init?.headers);
		const body = typeof init?.body === "string" ? init.body : "";
		const request: FakeRequest = { kind: "other", url: url.toString(), headers, body, credentials: init?.credentials, sub: this.bearer(headers)?.sub ?? "" };
		this.sent.push(request);
		if (url.origin === "https://sts.googleapis.com" && url.pathname === "/v1/token" && init?.method === "POST") {
			request.kind = "sts";
			return this.sts(headers, body);
		}
		if (url.origin !== this.secretManagerOrigin() || url.search) return new Response("", { status: 404 });
		const access = ACCESS.exec(url.pathname);
		if (access && init?.method === "GET") {
			request.kind = "access";
			return this.guarded(headers, access, () => this.access(access[3], access[4]));
		}
		const add = ADD.exec(url.pathname);
		if (add && init?.method === "POST") {
			request.kind = "add";
			return this.guarded(headers, add, () => this.add(add[3], body));
		}
		return googleError(404, "NOT_FOUND");
	});

	private secretManagerOrigin(): string {
		return this.settings.location ? `https://secretmanager.${this.settings.location}.rep.googleapis.com` : "https://secretmanager.googleapis.com";
	}

	/** The administrator's script: the person's secret, granted to them, with a first version holding an empty keychain. */
	provision(sub: string, secretId: string, firstVersion = true): FakeSecret {
		const secret: FakeSecret = { versions: firstVersion ? [{ text: '{"v":1,"index":{"v":1,"keys":[],"identities":[]},"keys":{},"identities":{}}', state: "ENABLED" }] : [], members: new Set([sub]) };
		this.secrets.set(secretId, secret);
		return secret;
	}

	/** Access tokens stop working now, as at the end of their lifetime. */
	expireAll(): void {
		for (const token of this.tokens.values()) token.expiresAt = this.now - 1;
	}

	count(kind: FakeRequest["kind"]): number {
		return this.sent.filter(request => request.kind === kind).length;
	}

	/** The newest version's text of a secret. */
	newest(secretId: string): string | undefined {
		return this.secrets.get(secretId)?.versions.at(-1)?.text;
	}

	private bearer(headers: Headers): { sub: string; expiresAt: number } | undefined {
		const token = /^Bearer (\S+)$/.exec(headers.get("authorization") ?? "")?.[1];
		return token ? this.tokens.get(token) : undefined;
	}

	private sts(headers: Headers, body: string): Response {
		const form = new URLSearchParams(body);
		const { pool, provider, quotaProject } = this.settings;
		if (headers.has("authorization") || headers.get("content-type") !== "application/x-www-form-urlencoded") return stsError(400, "invalid_request");
		const expected: Record<string, string> = {
			grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
			requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
			subject_token_type: "urn:ietf:params:oauth:token-type:id_token",
			scope: "https://www.googleapis.com/auth/cloud-platform",
			options: JSON.stringify({ userProject: quotaProject }),
		};
		if (Object.entries(expected).some(([name, value]) => form.get(name) !== value)) return stsError(400, "invalid_request");
		if (form.get("audience") !== `//iam.googleapis.com/locations/global/workforcePools/${pool}/providers/${provider}`) return stsError(400, "invalid_target");
		const sub = this.people.get(form.get("subject_token") ?? "");
		if (!sub) return stsError(400, "invalid_grant");
		const accessToken = `ya29.fake-${++this.serial}-${"t".repeat(40)}`;
		this.tokens.set(accessToken, { sub, expiresAt: this.now + LIFETIME_MS });
		return json(200, { access_token: accessToken, issued_token_type: "urn:ietf:params:oauth:token-type:access_token", token_type: "Bearer", expires_in: LIFETIME_MS / 1000 });
	}

	/** The checks every Secret Manager request passes first: the token, the quota project, the place, the grant. */
	private guarded(headers: Headers, match: RegExpExecArray, run: () => Response): Response {
		const holder = this.bearer(headers);
		if (!holder || holder.expiresAt <= this.now) return googleError(401, "UNAUTHENTICATED");
		if (headers.get("x-goog-user-project") !== this.settings.quotaProject) return googleError(403, "PERMISSION_DENIED");
		if (this.throttle > 0) {
			this.throttle--;
			return googleError(429, "RESOURCE_EXHAUSTED");
		}
		const [, project, location = "", secretId] = match;
		const secret = this.secrets.get(secretId);
		// Someone not granted on the secret is told nothing more, not even whether it exists.
		if (project !== this.settings.project || location !== (this.settings.location ?? "") || !secret?.members.has(holder.sub)) return googleError(403, "PERMISSION_DENIED");
		return run();
	}

	private name(secretId: string, version: number): string {
		const where = this.settings.location ? `/locations/${this.settings.location}` : "";
		return `projects/${PROJECT_NUMBER}${where}/secrets/${secretId}/versions/${version}`;
	}

	private access(secretId: string, which: string): Response {
		const { versions } = this.secrets.get(secretId) ?? { versions: [] };
		const number = which === "latest" ? Math.max(versions.length - this.latestLag, Math.min(versions.length, 1)) : Number(which);
		const version = versions.at(number - 1);
		if (number < 1 || !version) return googleError(404, "NOT_FOUND");
		if (version.state !== "ENABLED") return googleError(400, "FAILED_PRECONDITION");
		const { data, crc } = base64Of(version.text);
		const body: Record<string, unknown> = { name: this.name(secretId, number), payload: { data, dataCrc32c: String(crc) } };
		return json(200, this.tamper ? this.tamper(body) : body);
	}

	private add(secretId: string, body: string): Response {
		let payload: Record<string, unknown>;
		try {
			payload = (JSON.parse(body) as { payload: Record<string, unknown> }).payload;
		} catch {
			return googleError(400, "INVALID_ARGUMENT");
		}
		const bytes = typeof payload.data === "string" ? bytesOf(payload.data) : null;
		if (!bytes || bytes.length > MAX_PAYLOAD) return googleError(400, "INVALID_ARGUMENT");
		if (payload.dataCrc32c !== undefined && Number(payload.dataCrc32c) !== crc32c(bytes)) return googleError(400, "INVALID_ARGUMENT");
		this.beforeAdd(secretId);
		const secret = this.secrets.get(secretId);
		if (!secret) return googleError(404, "NOT_FOUND");
		secret.versions.push({ text: new TextDecoder().decode(bytes), state: "ENABLED" });
		return json(200, { name: this.name(secretId, secret.versions.length), state: "ENABLED", etag: '"1"', clientSpecifiedPayloadChecksum: true });
	}
}
