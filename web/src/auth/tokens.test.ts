import { describe, expect, it } from "vitest";
import type { PendingSignIn } from "./pkce";
import { readTokens, redeemCode, renewTokens, SignInError, type SignInSettings, type Tokens } from "./tokens";

const settings: SignInSettings = {
	clientId: "page",
	scopes: "openid profile offline_access",
	tokenUse: "id_token",
	userClaim: "preferred_username",
	authorizationEndpoint: "https://login.example/authorize",
	tokenEndpoint: "https://login.example/token",
};
const pending: PendingSignIn = { verifier: "the-verifier", state: "the-state", nonce: "the-nonce", redirectUri: "https://ssh.example/", returnTo: "/" };
const NOW = 1_800_000_000_000;

function jwt(claims: unknown): string {
	const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
	return `${part({ alg: "RS256" })}.${part(claims)}.c2ln`;
}

function idToken(extra: Record<string, unknown> = {}): string {
	return jwt({ preferred_username: "ada@example.test", name: "Ada", nonce: "the-nonce", exp: NOW / 1000 + 3600, ...extra });
}

interface Sent {
	url: string;
	form: Record<string, string>;
	headers: Record<string, string>;
}

/** A token endpoint that records what it was sent and answers `body` with `status`. */
function endpoint(body: unknown, status = 200): { fetcher: typeof fetch; sent: Sent[] } {
	const sent: Sent[] = [];
	const fetcher = (async (url: RequestInfo | URL, init?: RequestInit) => {
		sent.push({ url: String(url), form: Object.fromEntries(new URLSearchParams(String(init?.body))), headers: init?.headers as Record<string, string> });
		return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
	}) as typeof fetch;
	return { fetcher, sent };
}

describe("redeemCode", () => {
	it("sends the code with the verifier and no secret, and reads the tokens", async () => {
		const { fetcher, sent } = endpoint({ id_token: idToken(), access_token: "opaque", refresh_token: "r1", expires_in: 3600 });
		const tokens = await redeemCode(settings, pending, "the-code", fetcher, NOW);
		expect(sent).toHaveLength(1);
		expect(sent[0].url).toBe("https://login.example/token");
		expect(sent[0].form).toEqual({ client_id: "page", grant_type: "authorization_code", code: "the-code", redirect_uri: "https://ssh.example/", code_verifier: "the-verifier" });
		expect(sent[0].headers["Content-Type"]).toBe("application/x-www-form-urlencoded");
		expect(tokens).toEqual({ bearer: idToken(), refresh: "r1", expiresAt: NOW + 3_600_000, user: "ada@example.test", name: "Ada" });
	});

	it("refuses an ID token that answers another sign-in", async () => {
		const { fetcher } = endpoint({ id_token: idToken({ nonce: "someone-elses" }) });
		await expect(redeemCode(settings, pending, "the-code", fetcher, NOW)).rejects.toThrow(/does not belong to this sign-in/);
		const none = endpoint({ id_token: idToken({ nonce: undefined }) });
		await expect(redeemCode(settings, pending, "the-code", none.fetcher, NOW)).rejects.toBeInstanceOf(SignInError);
	});

	it("says what the issuer said when it refuses", async () => {
		const { fetcher } = endpoint({ error: "invalid_grant", error_description: "AADSTS70008: The code has expired.\nTrace ID: 1" }, 400);
		await expect(redeemCode(settings, pending, "the-code", fetcher, NOW)).rejects.toThrow("AADSTS70008: The code has expired.");
		await expect(redeemCode(settings, pending, "the-code", endpoint("oops", 502).fetcher, NOW)).rejects.toThrow(/\(502\)/);
	});

	it("says so when the issuer cannot be reached", async () => {
		const down = (() => Promise.reject(new TypeError("Failed to fetch"))) as typeof fetch;
		await expect(redeemCode(settings, pending, "the-code", down, NOW)).rejects.toThrow("The sign-in service could not be reached.");
		await expect(redeemCode(settings, pending, "the-code", down, NOW)).rejects.toMatchObject({ refused: false });
		await expect(redeemCode(settings, pending, "the-code", endpoint({}, 503).fetcher, NOW)).rejects.toMatchObject({ refused: false });
		await expect(redeemCode(settings, pending, "the-code", endpoint({ error: "invalid_grant" }, 400).fetcher, NOW)).rejects.toMatchObject({ refused: true });
	});
});

describe("readTokens", () => {
	it("presents the access token when configured to, taking the person from the ID token", () => {
		const access = jwt({ exp: NOW / 1000 + 600, aud: "api://page" });
		const tokens = readTokens({ ...settings, tokenUse: "access_token" }, { id_token: idToken(), access_token: access }, NOW, "the-nonce");
		expect(tokens.bearer).toBe(access);
		expect(tokens.expiresAt).toBe(NOW + 600_000);
		expect(tokens.user).toBe("ada@example.test");
		expect(tokens.refresh).toBeUndefined();
	});

	it("falls back to expires_in for a token that is not a JWT, and to five minutes without either", () => {
		const opaque = { ...settings, tokenUse: "access_token" as const };
		expect(readTokens(opaque, { access_token: "opaque", expires_in: 120 }, NOW).expiresAt).toBe(NOW + 120_000);
		expect(readTokens(opaque, { access_token: "opaque" }, NOW).expiresAt).toBe(NOW + 300_000);
	});

	it("refuses an answer without the token it is configured to present", () => {
		expect(() => readTokens(settings, { access_token: "opaque" }, NOW)).toThrow("The sign-in service sent no id token.");
	});
});

describe("renewTokens", () => {
	const current: Tokens = { bearer: "old", refresh: "r1", expiresAt: NOW, user: "ada@example.test", name: "Ada" };

	it("uses the refresh token and keeps what the answer leaves out", async () => {
		const renewed = jwt({ exp: NOW / 1000 + 3600 });
		const { fetcher, sent } = endpoint({ id_token: renewed });
		const tokens = await renewTokens(settings, current, fetcher, NOW);
		expect(sent[0].form).toEqual({ client_id: "page", grant_type: "refresh_token", refresh_token: "r1", scope: "openid profile offline_access" });
		expect(tokens).toEqual({ bearer: renewed, refresh: "r1", expiresAt: NOW + 3_600_000, user: "ada@example.test", name: "Ada" });
	});

	it("takes the new refresh token when the issuer rotates it", async () => {
		const { fetcher } = endpoint({ id_token: idToken({ nonce: undefined }), refresh_token: "r2" });
		expect((await renewTokens(settings, current, fetcher, NOW)).refresh).toBe("r2");
	});

	it("cannot renew without a refresh token, and asks nobody", async () => {
		const { fetcher, sent } = endpoint({});
		await expect(renewTokens(settings, { ...current, refresh: undefined }, fetcher, NOW)).rejects.toThrow("Your sign-in has expired.");
		expect(sent).toHaveLength(0);
	});
});
