/**
 * The pieces of an OpenID Connect authorization-code sign-in with PKCE (RFC 7636), for a page that holds no client
 * secret: random values, the S256 challenge, the address of the issuer's sign-in page, and reading what comes back.
 * Pure functions; the flow that uses them is in signIn.ts.
 */

/** Base64url without padding, as PKCE and JWTs write it. */
export function base64url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCodePoint(byte);
	return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** A random value of `bytes` bytes from the browser's cryptographic generator: 32 bytes give 43 characters. */
export function randomValue(bytes = 32): string {
	return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** The S256 code challenge for a verifier: base64url(SHA-256(verifier)). */
export async function challengeFor(verifier: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
	return base64url(new Uint8Array(digest));
}

/** What the page remembers between leaving for the issuer and coming back. */
export interface PendingSignIn {
	/** The PKCE code verifier: proves at the token endpoint that the page that asked is the page that redeems. */
	verifier: string;
	/** Returned unchanged by the issuer; a callback with another value is not an answer to this request. */
	state: string;
	/** Must come back inside the ID token. */
	nonce: string;
	redirectUri: string;
	/** Where in the app the person was (path, query and fragment), to put back once they are signed in. */
	returnTo: string;
}

/**
 * The address to show after sign-in: what the page was at when it left, if that is a path of this app. Anything else
 * (another origin, a scheme-relative address, nothing) is the app's root.
 */
export function returnAddress(returnTo: unknown): string {
	return typeof returnTo === "string" && /^\/(?![/\\])/.test(returnTo) ? returnTo : "/";
}

export interface AuthorizationRequest {
	clientId: string;
	scopes: string;
	redirectUri: string;
	state: string;
	nonce: string;
	challenge: string;
	/**
	 * The oldest sign-in the relay takes, in seconds (OIDC_MAX_AUTH_AGE): sent as max_age, so that an issuer whose own
	 * session is older signs the person in again instead of handing out a token the relay refuses. Never with
	 * prompt=login: a reload of a signed-in tab goes back through the issuer by itself (signIn.ts), which must stay
	 * silent while the issuer's session is young enough; max_age alone asks for a sign-in only when it is not.
	 */
	maxAge?: number;
}

/** The address of the issuer's sign-in page for this request. */
export function authorizationURL(endpoint: string, request: AuthorizationRequest): string {
	const url = new URL(endpoint);
	const set = (name: string, value: string) => url.searchParams.set(name, value);
	set("client_id", request.clientId);
	set("response_type", "code");
	set("redirect_uri", request.redirectUri);
	set("response_mode", "query");
	set("scope", request.scopes);
	set("state", request.state);
	set("nonce", request.nonce);
	set("code_challenge", request.challenge);
	set("code_challenge_method", "S256");
	if (request.maxAge !== undefined && Number.isInteger(request.maxAge) && request.maxAge > 0) set("max_age", String(request.maxAge));
	return url.toString();
}

export type Callback =
	/** The issuer sent the person back with a code. */
	| { kind: "code"; code: string; state: string }
	/** The issuer sent the person back with a refusal. */
	| { kind: "error"; error: string; description: string; state: string };

/** Reads the query the issuer redirected back with; null when the address is not a sign-in answer. */
export function readCallback(search: string): Callback | null {
	const query = new URLSearchParams(search);
	const state = query.get("state") ?? "";
	const error = query.get("error");
	if (error) return { kind: "error", error, description: query.get("error_description") ?? "", state };
	const code = query.get("code");
	if (!code || !state) return null;
	return { kind: "code", code, state };
}

/** The address without the issuer's answer in it, so the code is not left in the address bar or the history. */
export function withoutCallback(href: string): string {
	const url = new URL(href);
	for (const name of ["code", "state", "session_state", "error", "error_description", "error_uri", "client_info", "iss"]) url.searchParams.delete(name);
	return url.pathname + url.search + url.hash;
}

/**
 * The claims of a JWT, read without checking its signature: enough to show who signed in and to know when the token
 * expires. The relay and Vault are the ones that verify it. Null when the text is not a JWT.
 */
export function decodeClaims(token: string): Record<string, unknown> | null {
	const part = token.split(".").at(1);
	if (!part) return null;
	try {
		const binary = atob(part.replaceAll("-", "+").replaceAll("_", "/"));
		const bytes = Uint8Array.from(binary, char => char.codePointAt(0) ?? 0);
		const claims: unknown = JSON.parse(new TextDecoder().decode(bytes));
		return claims && typeof claims === "object" && !Array.isArray(claims) ? (claims as Record<string, unknown>) : null;
	} catch {
		return null;
	}
}

/** A string claim, or "" when it is missing or not a string. */
export function textClaim(claims: Record<string, unknown> | null, name: string): string {
	const value = claims?.[name];
	return typeof value === "string" ? value : "";
}
