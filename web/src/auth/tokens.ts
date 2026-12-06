/**
 * The two requests a single-page app makes to an issuer's token endpoint: redeeming the authorization code, and
 * renewing with a refresh token. No client secret: PKCE proves the page is the one that started the sign-in.
 */
import { decodeClaims, textClaim, type PendingSignIn } from "./pkce";

/** What the page needs to know about the issuer and its own registration (from GET /api/v1/config). */
export interface SignInSettings {
	clientId: string;
	scopes: string;
	/** Which token is presented to the relay and to Vault. */
	tokenUse: "id_token" | "access_token";
	/** The claim that names the person. */
	userClaim: string;
	authorizationEndpoint: string;
	tokenEndpoint: string;
	endSessionEndpoint?: string;
	/** The oldest sign-in the relay takes, in seconds; sent as max_age. */
	maxAuthAge?: number;
}

/** The result of a sign-in or a renewal. Kept in memory only. */
export interface Tokens {
	/** The token the relay and Vault are shown: the ID token or the access token, as configured. */
	bearer: string;
	/** Renews the sign-in without the person; absent when the issuer gave none. */
	refresh?: string;
	/** When `bearer` expires, in epoch milliseconds. */
	expiresAt: number;
	/** The person's sign-in address and display name, from the ID token. */
	user: string;
	name: string;
}

/**
 * A sign-in that failed, with a sentence for the person. `refused` is true when the issuer itself said no (a 4xx
 * answer: the code or the refresh token is no good, so the person has to sign in again) and false when it could not
 * be asked or failed to answer (network, 5xx: the same request may work in a moment).
 */
export class SignInError extends Error {
	constructor(
		message: string,
		readonly refused = true,
	) {
		super(message);
	}
}

type Fetch = typeof fetch;

async function tokenRequest(settings: SignInSettings, form: Record<string, string>, fetcher: Fetch): Promise<Record<string, unknown>> {
	let response: Response;
	try {
		response = await fetcher(settings.tokenEndpoint, {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
			body: new URLSearchParams({ client_id: settings.clientId, ...form }).toString(),
			cache: "no-store",
			credentials: "omit",
		});
	} catch {
		throw new SignInError("The sign-in service could not be reached.", false);
	}
	const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
	if (!response.ok || !body) {
		const reason = typeof body?.error_description === "string" ? body.error_description.split("\n")[0] : "";
		throw new SignInError(reason || `The sign-in service refused the request (${response.status}).`, response.status >= 400 && response.status < 500);
	}
	return body;
}

/**
 * Reads a token response. `nonce`, when given, must be the ID token's nonce: an ID token for another sign-in request
 * is refused. `previous` carries what a renewal does not send again (the refresh token, the person's name).
 */
export function readTokens(settings: SignInSettings, body: Record<string, unknown>, now: number, nonce?: string, previous?: Tokens): Tokens {
	const text = (name: string) => (typeof body[name] === "string" ? (body[name] as string) : "");
	const idClaims = decodeClaims(text("id_token"));
	if (nonce !== undefined && textClaim(idClaims, "nonce") !== nonce) throw new SignInError("The sign-in answer does not belong to this sign-in. Try again.");
	const bearer = text(settings.tokenUse);
	if (!bearer) throw new SignInError(`The sign-in service sent no ${settings.tokenUse.replace("_", " ")}.`);
	const claims = decodeClaims(bearer);
	const lifetimeSeconds = typeof body.expires_in === "number" ? body.expires_in : 300;
	const expires = typeof claims?.exp === "number" ? claims.exp * 1000 : now + lifetimeSeconds * 1000;
	const user = textClaim(idClaims, settings.userClaim) || textClaim(claims, settings.userClaim) || previous?.user || "";
	return {
		bearer,
		refresh: text("refresh_token") || previous?.refresh,
		expiresAt: expires,
		user,
		name: textClaim(idClaims, "name") || previous?.name || user,
	};
}

/** Redeems the authorization code the issuer redirected back with. */
export async function redeemCode(settings: SignInSettings, pending: PendingSignIn, code: string, fetcher: Fetch = fetch, now = Date.now()): Promise<Tokens> {
	const body = await tokenRequest(settings, { grant_type: "authorization_code", code, redirect_uri: pending.redirectUri, code_verifier: pending.verifier }, fetcher);
	return readTokens(settings, body, now, pending.nonce);
}

/** Gets new tokens with the refresh token. */
export async function renewTokens(settings: SignInSettings, current: Tokens, fetcher: Fetch = fetch, now = Date.now()): Promise<Tokens> {
	if (!current.refresh) throw new SignInError("Your sign-in has expired.");
	const body = await tokenRequest(settings, { grant_type: "refresh_token", refresh_token: current.refresh, scope: settings.scopes }, fetcher);
	return readTokens(settings, body, now, undefined, current);
}
