/**
 * Sign-in: an OpenID Connect authorization-code flow with PKCE, run by the page itself as a public client.
 *
 * - The tokens live in this module's memory only. Nothing here writes a token to localStorage, sessionStorage,
 *   IndexedDB or a cookie, so a reload forgets them.
 * - sessionStorage holds, for the minutes a sign-in takes, the PKCE verifier, state and nonce (none of them a
 *   credential once the code is redeemed; removed as soon as the page is back), and afterwards one flag saying this
 *   tab was signed in, so that a reload goes back through the issuer by itself instead of showing a sign-in screen.
 * - Whether there is a sign-in at all comes from the server (GET /api/v1/config). "off" is the trial: no sign-in.
 */
import { DEFAULT_KEYCHAIN, loadServerSettings, type CertificateSettings, type KeychainConfig, type ServerSettings } from "../config";
import { logSearchStore } from "../lib/logSearch";
import { assistConfigStore } from "../suggest/aiConfig";
import { createStore } from "../lib/store";
import { isMock } from "../ssh/loader";
import { authorizationURL, challengeFor, randomValue, readCallback, returnAddress, withoutCallback, type PendingSignIn } from "./pkce";
import { redeemCode, renewTokens, SignInError, type SignInSettings, type Tokens } from "./tokens";

export interface AuthState {
	/**
	 * loading: the server's settings are being read. off: this service has no sign-in. signed_out / signed_in: it has.
	 * leaving: the browser is on its way to the issuer. misconfigured / unavailable: sign-in cannot work now.
	 */
	status: "loading" | "off" | "signed_out" | "leaving" | "signed_in" | "misconfigured" | "unavailable";
	/** The person's sign-in address and display name. */
	user: string;
	name: string;
	/** Why the person is signed out, when that was not their choice. */
	notice: string;
	/** True when the page gets its certificate from Vault after sign-in (no importing). */
	certificates: boolean;
	/** True where the relay carries connections to addresses a person types (personal/). */
	personal: boolean;
}

export const authStore = createStore<AuthState>({ status: "loading", user: "", name: "", notice: "", certificates: false, personal: false });

const PENDING_KEY = "shellsetu.signin.pending";
const RESUME_KEY = "shellsetu.signin.resume";
/** A token is renewed when it has less than this left, so what is sent has time to be checked. */
const RENEW_MARGIN_MS = 60_000;

let settings: SignInSettings | null = null;
let certificateSettings: CertificateSettings | null = null;
let keychainSettings: KeychainConfig = DEFAULT_KEYCHAIN;
let tokens: Tokens | null = null;
let renewing: Promise<Tokens> | null = null;

function storage(): Storage | null {
	try {
		return globalThis.sessionStorage ?? null;
	} catch {
		return null;
	}
}

function signInSettings(server: ServerSettings): SignInSettings | null {
	const { clientId, scopes, tokenUse, userClaim, authorizationEndpoint, tokenEndpoint, endSessionEndpoint, maxAuthAge } = server.signIn;
	if (!clientId || !scopes || !userClaim || !authorizationEndpoint || !tokenEndpoint) return null;
	if (tokenUse !== "id_token" && tokenUse !== "access_token") return null;
	return { clientId, scopes, tokenUse, userClaim, authorizationEndpoint, tokenEndpoint, endSessionEndpoint, maxAuthAge };
}

/** Where the issuer sends the person back to: this page's origin, the one redirect URI registered for it. */
export function redirectUri(href: string = location.href): string {
	return `${new URL(href).origin}/`;
}

/** True when this service asks people to sign in. */
export function signInRequired(): boolean {
	const { status } = authStore.get();
	return status !== "off" && status !== "loading";
}

/** True when the relay can be used now: there is no sign-in, or the person is signed in. */
export function canUseRelay(): boolean {
	const { status } = authStore.get();
	return status === "off" || status === "signed_in";
}

/** Vault's settings when the page signs its own certificate; null when people import a key. */
export function certificatesFrom(): CertificateSettings | null {
	return certificateSettings;
}

/** Where the keychain is kept (KEYCHAIN_DRIVER), as the server said; the default until it has. */
export function keychainConfig(): KeychainConfig {
	return keychainSettings;
}

function signedOut(notice = ""): void {
	tokens = null;
	authStore.patch({ status: "signed_out", user: "", name: "", notice });
}

function signedIn(next: Tokens): void {
	tokens = next;
	storage()?.setItem(RESUME_KEY, "1");
	authStore.patch({ status: "signed_in", user: next.user, name: next.name, notice: "" });
}

/**
 * Runs once at page load: reads the server's settings, and finishes a sign-in when the issuer has just sent the
 * person back. A tab that was signed in before a reload goes back through the issuer by itself.
 */
export async function startAuth(): Promise<void> {
	if (isMock) return authStore.patch({ status: "off" });
	const server = await loadServerSettings();
	logSearchStore.set(server.logSearchUrl ?? "");
	assistConfigStore.set(server.assist ?? null);
	// A server that could not be asked offers no keychain: nothing is guessed.
	keychainSettings = server.keychain ?? (server.signIn.state === "unavailable" ? { ...DEFAULT_KEYCHAIN, driver: "off" } : DEFAULT_KEYCHAIN);
	if (server.signIn.state === "off") return authStore.patch({ status: "off", personal: server.personalConnections === true });
	if (server.signIn.state !== "on") return authStore.patch({ status: server.signIn.state });
	settings = signInSettings(server);
	if (!settings) return authStore.patch({ status: "misconfigured" });
	certificateSettings = server.certificates ?? null;
	authStore.patch({ certificates: certificateSettings !== null, personal: server.personalConnections === true });

	const answered = await finishSignIn(settings);
	if (answered) return;
	const resume = storage()?.getItem(RESUME_KEY) === "1";
	storage()?.removeItem(RESUME_KEY);
	if (resume) return signIn();
	signedOut();
}

/** Redeems the issuer's answer in the address, if there is one. True when the address was an answer. */
async function finishSignIn(current: SignInSettings): Promise<boolean> {
	const callback = readCallback(location.search);
	const stored = storage()?.getItem(PENDING_KEY);
	if (!callback || !stored) return false;
	storage()?.removeItem(PENDING_KEY);
	const pending = JSON.parse(stored) as PendingSignIn;
	// The code leaves the address bar and the history at once; the address the person left from comes back.
	history.replaceState(null, "", returnAddress(pending.returnTo));
	if (callback.state !== pending.state) {
		signedOut("The sign-in answer did not match this tab's request. Try again.");
		return true;
	}
	if (callback.kind === "error") {
		signedOut(callback.description.split("\n")[0] || `The sign-in service refused: ${callback.error}.`);
		return true;
	}
	try {
		signedIn(await redeemCode(current, pending, callback.code));
	} catch (error) {
		signedOut(error instanceof SignInError ? error.message : "Signing in failed. Try again.");
	}
	return true;
}

/** Sends the browser to the issuer's sign-in page. The page is left; startAuth finishes the sign-in on return. */
export async function signIn(): Promise<void> {
	if (!settings) return;
	const pending: PendingSignIn = { verifier: randomValue(48), state: randomValue(), nonce: randomValue(), redirectUri: redirectUri(), returnTo: withoutCallback(location.href) };
	const challenge = await challengeFor(pending.verifier);
	storage()?.setItem(PENDING_KEY, JSON.stringify(pending));
	authStore.patch({ status: "leaving", notice: "" });
	location.assign(authorizationURL(settings.authorizationEndpoint, { clientId: settings.clientId, scopes: settings.scopes, redirectUri: pending.redirectUri, state: pending.state, nonce: pending.nonce, challenge, maxAge: settings.maxAuthAge }));
}

/**
 * Forgets the sign-in in this tab, then lets the issuer end its own session when it has an address for that. The
 * caller ends the SSH sessions and drops the certificate first (ui.ts).
 */
export function signOut(): void {
	const endSession = settings?.endSessionEndpoint;
	const clientId = settings?.clientId ?? "";
	storage()?.removeItem(RESUME_KEY);
	storage()?.removeItem(PENDING_KEY);
	signedOut();
	if (!endSession) return;
	const url = new URL(endSession);
	url.searchParams.set("post_logout_redirect_uri", redirectUri());
	url.searchParams.set("client_id", clientId);
	location.assign(url.toString());
}

/**
 * The token to present to the relay and to Vault, renewed first when it is about to expire. Null when this service
 * has no sign-in. Throws a SignInError when the person has to sign in again; the page then shows them signed out.
 */
export async function bearerToken(now: number = Date.now()): Promise<string | null> {
	if (authStore.get().status === "off") return null;
	if (!settings || !tokens) throw new SignInError("Sign in to continue.");
	if (tokens.expiresAt - now > RENEW_MARGIN_MS) return tokens.bearer;
	const current = tokens;
	renewing ??= renewTokens(settings, current).finally(() => {
		renewing = null;
	});
	try {
		const next = await renewing;
		// A sign-out while the request was under way stands.
		if (tokens === current) signedIn(next);
		return next.bearer;
	} catch (error) {
		const failure = error instanceof SignInError ? error : new SignInError("The sign-in could not be renewed.", false);
		// Only the issuer's own "no" ends the sign-in. When it could not be asked, the token is kept: it is still
		// good while it has not expired, and the next call tries again.
		if (failure.refused && tokens === current) expired();
		if (!failure.refused && current.expiresAt > now) return current.bearer;
		throw failure;
	}
}

/**
 * A token newer than the one held now: the sign-in is renewed with the refresh token even though the current token
 * has time left. step-ca takes each ID token once, so each certificate it signs needs one that was not shown to it
 * before. Throws a SignInError when there is no sign-in or the issuer gives no new token; the sign-in itself is left
 * as it is (the current token still works for everything else).
 */
export async function renewedBearerToken(): Promise<string> {
	if (!settings || !tokens) throw new SignInError("Sign in to continue.");
	const current = tokens;
	renewing ??= renewTokens(settings, current).finally(() => {
		renewing = null;
	});
	const next = await renewing;
	if (tokens === current) signedIn(next);
	return next.bearer;
}

/** The relay or the issuer no longer accepts the sign-in: show the person signed out, and say why. */
export function expired(): void {
	if (authStore.get().status !== "signed_in") return;
	signedOut("Your sign-in has expired. Sign in again to open new sessions.");
}

/** The sentence under "Sign in" on the first screen and in the sidebar. */
export function signInHint(auth: AuthState): string {
	if (auth.notice) return auth.notice;
	return auth.certificates ? "Sign in to get your SSH certificate and see your servers." : "Sign in to see your servers.";
}
