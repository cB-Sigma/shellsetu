/**
 * Where the certificate for the key made in the tab comes from: one interface, two ways.
 *
 * - `relay`: the page sends the public key and the person's token to this service (POST /api/v1/certificates), and
 *   the relay has Vault or step-ca sign it. The relay knows which certificates it issued to whom, so a session that
 *   logs in with one can be marked verified.
 * - `vaultDirect`: the page logs in to Vault itself and has it sign (browser to Vault), as before the relay signed.
 *
 * Which one (chooseSource): with step-ca and the relay's own CA (local) always the relay, as a browser cannot call
 * step-ca and only the relay holds the local CA's key; OpenBao is Vault. With Vault the relay
 * once it says it has reached Vault (`signing: "relay"` in the server's settings), and then, if the relay answers 503
 * because it has lost Vault since, that one signing is done from the browser; until then the browser, as before.
 *
 * Only ever the public key leaves the tab; the private key stays where certificate.ts made it.
 */
import { config, type CertificateSettings } from "../config";
import { decodeClaims, textClaim } from "./pkce";
import { SignInError } from "./tokens";
import { vaultLogin, vaultSign } from "./vault";

/** One way of having a public key signed. */
export interface CertificateSource {
	readonly kind: "relay" | "vaultDirect";
	/** The token this signing presents; null when nobody is signed in. Throws a SignInError when none can be had. */
	token(): Promise<string | null>;
	/** Has publicKey ("ssh-ed25519 AAAA...") signed with token, and returns the certificate in authorized_keys form. */
	sign(publicKey: string, token: string): Promise<string>;
}

/** The relay could not give a certificate; `message` is a sentence for the person, `status` the relay's answer. */
export class CertificateError extends Error {
	constructor(
		readonly status: number,
		message: string,
		/** The relay's refusal code, when it gave one. */
		readonly code = "",
	) {
		super(message);
	}
}

type Fetch = typeof fetch;

/** What the relay is asked through. */
export interface RelayParts {
	fetcher: Fetch;
	/** The API's base (config.apiBase). */
	base: string;
	/** Which issuer the relay signs with, for the sentences. */
	issuer: NonNullable<CertificateSettings["issuer"]>;
	/** Called when the relay no longer accepts the sign-in (401). */
	unauthorized(): void;
}

/** What the browser logs in to Vault with: the same functions the keychain's sign-in uses. */
export interface VaultParts {
	token(): Promise<string | null>;
	login(settings: CertificateSettings, jwt: string): Promise<string>;
	sign(settings: CertificateSettings, vaultToken: string, publicKey: string): Promise<string>;
}

/** The page signs with Vault itself. */
export function vaultDirect(settings: CertificateSettings, parts: VaultParts): CertificateSource {
	return {
		kind: "vaultDirect",
		token: () => parts.token(),
		sign: async (publicKey, jwt) => parts.sign(settings, await parts.login(settings, jwt), publicKey),
	};
}

/** The relay's refusal when it cannot reach the issuer: the one refusal the page may sign around, with Vault. */
const ISSUER_UNAVAILABLE = "issuer_unavailable";

const ISSUER_NAMES: Record<RelayParts["issuer"], string> = { vault: "Vault", openbao: "OpenBao", "step-ca": "step-ca", local: "this service's own CA" };

function issuerName(issuer: RelayParts["issuer"]): string {
	return ISSUER_NAMES[issuer] ?? "Vault";
}

/** The sentence for a refusal of the relay's certificate route. */
function refusalText(status: number, body: Record<string, unknown> | null, issuer: RelayParts["issuer"]): string {
	const text = (name: string) => (typeof body?.[name] === "string" ? (body[name] as string) : "");
	if (status === 403 && text("code") === "certificate_refused") return `The certificate service refused: ${text("reason") || "no reason given"}`;
	if (status === 429) return "Too many certificates were asked for in the last minute. Try again in a minute.";
	if (status === 503 && text("code") === ISSUER_UNAVAILABLE) return `The certificate service (${issuerName(issuer)}) can't be reached by this service right now, so no certificate can be issued. Try again shortly.`;
	return text("message") || `The certificate could not be obtained (${status}).`;
}

/** Asks the relay to sign: the public key in the body, the person's token in the Authorization header. */
async function relayRequest(publicKey: string, token: string, parts: RelayParts): Promise<string> {
	let response: Response;
	try {
		response = await parts.fetcher(`${parts.base}/api/v1/certificates`, {
			method: "POST",
			cache: "no-store",
			headers: { Accept: "application/json", "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			// Named on its own: nothing else of the identity travels.
			body: JSON.stringify({ publicKey }),
		});
	} catch {
		throw new CertificateError(0, "This service could not be reached to get a certificate.");
	}
	const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
	if (!response.ok) {
		if (response.status === 401) parts.unauthorized();
		throw new CertificateError(response.status, refusalText(response.status, body, parts.issuer), typeof body?.code === "string" ? body.code : "");
	}
	const certificate = typeof body?.certificate === "string" ? body.certificate.trim() : "";
	if (!certificate) throw new CertificateError(502, "This service answered without a certificate.");
	return certificate;
}

/**
 * The relay signs; with Vault, a 503 issuer_unavailable (the relay lost Vault since the settings were read) is signed
 * from the browser. Any other refusal stands: a 503 policy_unavailable (the external policy cannot be asked) must not
 * become a certificate from Vault that the policy never saw.
 */
export function relayWithFallback(parts: RelayParts, browser: CertificateSource): CertificateSource {
	return {
		kind: "relay",
		token: () => browser.token(),
		sign: async (publicKey, token) => {
			try {
				return await relayRequest(publicKey, token, parts);
			} catch (error) {
				if (error instanceof CertificateError && error.status === 503 && error.code === ISSUER_UNAVAILABLE) return browser.sign(publicKey, token);
				throw error;
			}
		},
	};
}

/**
 * The ID tokens already presented to step-ca. step-ca refuses a token it has seen ("token already used"), keyed on
 * the token's nonce, or on a hash of the token when it has none; this keeps the same key, so the page knows before
 * asking. In memory only, like the tokens themselves, and only the last few.
 */
export class SpentTokens {
	private readonly keys = new Set<string>();

	constructor(private readonly limit = 16) {}

	private static key(token: string): string {
		return textClaim(decodeClaims(token), "nonce") || token;
	}

	has(token: string): boolean {
		return this.keys.has(SpentTokens.key(token));
	}

	spend(token: string): void {
		this.keys.add(SpentTokens.key(token));
		for (const oldest of this.keys) {
			if (this.keys.size <= this.limit) break;
			this.keys.delete(oldest);
		}
	}
}

/** What a step-ca signing needs besides the relay: the current token, a renewal, and the tokens already used. */
export interface FreshTokenParts {
	current(): Promise<string | null>;
	renew(): Promise<string>;
	spent: SpentTokens;
}

/** The sentence when no token step-ca has not seen can be had. */
export const SIGN_IN_AGAIN = "Your certificate can't be renewed without a new sign-in. Sign out and sign in again to get one.";

/**
 * A token step-ca has not seen: the current one if it was not presented yet, otherwise a new one through the
 * sign-in's silent renewal. When that gives nothing new, the renewal needs a new sign-in, and the error says so.
 */
export async function freshToken(parts: FreshTokenParts): Promise<string | null> {
	const current = await parts.current();
	if (current === null || !parts.spent.has(current)) return current;
	let next: string;
	try {
		next = await parts.renew();
	} catch {
		throw new SignInError(SIGN_IN_AGAIN, false);
	}
	if (parts.spent.has(next)) throw new SignInError(SIGN_IN_AGAIN, false);
	return next;
}

/** step-ca through the relay: a token not used before for each signing, spent when it is presented. */
export function stepCASource(parts: RelayParts, tokens: FreshTokenParts): CertificateSource {
	return {
		kind: "relay",
		token: () => freshToken(tokens),
		sign: (publicKey, token) => {
			tokens.spent.spend(token);
			return relayRequest(publicKey, token, parts);
		},
	};
}

/** The relay's own CA: only the relay can sign, with the person's current token. */
export function relayOnly(parts: RelayParts, token: () => Promise<string | null>): CertificateSource {
	return { kind: "relay", token, sign: (publicKey, jwt) => relayRequest(publicKey, jwt, parts) };
}

/** Everything chooseSource builds from; tests replace it. */
export interface SourceParts {
	relay: Omit<RelayParts, "issuer">;
	vault: VaultParts;
	tokens: FreshTokenParts;
}

/** The source for the server's certificate settings (see the top of this file). */
export function chooseSource(settings: CertificateSettings, parts: SourceParts): CertificateSource {
	if (settings.issuer === "step-ca") return stepCASource({ ...parts.relay, issuer: "step-ca" }, parts.tokens);
	if (settings.issuer === "local") return relayOnly({ ...parts.relay, issuer: "local" }, parts.tokens.current);
	const browser = vaultDirect(settings, parts.vault);
	if (settings.signing === "relay") return relayWithFallback({ ...parts.relay, issuer: settings.issuer === "openbao" ? "openbao" : "vault" }, browser);
	return browser;
}

/** The real parts: this page's API, the browser's own Vault requests, and the sign-in's tokens. */
export function realParts(token: () => Promise<string | null>, renew: () => Promise<string>, unauthorized: () => void, spent: SpentTokens): SourceParts {
	return {
		relay: { fetcher: (input, init) => fetch(input, init), base: config.apiBase, unauthorized },
		vault: { token, login: vaultLogin, sign: vaultSign },
		tokens: { current: token, renew, spent },
	};
}
