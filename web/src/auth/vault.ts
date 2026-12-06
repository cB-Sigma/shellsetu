/**
 * The two Vault requests that turn a sign-in into an SSH certificate, made by the page itself (browser to Vault, so
 * Vault must allow this page's origin): log in to the JWT auth method with the person's token, then have the SSH
 * secrets engine sign the public key. Only the public key is sent; the private key stays in the tab.
 */
import type { CertificateSettings } from "../config";

/** Vault said no, or could not be reached; `message` is a sentence for the person. */
export class VaultError extends Error {}

type Fetch = typeof fetch;

async function vaultRequest(url: string, headers: Record<string, string>, body: unknown, fetcher: Fetch): Promise<Record<string, unknown>> {
	let response: Response;
	try {
		response = await fetcher(url, {
			method: "POST",
			headers: { "Content-Type": "application/json", Accept: "application/json", ...headers },
			body: JSON.stringify(body),
			cache: "no-store",
			credentials: "omit",
		});
	} catch {
		throw new VaultError("The certificate service (Vault) could not be reached from this browser.");
	}
	const answer = (await response.json().catch(() => null)) as Record<string, unknown> | null;
	if (!response.ok || !answer) {
		const errors = Array.isArray(answer?.errors) ? answer.errors.filter((item): item is string => typeof item === "string") : [];
		const reason = errors.at(0)?.split("\n").at(0) ?? `status ${response.status}`;
		throw new VaultError(`The certificate service refused: ${reason}`);
	}
	return answer;
}

function field(container: unknown, name: string): string {
	const value = container && typeof container === "object" ? (container as Record<string, unknown>)[name] : undefined;
	return typeof value === "string" ? value : "";
}

/** Logs in to Vault's JWT auth method and returns the short-lived Vault token. */
export async function vaultLogin(settings: CertificateSettings, jwt: string, fetcher: Fetch = fetch): Promise<string> {
	const answer = await vaultRequest(`${settings.vaultAddr}/v1/auth/${settings.jwtMount}/login`, {}, { role: settings.jwtRole, jwt }, fetcher);
	const granted = field(answer.auth, "client_token");
	if (!granted) throw new VaultError("The certificate service accepted the sign-in but gave no token.");
	return granted;
}

/** Has Vault sign `publicKey` as a user certificate and returns the certificate text. */
export async function vaultSign(settings: CertificateSettings, vaultToken: string, publicKey: string, fetcher: Fetch = fetch): Promise<string> {
	const request: Record<string, string> = { public_key: publicKey, cert_type: "user" };
	if (settings.principals) request.valid_principals = settings.principals;
	const answer = await vaultRequest(`${settings.vaultAddr}/v1/${settings.signPath}`, { "X-Vault-Token": vaultToken }, request, fetcher);
	const certificate = field(answer.data, "signed_key").trim();
	if (!certificate) throw new VaultError("The certificate service answered without a certificate.");
	return certificate;
}
