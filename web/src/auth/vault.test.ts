import { describe, expect, it } from "vitest";
import type { CertificateSettings } from "../config";
import { issueCertificate, type IssueDeps } from "./certificate";
import { vaultLogin, vaultSign, VaultError } from "./vault";

const settings: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "ssh-administrator", signPath: "ssh/sign/administrator-access" };

interface Sent {
	url: string;
	body: Record<string, unknown>;
	headers: Record<string, string>;
	credentials?: RequestCredentials;
}

function vault(answer: unknown, status = 200): { fetcher: typeof fetch; sent: Sent[] } {
	const sent: Sent[] = [];
	const fetcher = (async (url: RequestInfo | URL, init?: RequestInit) => {
		sent.push({ url: String(url), body: JSON.parse(String(init?.body)) as Record<string, unknown>, headers: init?.headers as Record<string, string>, credentials: init?.credentials });
		return new Response(JSON.stringify(answer), { status });
	}) as typeof fetch;
	return { fetcher, sent };
}

describe("vaultLogin", () => {
	it("logs in to the JWT method with the role and the person's token", async () => {
		const { fetcher, sent } = vault({ auth: { client_token: "hvs.abc", lease_duration: 900 } });
		expect(await vaultLogin(settings, "the-jwt", fetcher)).toBe("hvs.abc");
		expect(sent).toEqual([
			{ url: "https://vault.example/v1/auth/jwt/login", body: { role: "ssh-administrator", jwt: "the-jwt" }, headers: { "Content-Type": "application/json", Accept: "application/json" }, credentials: "omit" },
		]);
	});

	it("says what Vault said when it refuses", async () => {
		const { fetcher } = vault({ errors: ["error validating token: invalid audience (aud) claim\nmore"] }, 400);
		await expect(vaultLogin(settings, "the-jwt", fetcher)).rejects.toThrow("The certificate service refused: error validating token: invalid audience (aud) claim");
		await expect(vaultLogin(settings, "the-jwt", vault({}, 500).fetcher)).rejects.toThrow("status 500");
		await expect(vaultLogin(settings, "the-jwt", vault({ auth: {} }).fetcher)).rejects.toBeInstanceOf(VaultError);
	});

	it("says so when the browser cannot reach Vault (network, or CORS not allowed)", async () => {
		const blocked = (() => Promise.reject(new TypeError("Failed to fetch"))) as typeof fetch;
		await expect(vaultLogin(settings, "the-jwt", blocked)).rejects.toThrow(/could not be reached from this browser/);
	});
});

describe("vaultSign", () => {
	it("sends only the public key, with the Vault token in a header", async () => {
		const { fetcher, sent } = vault({ data: { signed_key: "ssh-ed25519-cert-v01@openssh.com AAAA\n", serial_number: "1" } });
		expect(await vaultSign(settings, "hvs.abc", "ssh-ed25519 AAAAkey", fetcher)).toBe("ssh-ed25519-cert-v01@openssh.com AAAA");
		expect(sent[0].url).toBe("https://vault.example/v1/ssh/sign/administrator-access");
		expect(sent[0].body).toEqual({ public_key: "ssh-ed25519 AAAAkey", cert_type: "user" });
		expect(sent[0].headers["X-Vault-Token"]).toBe("hvs.abc");
	});

	it("asks for the configured principals", async () => {
		const { fetcher, sent } = vault({ data: { signed_key: "cert" } });
		await vaultSign({ ...settings, principals: "root,deploy" }, "hvs.abc", "ssh-ed25519 AAAAkey", fetcher);
		expect(sent[0].body.valid_principals).toBe("root,deploy");
	});

	it("refuses an answer without a certificate", async () => {
		await expect(vaultSign(settings, "hvs.abc", "ssh-ed25519 AAAAkey", vault({ data: {} }).fetcher)).rejects.toThrow(/without a certificate/);
		await expect(vaultSign(settings, "hvs.abc", "ssh-ed25519 AAAAkey", vault({ errors: ["permission denied"] }, 403).fetcher)).rejects.toThrow("permission denied");
	});
});

describe("issueCertificate", () => {
	const info = { keyType: "ssh-ed25519", fingerprint: "SHA256:x", publicKey: "ssh-ed25519 AAAAkey" };
	const certificate = { keyId: "vault-jwt-ada", serial: "1", principals: ["root"], validAfter: 100, validBefore: 700, caFingerprint: "SHA256:ca", extensions: [] };

	function deps(overrides: Partial<IssueDeps> = {}): { deps: IssueDeps; calls: string[] } {
		const calls: string[] = [];
		const base: IssueDeps = {
			token: async () => "the-jwt",
			client: async () => ({
				generateKey: async () => {
					calls.push("generateKey");
					return { privateKey: "PRIVATE", publicKey: "ssh-ed25519 AAAAkey" };
				},
				inspectIdentity: async identity => {
					calls.push(`inspect ${identity.certificate}`);
					return { ...info, certificate };
				},
			}),
			login: async (_settings, jwt) => {
				calls.push(`login ${jwt}`);
				return "hvs.abc";
			},
			sign: async (_settings, vaultToken, publicKey) => {
				calls.push(`sign ${vaultToken} ${publicKey}`);
				return "THE-CERT";
			},
		};
		return { deps: { ...base, ...overrides }, calls };
	}

	it("makes a key in the tab, has Vault sign its public half, and keeps the private half to itself", async () => {
		const { deps: all, calls } = deps();
		const issued = await issueCertificate(settings, all);
		expect(calls).toEqual(["generateKey", "login the-jwt", "sign hvs.abc ssh-ed25519 AAAAkey", "inspect THE-CERT"]);
		expect(issued.identity).toEqual({ privateKey: "PRIVATE", certificate: "THE-CERT" });
		expect(issued.info.certificate?.validBefore).toBe(700);
		expect(calls.join(" ")).not.toContain("PRIVATE");
	});

	it("needs a sign-in", async () => {
		const { deps: all, calls } = deps({ token: async () => null });
		await expect(issueCertificate(settings, all)).rejects.toThrow("Sign in to get a certificate.");
		expect(calls).toEqual([]);
	});

	it("refuses what Vault signed when it is not a certificate for the key", async () => {
		const { deps: all } = deps({ client: async () => ({ generateKey: async () => ({ privateKey: "PRIVATE", publicKey: "pub" }), inspectIdentity: async () => info }) });
		await expect(issueCertificate(settings, all)).rejects.toBeInstanceOf(VaultError);
	});

	it("passes Vault's refusal on", async () => {
		const { deps: all } = deps({
			login: async () => {
				throw new VaultError("The certificate service refused: role not found");
			},
		});
		await expect(issueCertificate(settings, all)).rejects.toThrow("role not found");
	});
});
