import { describe, expect, it } from "vitest";
import type { CertificateSettings } from "../config";
import { issueCertificate } from "./certificate";
import { chooseSource, freshToken, SIGN_IN_AGAIN, SpentTokens, type SourceParts } from "./source";

const vaultSettings: CertificateSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "ssh-administrator", signPath: "ssh/sign/administrator-access" };
const PUBLIC = "ssh-ed25519 AAAAkey";
const CERTIFICATE = "ssh-ed25519-cert-v01@openssh.com AAAAcert";

/** An unsigned token with these claims: enough for the page, which reads but never verifies. */
function jwt(claims: Record<string, unknown>): string {
	const part = (value: unknown) => btoa(JSON.stringify(value)).replaceAll("=", "").replaceAll("+", "-").replaceAll("/", "_");
	return `${part({ alg: "RS256" })}.${part(claims)}.signature`;
}

interface Sent {
	url: string;
	headers: Record<string, string>;
	body: Record<string, unknown>;
}

/** Parts whose relay answers `status` with `answer`, recording what was asked of whom. */
function parts(status: number, answer: unknown, tokens: string[] = [jwt({ nonce: "n1" })]): { parts: SourceParts; sent: Sent[]; calls: string[] } {
	const sent: Sent[] = [];
	const calls: string[] = [];
	let current = 0;
	const fetcher = (async (url: RequestInfo | URL, init?: RequestInit) => {
		sent.push({ url: String(url), headers: init?.headers as Record<string, string>, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
		return new Response(JSON.stringify(answer), { status });
	}) as typeof fetch;
	return {
		sent,
		calls,
		parts: {
			relay: { fetcher, base: "", unauthorized: () => calls.push("unauthorized") },
			vault: {
				token: async () => tokens[current],
				login: async (_settings, token) => {
					calls.push(`vault login ${token === tokens[current] ? "current" : "other"}`);
					return "hvs.abc";
				},
				sign: async (_settings, vaultToken, publicKey) => {
					calls.push(`vault sign ${vaultToken} ${publicKey}`);
					return "FROM-VAULT";
				},
			},
			tokens: {
				current: async () => tokens[current],
				renew: async () => {
					calls.push("renew");
					current = Math.min(current + 1, tokens.length - 1);
					return tokens[current];
				},
				spent: new SpentTokens(),
			},
		},
	};
}

describe("chooseSource", () => {
	it("signs from the browser while the relay has not reached Vault, as before", async () => {
		const setup = parts(200, { certificate: CERTIFICATE });
		for (const settings of [vaultSettings, { ...vaultSettings, issuer: "vault" as const, signing: "browser" as const }]) {
			const source = chooseSource(settings, setup.parts);
			expect(source.kind).toBe("vaultDirect");
			expect(await source.sign(PUBLIC, (await source.token()) ?? "")).toBe("FROM-VAULT");
		}
		expect(setup.sent).toEqual([]);
	});

	it("asks the relay once it has reached Vault, with only the public key and the token", async () => {
		const setup = parts(200, { success: true, certificate: `${CERTIFICATE}\n`, serial: "1", validBefore: "2026-12-03T11:00:00Z" });
		const source = chooseSource({ ...vaultSettings, issuer: "vault", signing: "relay" }, setup.parts);
		const token = (await source.token()) ?? "";
		expect(source.kind).toBe("relay");
		expect(await source.sign(PUBLIC, token)).toBe(CERTIFICATE);
		expect(setup.sent).toEqual([{ url: "/api/v1/certificates", headers: { Accept: "application/json", "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: { publicKey: PUBLIC } }]);
		expect(setup.calls).toEqual([]);
	});

	it("signs that one certificate from the browser when the relay says it has lost Vault (503)", async () => {
		const setup = parts(503, { code: "issuer_unavailable", message: "the certificate issuer can't be reached" });
		const source = chooseSource({ ...vaultSettings, signing: "relay" }, setup.parts);
		expect(await source.sign(PUBLIC, (await source.token()) ?? "")).toBe("FROM-VAULT");
		expect(setup.sent).toHaveLength(1);
		expect(setup.calls).toEqual(["vault login current", `vault sign hvs.abc ${PUBLIC}`]);
	});

	it("never signs from the browser for another 503: the external policy that cannot be asked stays a refusal", async () => {
		for (const answer of [{ code: "policy_unavailable", message: "the access policy cannot be asked right now; try again shortly" }, { code: "misconfigured" }, {}]) {
			const setup = parts(503, answer);
			const source = chooseSource({ ...vaultSettings, signing: "relay" }, setup.parts);
			await expect(source.sign(PUBLIC, (await source.token()) ?? "")).rejects.toMatchObject({ status: 503 });
			expect(setup.calls).toEqual([]);
		}
	});

	it("passes every other refusal of the relay on, without asking Vault", async () => {
		const cases: [number, unknown, string | RegExp][] = [
			[403, { code: "policy_denied", message: "the access policy does not allow this" }, "the access policy does not allow this"],
			[403, { code: "certificate_refused", reason: "role not found" }, "The certificate service refused: role not found"],
			[429, { code: "certificate_rate_limited" }, /Try again in a minute/],
			[400, { code: "public_key_unsupported", message: "only Ed25519 and ECDSA P-256 public keys are signed" }, "only Ed25519 and ECDSA P-256 public keys are signed"],
		];
		for (const [status, answer, message] of cases) {
			const setup = parts(status, answer);
			const source = chooseSource({ ...vaultSettings, signing: "relay" }, setup.parts);
			await expect(source.sign(PUBLIC, "t")).rejects.toThrow(message);
			expect(setup.calls).toEqual([]);
		}
	});

	it("tells the sign-in when the relay no longer accepts it", async () => {
		const setup = parts(401, { code: "sign_in_required", message: "your sign-in is not valid any more; sign in again" });
		await expect(chooseSource({ ...vaultSettings, signing: "relay" }, setup.parts).sign(PUBLIC, "t")).rejects.toThrow("sign in again");
		expect(setup.calls).toEqual(["unauthorized"]);
	});

	it("always asks the relay with step-ca, and says so in words when step-ca cannot be reached", async () => {
		const setup = parts(503, { code: "issuer_unavailable" });
		const source = chooseSource({ ...vaultSettings, issuer: "step-ca", signing: "relay" }, setup.parts);
		expect(source.kind).toBe("relay");
		await expect(source.sign(PUBLIC, (await source.token()) ?? "")).rejects.toThrow("The certificate service (step-ca) can't be reached by this service right now, so no certificate can be issued.");
		expect(setup.calls).toEqual([]);
	});
});

describe("chooseSource for OpenBao and the relay's own CA", () => {
	it("treats OpenBao as Vault: the relay signs, and a 503 falls back to the browser", async () => {
		const setup = parts(503, { code: "issuer_unavailable" });
		const source = chooseSource({ ...vaultSettings, issuer: "openbao", signing: "relay" }, setup.parts);
		expect(source.kind).toBe("relay");
		expect(await source.sign(PUBLIC, (await source.token()) ?? "")).toBe("FROM-VAULT");
		expect(setup.calls).toEqual(["vault login current", `vault sign hvs.abc ${PUBLIC}`]);
	});

	it("always asks the relay with the local CA, never Vault, and names it when it cannot sign", async () => {
		const ok = parts(200, { certificate: CERTIFICATE });
		const local: CertificateSettings = { vaultAddr: "", jwtMount: "", jwtRole: "", signPath: "", issuer: "local", signing: "relay" };
		const source = chooseSource(local, ok.parts);
		expect(source.kind).toBe("relay");
		const token = (await source.token()) ?? "";
		expect(await source.sign(PUBLIC, token)).toBe(CERTIFICATE);
		expect(ok.sent.map(request => request.headers.Authorization)).toEqual([`Bearer ${token}`]);
		expect(ok.calls).toEqual([]);

		const down = parts(503, { code: "issuer_unavailable" });
		await expect(chooseSource(local, down.parts).sign(PUBLIC, token)).rejects.toThrow("The certificate service (this service's own CA) can't be reached");
		expect(down.calls).toEqual([]);
	});
});

describe("step-ca's tokens", () => {
	it("uses the token of the sign-in once, then a renewed one for each signing", async () => {
		const tokens = [jwt({ nonce: "sign-in" }), jwt({ uti: "a" }), jwt({ uti: "b" })];
		const setup = parts(200, { certificate: CERTIFICATE }, tokens);
		const source = chooseSource({ ...vaultSettings, issuer: "step-ca" }, setup.parts);
		const used: string[] = [];
		for (let i = 0; i < 3; i++) {
			const token = (await source.token()) ?? "";
			used.push(token);
			await source.sign(PUBLIC, token);
		}
		expect(used).toEqual(tokens);
		expect(setup.calls).toEqual(["renew", "renew"]);
		expect(setup.sent.map(request => request.headers.Authorization)).toEqual(tokens.map(token => `Bearer ${token}`));
	});

	it("says a renewal needs a new sign-in when the renewal fails or brings back a token step-ca has seen", async () => {
		const spent = new SpentTokens();
		const first = jwt({ nonce: "sign-in", uti: "a" });
		spent.spend(first);
		const failing = { current: async () => first, renew: () => Promise.reject(new Error("invalid_grant")), spent };
		await expect(freshToken(failing)).rejects.toThrow(SIGN_IN_AGAIN);
		// The same nonce is the same token to step-ca, whatever else changed.
		const sameNonce = { current: async () => first, renew: async () => jwt({ nonce: "sign-in", uti: "b" }), spent };
		await expect(freshToken(sameNonce)).rejects.toThrow(SIGN_IN_AGAIN);
		expect(await freshToken({ current: async () => null, renew: async () => "x", spent })).toBeNull();
	});

	it("remembers only the last few tokens", () => {
		const spent = new SpentTokens(2);
		for (const uti of ["a", "b", "c"]) spent.spend(jwt({ uti }));
		expect([spent.has(jwt({ uti: "a" })), spent.has(jwt({ uti: "b" })), spent.has(jwt({ uti: "c" }))]).toEqual([false, true, true]);
	});
});

describe("issueCertificate with a source", () => {
	it("makes the key in the tab and sends only its public half to the source", async () => {
		const signed: string[] = [];
		const issued = await issueCertificate(vaultSettings, {
			client: async () => ({
				generateKey: async () => ({ privateKey: "PRIVATE", publicKey: PUBLIC }),
				inspectIdentity: async () => ({ keyType: "ssh-ed25519", fingerprint: "SHA256:x", publicKey: PUBLIC, certificate: { keyId: "k", serial: "1", principals: [], validAfter: 0, validBefore: 1, caFingerprint: "SHA256:ca", extensions: [] } }),
			}),
			token: async () => "unused",
			login: () => Promise.reject(new Error("not this way")),
			sign: () => Promise.reject(new Error("not this way")),
			source: () => ({
				kind: "relay",
				token: async () => "the-token",
				sign: async (publicKey, token) => {
					signed.push(`${publicKey} ${token}`);
					return CERTIFICATE;
				},
			}),
		});
		expect(signed).toEqual([`${PUBLIC} the-token`]);
		expect(issued.identity).toEqual({ privateKey: "PRIVATE", certificate: CERTIFICATE });
	});
});
