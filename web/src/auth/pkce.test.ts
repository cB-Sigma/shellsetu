import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { authorizationURL, base64url, challengeFor, decodeClaims, randomValue, readCallback, returnAddress, textClaim, withoutCallback } from "./pkce";

function jwt(claims: unknown): string {
	const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
	return `${part({ alg: "RS256" })}.${part(claims)}.c2lnbmF0dXJl`;
}

describe("PKCE values", () => {
	it("encodes base64url without padding, + or /", () => {
		expect(base64url(new Uint8Array([251, 255, 254]))).toBe("-__-");
		expect(base64url(new Uint8Array([1]))).toBe("AQ");
		expect(base64url(new Uint8Array())).toBe("");
	});

	it("makes verifiers of the length and alphabet RFC 7636 asks for, different each time", () => {
		const seen = new Set<string>();
		for (let i = 0; i < 50; i++) {
			const verifier = randomValue(48);
			expect(verifier).toMatch(/^[A-Za-z0-9_-]{64}$/);
			seen.add(verifier);
		}
		expect(seen.size).toBe(50);
		expect(randomValue()).toHaveLength(43);
	});

	it("derives the S256 challenge of RFC 7636's own example", async () => {
		expect(await challengeFor("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
	});

	it("derives what a server computes from the verifier", async () => {
		const verifier = randomValue(48);
		expect(await challengeFor(verifier)).toBe(createHash("sha256").update(verifier).digest("base64url"));
	});
});

describe("authorizationURL", () => {
	it("sends max_age when the relay takes sign-ins no older than that, and nothing else for a value that is none", () => {
		const request = { clientId: "page", scopes: "openid", redirectUri: "https://ssh.example/", state: "s", nonce: "n", challenge: "c" };
		expect(new URL(authorizationURL("https://login.example/authorize", { ...request, maxAge: 43200 })).searchParams.get("max_age")).toBe("43200");
		for (const maxAge of [undefined, 0, -5, 1.5]) {
			expect(new URL(authorizationURL("https://login.example/authorize", { ...request, maxAge })).searchParams.has("max_age")).toBe(false);
		}
	});
	it("asks for a code with S256, the state and the nonce, and never a token or a secret", () => {
		const url = new URL(
			authorizationURL("https://login.example/tenant/oauth2/v2.0/authorize?p=1", {
				clientId: "page",
				scopes: "openid profile offline_access",
				redirectUri: "https://ssh.example/",
				state: "the-state",
				nonce: "the-nonce",
				challenge: "the-challenge",
			}),
		);
		expect(url.origin + url.pathname).toBe("https://login.example/tenant/oauth2/v2.0/authorize");
		expect(Object.fromEntries(url.searchParams)).toEqual({
			p: "1",
			client_id: "page",
			response_type: "code",
			redirect_uri: "https://ssh.example/",
			response_mode: "query",
			scope: "openid profile offline_access",
			state: "the-state",
			nonce: "the-nonce",
			code_challenge: "the-challenge",
			code_challenge_method: "S256",
		});
	});
});

describe("readCallback", () => {
	it("reads a code with its state", () => {
		expect(readCallback("?code=abc&state=xyz&session_state=1")).toEqual({ kind: "code", code: "abc", state: "xyz" });
	});

	it("reads a refusal", () => {
		expect(readCallback("?error=access_denied&error_description=No+access&state=xyz")).toEqual({ kind: "error", error: "access_denied", description: "No access", state: "xyz" });
	});

	it("ignores an address that is not an answer", () => {
		expect(readCallback("")).toBeNull();
		expect(readCallback("?debug")).toBeNull();
		expect(readCallback("?code=abc")).toBeNull();
		expect(readCallback("?state=xyz")).toBeNull();
	});

	it("takes the answer out of the address and keeps the rest", () => {
		expect(withoutCallback("https://ssh.example/?code=abc&state=xyz&session_state=9&debug=1#top")).toBe("/?debug=1#top");
		expect(withoutCallback("https://ssh.example/?error=x&error_description=y&state=z")).toBe("/");
	});
});

describe("returnAddress", () => {
	it("goes back to a path of this app and nowhere else", () => {
		expect(returnAddress("/?debug=1#top")).toBe("/?debug=1#top");
		expect(returnAddress("/files/a")).toBe("/files/a");
		for (const elsewhere of ["//evil.example/", "/\\evil.example", "https://evil.example/", "javascript:alert(1)", "", undefined, 7]) {
			expect(returnAddress(elsewhere), String(elsewhere)).toBe("/");
		}
	});
});

describe("decodeClaims", () => {
	it("reads the claims of a token, including non-ASCII names", () => {
		const claims = decodeClaims(jwt({ preferred_username: "ada@example.test", name: "Ada Lövelace", exp: 1_700_000_000 }));
		expect(textClaim(claims, "preferred_username")).toBe("ada@example.test");
		expect(textClaim(claims, "name")).toBe("Ada Lövelace");
		expect(claims?.exp).toBe(1_700_000_000);
		expect(textClaim(claims, "exp")).toBe("");
		expect(textClaim(claims, "missing")).toBe("");
	});

	it("answers null for what is not a token", () => {
		for (const text of ["", "abc", "a.b.c", `x.${Buffer.from("[1]").toString("base64url")}.y`, `x.${Buffer.from('"text"').toString("base64url")}.y`]) {
			expect(decodeClaims(text), text).toBeNull();
		}
		expect(textClaim(null, "name")).toBe("");
	});
});
