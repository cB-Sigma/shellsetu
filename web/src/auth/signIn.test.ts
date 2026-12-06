import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The sign-in flow against a stand-in browser (location, history, sessionStorage) and a stand-in server and issuer
 * (fetch). The module keeps its tokens in module memory, so every test loads it afresh.
 */

function jwt(claims: unknown): string {
	const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
	return `${part({ alg: "RS256" })}.${part(claims)}.c2ln`;
}

const ON = {
	success: true,
	signIn: { state: "on", clientId: "page", scopes: "openid profile offline_access", tokenUse: "id_token", userClaim: "preferred_username", authorizationEndpoint: "https://login.example/authorize", tokenEndpoint: "https://login.example/token", endSessionEndpoint: "https://login.example/logout" },
	certificates: { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "r", signPath: "ssh/sign/r" },
};

interface Browser {
	href: string;
	assigned: string[];
	replaced: string[];
	stored: Map<string, string>;
	tokenRequests: Record<string, string>[];
	/** What the token endpoint answers next: a body, or a status to fail with. */
	tokenAnswer: (form: Record<string, string>) => { status: number; body: unknown };
	config: unknown;
}

let browser: Browser;

function install(href: string): void {
	browser = { href, assigned: [], replaced: [], stored: new Map(), tokenRequests: [], tokenAnswer: () => ({ status: 500, body: {} }), config: ON };
	const location = {
		get href() {
			return browser.href;
		},
		get search() {
			return new URL(browser.href).search;
		},
		assign: (url: string) => browser.assigned.push(url),
	};
	vi.stubGlobal("location", location);
	vi.stubGlobal("history", { replaceState: (_state: unknown, _title: string, url: string) => browser.replaced.push(url) });
	vi.stubGlobal("sessionStorage", {
		getItem: (key: string) => browser.stored.get(key) ?? null,
		setItem: (key: string, value: string) => browser.stored.set(key, value),
		removeItem: (key: string) => browser.stored.delete(key),
	});
	vi.stubGlobal("fetch", async (url: RequestInfo | URL, init?: RequestInit) => {
		if (String(url).endsWith("/api/v1/config")) return new Response(JSON.stringify(browser.config));
		const form = Object.fromEntries(new URLSearchParams(String(init?.body)));
		browser.tokenRequests.push(form);
		const answer = browser.tokenAnswer(form);
		return new Response(JSON.stringify(answer.body), { status: answer.status });
	});
}

async function load() {
	vi.resetModules();
	return import("./signIn");
}

/** Signs in through the whole redirect: leave for the issuer, come back with a code, redeem it. */
async function signedIn(lifetimeSeconds = 3600) {
	install("https://ssh.example/");
	let auth = await load();
	await auth.startAuth();
	await auth.signIn();
	const sent = new URL(browser.assigned[0]);
	const state = sent.searchParams.get("state") ?? "";
	const nonce = sent.searchParams.get("nonce") ?? "";
	browser.href = `https://ssh.example/?code=the-code&state=${state}`;
	browser.tokenAnswer = () => ({ status: 200, body: { id_token: jwt({ preferred_username: "ada@example.test", name: "Ada", nonce, exp: Date.now() / 1000 + lifetimeSeconds }), refresh_token: "r1" } });
	auth = await load();
	await auth.startAuth();
	return { auth, sent };
}

beforeEach(() => vi.useRealTimers());
afterEach(() => vi.unstubAllGlobals());

describe("startAuth", () => {
	it("is off when the server has no sign-in, and then hands out no token", async () => {
		install("https://ssh.example/");
		browser.config = { success: true, signIn: { state: "off" } };
		const auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get().status).toBe("off");
		expect(auth.canUseRelay()).toBe(true);
		expect(auth.signInRequired()).toBe(false);
		expect(await auth.bearerToken()).toBeNull();
	});

	it("shows broken settings and an unreachable issuer as such, and lets nothing through", async () => {
		for (const state of ["misconfigured", "unavailable"] as const) {
			install("https://ssh.example/");
			browser.config = { success: true, signIn: { state } };
			const auth = await load();
			await auth.startAuth();
			expect(auth.authStore.get().status).toBe(state);
			expect(auth.canUseRelay()).toBe(false);
		}
		install("https://ssh.example/");
		browser.config = { success: true, signIn: { state: "on", clientId: "page" } };
		const auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get().status).toBe("misconfigured");
	});

	it("is signed out at first, with the certificate setting known", async () => {
		install("https://ssh.example/");
		const auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get()).toMatchObject({ status: "signed_out", certificates: true });
		expect(auth.certificatesFrom()?.vaultAddr).toBe("https://vault.example");
		expect(auth.signInHint(auth.authStore.get())).toMatch(/get your SSH certificate/);
		await expect(auth.bearerToken()).rejects.toThrow("Sign in to continue.");
		expect(browser.assigned).toEqual([]);
	});
});

describe("signing in", () => {
	it("leaves for the issuer with PKCE, keeping only the verifier, state and nonce for the way back", async () => {
		install("https://ssh.example/some/tab?x=1");
		const auth = await load();
		await auth.startAuth();
		await auth.signIn();
		expect(auth.authStore.get().status).toBe("leaving");
		const sent = new URL(browser.assigned[0]);
		expect(sent.origin + sent.pathname).toBe("https://login.example/authorize");
		expect(sent.searchParams.get("redirect_uri")).toBe("https://ssh.example/");
		expect(sent.searchParams.get("code_challenge_method")).toBe("S256");
		const pending = JSON.parse(browser.stored.get("shellsetu.signin.pending") ?? "{}") as Record<string, string>;
		expect(Object.keys(pending).sort()).toEqual(["nonce", "redirectUri", "returnTo", "state", "verifier"]);
		expect(pending.returnTo).toBe("/some/tab?x=1");
		expect(pending.state).toBe(sent.searchParams.get("state"));
		expect(browser.assigned[0]).not.toContain(pending.verifier);
	});

	it("redeems the code on the way back, cleans the address, and holds the token in memory only", async () => {
		const { auth, sent } = await signedIn();
		expect(auth.authStore.get()).toMatchObject({ status: "signed_in", user: "ada@example.test", name: "Ada", notice: "" });
		expect(browser.tokenRequests).toHaveLength(1);
		expect(browser.tokenRequests[0]).toMatchObject({ grant_type: "authorization_code", code: "the-code", client_id: "page", redirect_uri: "https://ssh.example/" });
		expect(browser.tokenRequests[0].code_verifier).toMatch(/^[A-Za-z0-9_-]{64}$/);
		expect(sent.searchParams.get("code_challenge")).toHaveLength(43);
		expect(browser.replaced).toEqual(["/"]);
		const bearer = await auth.bearerToken();
		expect(bearer).toMatch(/^eyJ/);
		expect([...browser.stored.values()].join(" ")).not.toContain("eyJ");
		expect([...browser.stored.keys()]).toEqual(["shellsetu.signin.resume"]);
	});

	it("refuses an answer for another request", async () => {
		install("https://ssh.example/");
		let auth = await load();
		await auth.startAuth();
		await auth.signIn();
		browser.href = "https://ssh.example/?code=the-code&state=not-ours";
		auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get().status).toBe("signed_out");
		expect(auth.authStore.get().notice).toMatch(/did not match/);
		expect(browser.tokenRequests).toHaveLength(0);
	});

	it("says what the issuer refused with", async () => {
		install("https://ssh.example/");
		let auth = await load();
		await auth.startAuth();
		await auth.signIn();
		const state = new URL(browser.assigned[0]).searchParams.get("state");
		browser.href = `https://ssh.example/?error=access_denied&error_description=AADSTS50105%3A+not+assigned&state=${state}`;
		auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get()).toMatchObject({ status: "signed_out", notice: "AADSTS50105: not assigned" });
	});

	it("ignores a code nobody in this tab asked for", async () => {
		install("https://ssh.example/?code=planted&state=planted");
		const auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get().status).toBe("signed_out");
		expect(browser.tokenRequests).toHaveLength(0);
	});

	it("goes back through the issuer by itself after a reload of a signed-in tab, once", async () => {
		await signedIn();
		browser.href = "https://ssh.example/";
		browser.assigned.length = 0;
		const auth = await load();
		await auth.startAuth();
		expect(auth.authStore.get().status).toBe("leaving");
		expect(browser.assigned).toHaveLength(1);
		expect(browser.stored.has("shellsetu.signin.resume")).toBe(false);
	});
});

describe("bearerToken", () => {
	it("renews with the refresh token when the token is about to expire, once for concurrent callers", async () => {
		const { auth } = await signedIn(30);
		const renewed = jwt({ preferred_username: "ada@example.test", exp: Date.now() / 1000 + 3600 });
		browser.tokenAnswer = () => ({ status: 200, body: { id_token: renewed, refresh_token: "r2" } });
		const [first, second] = await Promise.all([auth.bearerToken(), auth.bearerToken()]);
		expect(first).toBe(renewed);
		expect(second).toBe(renewed);
		expect(browser.tokenRequests.slice(1)).toEqual([{ client_id: "page", grant_type: "refresh_token", refresh_token: "r1", scope: "openid profile offline_access" }]);
		expect(await auth.bearerToken()).toBe(renewed);
		expect(browser.tokenRequests).toHaveLength(2);
		expect(auth.authStore.get().status).toBe("signed_in");
	});

	it("shows the person signed out when the sign-in cannot be renewed", async () => {
		const { auth } = await signedIn(30);
		browser.tokenAnswer = () => ({ status: 400, body: { error: "invalid_grant", error_description: "The refresh token has expired." } });
		await expect(auth.bearerToken()).rejects.toThrow("The refresh token has expired.");
		expect(auth.authStore.get()).toMatchObject({ status: "signed_out", user: "" });
		expect(auth.authStore.get().notice).toMatch(/expired/);
		await expect(auth.bearerToken()).rejects.toThrow("Sign in to continue.");
	});

	it("stays signed in when the issuer cannot be asked: the token still good is used, and the renewal tried again", async () => {
		const { auth } = await signedIn(30);
		const current = await (async () => {
			browser.tokenAnswer = () => ({ status: 503, body: {} });
			return auth.bearerToken();
		})();
		expect(current).toMatch(/^eyJ/);
		expect(auth.authStore.get().status).toBe("signed_in");
		vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
		expect(await auth.bearerToken()).toBe(current);
		expect(auth.authStore.get()).toMatchObject({ status: "signed_in", user: "ada@example.test", notice: "" });
		// Past the token's own expiry there is nothing to hand out, but the sign-in is not thrown away either.
		await expect(auth.bearerToken(Date.now() + 60_000)).rejects.toThrow("The sign-in service could not be reached.");
		expect(auth.authStore.get().status).toBe("signed_in");
		expect(browser.stored.get("shellsetu.signin.resume")).toBe("1");
	});

	it("is signed out by the relay's 401", async () => {
		const { auth } = await signedIn();
		auth.expired();
		expect(auth.authStore.get().status).toBe("signed_out");
		expect(auth.canUseRelay()).toBe(false);
	});
});

describe("signOut", () => {
	it("forgets the sign-in and ends the issuer's session", async () => {
		const { auth } = await signedIn();
		browser.assigned.length = 0;
		auth.signOut();
		expect(auth.authStore.get()).toMatchObject({ status: "signed_out", user: "", notice: "" });
		expect(browser.stored.size).toBe(0);
		const sent = new URL(browser.assigned[0]);
		expect(sent.origin + sent.pathname).toBe("https://login.example/logout");
		expect(sent.searchParams.get("post_logout_redirect_uri")).toBe("https://ssh.example/");
		expect(browser.assigned[0]).not.toContain("eyJ");
		await expect(auth.bearerToken()).rejects.toThrow();
	});
});
