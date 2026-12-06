// Where the certificate comes from when it is not the relay with a reachable Vault (that path is signedin.cjs):
//   vaultfallback  a relay that cannot reach Vault (scripts/e2e/server -signed-in ... -relay-vault-unreachable): the
//                  page is told so and signs with Vault from the browser, as before the relay signed.
//   stepca         a relay that signs with a fake step-ca (-step-ca): no Vault at all, a browser cannot call step-ca,
//                  and each signing needs an ID token step-ca has not seen, which the page gets by a silent renewal.
//   localca        a relay that signs with the SSH servers' CA key itself (-local-ca, CERT_ISSUER=local, principal
//                  root only): no Vault, the CA's public key at /api/v1/certificates/ca, and another user refused.
// Nothing here contacts a real issuer, Vault, step-ca or access service.
"use strict";

const crypto = require("node:crypto");
const { App, assert, until } = require("./lib.cjs");

/** An authorized_keys line's SHA-256 fingerprint, as ssh-keygen -l and the relay's log write it. */
function fingerprint(line) {
	const blob = Buffer.from(line.trim().split(/\s+/)[1], "base64");
	return "SHA256:" + crypto.createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
}

async function control(base, route, method = "GET") {
	const response = await fetch(base + route, { method });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.status === 204 ? null : response.json();
}

/** A page on base that records every request: its address, its body, and its Authorization header. */
async function openOn(env, base) {
	const app = await App.open(env.browser, base, { url: null });
	app.requests = [];
	app.page.on("request", request => {
		app.requests.push({ method: request.method(), url: request.url(), body: request.postData() ?? "", authorization: request.headers().authorization ?? "" });
	});
	await app.page.goto(`${base}/?debug=1`);
	return app;
}

/** The requests for a certificate the page made to its relay. */
function certificateRequests(app) {
	return app.requests.filter(request => request.method === "POST" && new URL(request.url).pathname === "/api/v1/certificates");
}

async function signIn(app) {
	await app.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
	await app.page.locator(".account-text").waitFor({ timeout: 15000 });
}

async function certificateCard(app) {
	await app.page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });
	return app.page.locator(".identity").innerText();
}

/** The key shown on the identity card (the start of its fingerprint). */
async function shownKey(app) {
	return (await certificateCard(app)).match(/ED25519 · (\S+)/)?.[1];
}

/** No request carried a private key: neither the PEM armour nor OpenSSH's key format ("openssh-key-v1" in base64). */
function expectNoPrivateKey(app) {
	const leaked = app.requests.filter(request => /PRIVATE KEY|b3BlbnNzaC1rZXktdjE/.test(`${request.url}\n${request.body}`));
	assert(leaked.length === 0, `a private key was sent to ${leaked[0]?.url}`);
	assert(certificateRequests(app).every(request => /^\{"publicKey":"ssh-ed25519 AAAA[A-Za-z0-9+/=]+"\}$/.test(request.body)), "a certificate request carried more than a public key");
	return `${app.requests.length} requests`;
}

/** A shell on dev through the relay, and the session the access service recorded for it. */
async function shellOnDev(app, access, count) {
	await app.connect("dev");
	await app.waitTerminal(/devsshd\$ $/);
	return until("the access service to record the session", async () => {
		const sessions = await control(access, "/_admin/sessions");
		return sessions.length === count && sessions.at(-1);
	});
}

module.exports = {
	async localca(env, check) {
		const { local } = env;
		const app = await openOn(env, local.base);
		const { page } = app;

		await check("with the relay's own CA the page is told the relay signs, of no Vault, and the CA public key is served", async () => {
			const settings = await (await fetch(`${local.base}/api/v1/config`)).json();
			assert(JSON.stringify(settings.certificates) === '{"issuer":"local","signing":"relay"}', `certificates: ${JSON.stringify(settings.certificates)}`);
			const response = await fetch(`${local.base}/api/v1/certificates/ca`);
			const line = await response.text();
			assert(response.ok && /^text\/plain/.test(response.headers.get("content-type") || "") && !/PRIVATE/.test(line), `CA key: ${response.status} ${line}`);
			assert(fingerprint(line) === local.fingerprint, `fingerprint ${fingerprint(line)}, the relay says ${local.fingerprint}`);
			const csp = (await fetch(`${local.base}/`)).headers.get("content-security-policy") || "";
			assert(csp.includes(`connect-src 'self' ${local.issuer};`), `policy: ${csp}`);
		});

		await check("a certificate from the relay's CA arrives after sign-in, for root only, naming the person", async () => {
			await signIn(app);
			const card = await certificateCard(app);
			assert(/shellsetu user=ada@example\.test/.test(card) && /root/.test(card) && !/deploy/.test(card), `identity card: ${card}`);
			assert(certificateRequests(app).length === 1, `${certificateRequests(app).length} certificate requests`);
		});

		await check("a shell on dev with it, a command runs, and the session is recorded as a certificate the relay issued", async () => {
			const session = await shellOnDev(app, local.access, 1);
			assert(/^\d+$/.test(session.certificateSerial) && session.certificateSerial !== "0" && session.certificateVerified === true, `recorded ${JSON.stringify(session)}`);
			await app.run("echo local-$((2*3))");
			await app.waitTerminal(/^local-6$/m);
		});

		await check("the page never talked to anything but the relay and the issuer, and no private key is in any request", async () => {
			const elsewhere = app.requests.filter(request => !request.url.startsWith(local.base) && !request.url.startsWith(local.base.replace("http", "ws")) && !request.url.startsWith(local.issuer) && !request.url.startsWith("data:"));
			assert(elsewhere.length === 0, `the page asked ${elsewhere[0]?.url}`);
			return expectNoPrivateKey(app);
		});

		await check("no console errors and no policy violations with the relay's own CA", () => app.expectClean());

		await check("the same certificate does not log in as another user (deploy): the server refuses it", async () => {
			await app.host("dev").locator(".host-more").click();
			const menu = page.locator("dialog.connect-as");
			await menu.waitFor();
			await menu.locator("#connect-as-user").fill("deploy");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Sign-in refused" }).waitFor({ timeout: 20000 });
			assert((await card.innerText()).includes("does not allow this user"), `card: ${await card.innerText()}`);
			const sessions = await control(local.access, "/_admin/sessions");
			assert(sessions.length <= 2 && !sessions.some(session => /deploy/.test(JSON.stringify(session.user ?? ""))), `sessions: ${JSON.stringify(sessions)}`);
		});
		await app.close();
	},

	async vaultfallback(env, check) {
		const { fallback } = env;
		const app = await openOn(env, fallback.base);

		await check("a relay that cannot reach Vault tells the page to sign by itself", async () => {
			const settings = await (await fetch(`${fallback.base}/api/v1/config`)).json();
			assert(settings.certificates?.issuer === "vault" && settings.certificates?.signing === "browser" && settings.certificates?.vaultAddr === fallback.vault, `certificates: ${JSON.stringify(settings.certificates)}`);
		});

		await check("the page signs with Vault from the browser, as before, and the relay is not asked", async () => {
			await signIn(app);
			const card = await certificateCard(app);
			assert(/vault-jwt-ada@example\.test/.test(card), `identity card: ${card}`);
			const counts = await control(fallback.vault, "/_admin/counts");
			assert(counts.browserLogins === 1 && counts.relayLogins === 0 && counts.signed === 1, `Vault saw ${JSON.stringify(counts)}`);
			assert(certificateRequests(app).length === 0, "the page asked the relay for a certificate");
		});

		await check("and still connects; the access service is told the certificate, not that the relay vouches for it", async () => {
			const session = await shellOnDev(app, fallback.access, 1);
			const [certificate] = await control(fallback.vault, "/_admin/certificates");
			assert(session.certificateSerial === certificate.serial && session.certificateFingerprint === certificate.fingerprint, `recorded ${JSON.stringify(session)}`);
			assert(!("certificateVerified" in session), `recorded ${JSON.stringify(session)}`);
		});

		await check("no private key in any request with the browser signing", () => expectNoPrivateKey(app));
		await check("no console errors and no policy violations when the page signs by itself", () => app.expectClean());
		await app.close();
	},

	async stepca(env, check) {
		const { step } = env;
		const app = await openOn(env, step.base);
		const { page } = app;

		await check("with step-ca the page is told the relay signs, and of no Vault; the policy names neither", async () => {
			const settings = await (await fetch(`${step.base}/api/v1/config`)).json();
			assert(JSON.stringify(settings.certificates) === '{"issuer":"step-ca","signing":"relay"}', `certificates: ${JSON.stringify(settings.certificates)}`);
			const csp = (await fetch(`${step.base}/`)).headers.get("content-security-policy") || "";
			assert(csp.includes(`connect-src 'self' ${step.issuer};`), `policy: ${csp}`);
		});

		await check("a certificate from step-ca arrives through the relay, for the token of the sign-in", async () => {
			await signIn(app);
			const card = await certificateCard(app);
			assert(/ada@example\.test/.test(card) && !/vault-jwt/.test(card) && /root/.test(card) && /Expires in (59m|58m|1h 00m)/.test(card), `identity card: ${card}`);
			const counts = await control(step.stepca, "/_admin/counts");
			assert(counts.signed === 1 && counts.reused === 0, `step-ca saw ${JSON.stringify(counts)}`);
			assert(certificateRequests(app).length === 1, `${certificateRequests(app).length} certificate requests`);
		});

		await check("a shell on dev with it, recorded as a certificate the relay issued to this person", async () => {
			const session = await shellOnDev(app, step.access, 1);
			const [certificate] = await control(step.stepca, "/_admin/certificates");
			assert(session.certificateSerial === certificate.serial && session.certificateFingerprint === certificate.fingerprint && session.certificateVerified === true, `recorded ${JSON.stringify(session)}, signed ${JSON.stringify(certificate)}`);
		});

		await check("renewals present a new ID token each time (step-ca takes each once), and the shell stays", async () => {
			const first = await shownKey(app);
			await control(step.stepca, "/_admin/ttl?seconds=45", "POST");
			await page.getByRole("button", { name: "Renew certificate now" }).click();
			await app.toast(/Certificate renewed/);
			const renewed = await until("the card to show a new key", async () => {
				const key = await shownKey(app);
				return key !== first && key;
			});
			await control(step.stepca, "/_admin/ttl?seconds=3600", "POST");
			// 45 seconds valid: renewed by itself 30 seconds after it arrived.
			await until("step-ca to sign again without anyone asking", async () => (await control(step.stepca, "/_admin/counts")).signed >= 3, 50000, 250);
			await until("the card to show the key of the automatic renewal", async () => {
				const key = await shownKey(app);
				return key !== renewed && key;
			});
			const counts = await control(step.stepca, "/_admin/counts");
			assert(counts.reused === 0, `step-ca refused a reused token: ${JSON.stringify(counts)}`);
			const tokens = certificateRequests(app).map(request => request.authorization);
			assert(tokens.length === 3 && new Set(tokens).size === 3 && tokens.every(token => /^Bearer eyJ/.test(token)), `tokens presented: ${tokens.length}, distinct ${new Set(tokens).size}`);
			assert((await app.pill()) === "Connected", "the open shell did not survive the renewals");
			await app.run("echo step-$((3*3))");
			await app.waitTerminal(/^step-9$/m);
			return `keys ${first} → ${renewed} → renewed again`;
		});

		await check("a session after the renewals logs in with the newest certificate, still verified", async () => {
			await page.locator(".host", { hasText: "dev" }).locator(".host-main").click({ modifiers: ["Control"] });
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			const sessions = await until("the access service to record the second session", async () => {
				const all = await control(step.access, "/_admin/sessions");
				return all.length === 2 && all;
			});
			const newest = (await control(step.stepca, "/_admin/certificates")).at(-1);
			assert(sessions[1].certificateSerial === newest.serial && sessions[1].certificateVerified === true, `recorded ${JSON.stringify(sessions[1])}, newest ${JSON.stringify(newest)}`);
		});

		await check("the page never talked to step-ca, and no private key is in any request", async () => {
			const elsewhere = app.requests.filter(request => !request.url.startsWith(step.base) && !request.url.startsWith(step.base.replace("http", "ws")) && !request.url.startsWith(step.issuer) && !request.url.startsWith("data:"));
			assert(elsewhere.length === 0, `the page asked ${elsewhere[0]?.url}`);
			return expectNoPrivateKey(app);
		});

		await check("no console errors and no policy violations with step-ca", () => app.expectClean());
		await app.close();
	},
};
