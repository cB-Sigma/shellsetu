// The GCP keychain (KEYCHAIN_DRIVER=gcp; docs/KEYCHAIN.md, "GCP Secret Manager"), in a real Chromium under the
// relay's real Content-Security-Policy, against a fake Google on loopback (internal/devauth, GCP): STS exchanges the
// fake issuer's ID tokens through the workforce pool's provider, Secret Manager checks every request's access token
// and quota project and lets a person reach only the secret the administrator granted them,
// `shellsetu-kc-<hex SHA-256 of sub>` (/_admin/provision stands in for scripts/gcpkeychain). Its `latest` can be made
// to lag, as Google's is eventually consistent, and a save can be held until another device's lands. The relay
// (scripts/e2e/server -keychain-gcp) tells the page the fake's address as the keychain's test endpoint, which only a
// loopback relay and a loopback page honour. A second person signs in from a second browser context, named by the
// fake issuer's "devauth_user" cookie. Nothing here contacts Google.
"use strict";

const crypto = require("node:crypto");
const { App, KEYCHAIN_BUTTON, assert, until } = require("./lib.cjs");

const PROJECT = "shellsetu-e2e";
const ADA = "sub-ada@example.test";
const GRACE = "sub-grace@example.test";
const LIMIT = 64 * 1024;
const secretId = sub => `shellsetu-kc-${crypto.createHash("sha256").update(sub).digest("hex")}`;
const secretPath = sub => `/secretmanager/v1/projects/${PROJECT}/secrets/${secretId(sub)}`;
const SAVED = /Identity saved in your keychain/;

/** A call to the fake Google's control endpoints. */
async function control(base, route, { method = "GET", body } = {}) {
	const response = await fetch(base + route, { method, body });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.status === 204 ? null : response.json();
}

async function signIn(app) {
	await app.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
	await app.page.locator(".account-text").waitFor({ timeout: 15000 });
}

async function signOut(app) {
	await app.page.getByRole("button", { name: "Sign out" }).click();
	await app.page.locator("dialog", { hasText: "Sign out?" }).getByRole("button", { name: "Sign out" }).click();
	await app.page.locator(".empty h2", { hasText: "Sign in to continue" }).waitFor({ timeout: 15000 });
}

async function openKeychain(app) {
	await app.page.getByRole("button", { name: KEYCHAIN_BUTTON }).waitFor({ timeout: 20000 });
	await app.page.getByRole("button", { name: KEYCHAIN_BUTTON }).click();
	const panel = app.page.locator("dialog.keychain");
	await panel.waitFor();
	await until("the keychain to be read", async () => (await panel.locator(".checking").count()) === 0);
	return panel;
}

async function closeKeychain(app) {
	await app.page.getByRole("button", { name: "Close keychain" }).click();
	await app.page.locator("dialog.keychain").waitFor({ state: "detached" });
}

function rows(panel, kind) {
	return panel.locator(`.keychain-row[data-kind=${kind}]`).evaluateAll(items => items.map(item => item.innerText.replace(/\s+/g, " ").trim()));
}

/** Waits until the panel lists exactly `count` identities, and returns them. */
function listed(panel, count) {
	return until(`${count} identities to be listed`, async () => {
		const identities = await rows(panel, "identity");
		return identities.length === count && identities;
	});
}

/** Fills the panel's "New identity" form with a password and submits it. */
async function newIdentity(panel, label, password) {
	await panel.getByRole("button", { name: "New identity" }).click();
	await panel.getByLabel("Label", { exact: true }).fill(label);
	await panel.getByLabel("User name on the server").fill("root");
	await panel.getByLabel("Password", { exact: true }).fill(password);
	await panel.getByRole("button", { name: "Save identity" }).click();
}

/**
 * A page that records every request it sends (method, address, its bearer token, body) and the access token of every
 * STS answer it receives, by the order they came in.
 */
function recorded(app) {
	const sent = [];
	const tokens = [];
	app.page.on("request", request => {
		const bearer = /^Bearer (\S+)$/.exec(request.headers().authorization ?? "")?.[1] ?? "";
		sent.push({ line: `${request.method()} ${request.url()}`, bearer, body: request.postData() ?? "" });
	});
	app.page.on("response", async response => {
		if (response.url().endsWith("/sts/v1/token") && response.ok()) tokens.push((await response.json()).access_token);
	});
	return { sent, tokens };
}

/** Everything the page keeps or shows that could hold a secret, and the names of its IndexedDB databases. */
function kept(page) {
	return page.evaluate(async () => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href, document.cookie, [...document.querySelectorAll("input, textarea")].map(field => field.value), document.body.innerText, (await indexedDB.databases()).map(database => database.name)]));
}

/**
 * A keychain document (drivers/cloud/document.ts) of password identities that is just under `bytes` long, saved "on
 * another device" after this browser's saves (a higher seq). IDs are 20 lowercase letters and digits, as the page's.
 */
function largeKeychain(bytes) {
	const document = { v: 1, seq: 1000, index: { v: 1, keys: [], identities: [] }, keys: {}, identities: {} };
	const size = () => Buffer.byteLength(JSON.stringify(document));
	const add = (n, length) => {
		const id = `filler${String(n).padStart(14, "0")}`;
		document.index.identities.push({ id, label: `Filler ${n}`, user: "root", kind: "password" });
		document.identities[id] = { v: 1, password: "p".repeat(length) };
	};
	let n = 0;
	while (size() + 1200 < bytes) add(n++, 1000);
	if (bytes - size() > 300) add(n++, bytes - size() - 200);
	return JSON.stringify(document);
}

/** Calls Secret Manager the way the page does, with an access token an STS answer held. */
async function callAs(gcp, accessToken, method, route, body) {
	const headers = { Authorization: `Bearer ${accessToken}`, "x-goog-user-project": PROJECT };
	if (body) headers["Content-Type"] = "application/json";
	const response = await fetch(gcp + route, { method, headers, body });
	return { status: response.status, body: await response.json() };
}

const addBody = text => JSON.stringify({ payload: { data: Buffer.from(text).toString("base64") } });

module.exports = {
	async gcpkeychain(env, check) {
		const { base, issuer, vault, gcp, password } = env.gcpKeychain;
		const counts = () => control(gcp, "/_admin/counts");
		const secrets = () => control(gcp, "/_admin/secrets");
		const secretOf = async sub => (await secrets()).find(secret => secret.id === secretId(sub));
		await control(gcp, `/_admin/provision?sub=${encodeURIComponent(ADA)}`, { method: "PUT" });
		const ada = await App.open(env.browser, base, { url: null });
		const adaSeen = recorded(ada);
		ada.response = await ada.page.goto(`${base}/?debug=1`);
		/** Every read ends by asking for the version after the newest, which Google answers 404; nothing else may be logged. */
		const clean = app => app.expectClean([/status of 404/]);

		await check("gcp: after sign-in the GCP keychain is there, empty, with no passphrase, beside a Vault that keeps none", async () => {
			const policy = ada.response.headers()["content-security-policy"];
			assert(policy.includes(`connect-src 'self' ${issuer} ${vault} ${gcp};`) && !policy.includes("googleapis"), `policy: ${policy}`);
			await signIn(ada);
			const panel = await openKeychain(ada);
			const text = await panel.innerText();
			assert(/No identities yet/.test(text) && /Google Cloud/.test(text) && !/vault/i.test(text), `panel: ${text}`);
			assert((await panel.locator("input[type=password]").count()) === 0, "a passphrase is asked for");
			await ada.shot("22-gcp-keychain-empty");
			const seen = await counts();
			assert(seen.exchange === 1 && !seen.denied && Object.keys(seen).every(what => !what.startsWith("sts:") && (!what.startsWith("error:") || what === "error:NOT_FOUND")), `the fake saw ${JSON.stringify(seen)}`);
			assert(!adaSeen.sent.some(entry => entry.line.includes(`${vault}/v1/secret`) || entry.line.includes("googleapis")), "another keychain was asked");
			// The ID token went in the STS form's body with no Authorization header, never in an address.
			const sts = adaSeen.sent.filter(entry => entry.line === `POST ${gcp}/sts/v1/token`);
			assert(sts.length === 1 && /subject_token=ey/.test(sts[0].body) && !sts[0].bearer, `STS requests: ${JSON.stringify(sts.map(entry => entry.line))}`);
			assert(!adaSeen.sent.some(entry => /[?&](subject_token|access_token)=/.test(entry.line)), "a token in an address");
			assert(!JSON.parse(await kept(ada.page)).at(-1).some(name => /keychain/.test(name)), "a browser keychain was made");
			await closeKeychain(ada);
			await clean(ada);
			return JSON.stringify(seen);
		});

		await check("gcp: an identity saved in the panel goes to the person's own secret only, as a new version, and nowhere in the browser", async () => {
			const panel = await openKeychain(ada);
			await newIdentity(panel, "PW servers", password);
			await ada.toast(SAVED);
			assert(/PW servers root · Password/.test((await listed(panel, 1))[0]), "not listed");
			const stored = await secrets();
			assert(stored.length === 1 && stored[0].id === secretId(ADA) && stored[0].versions === 2 && stored[0].members.join() === ADA, `the fake holds ${JSON.stringify(stored)}`);
			// The password goes base64-encoded in the payload of addVersion and in no other request's body or address.
			const bodies = adaSeen.sent.filter(entry => entry.body && entry.line.startsWith(`POST ${gcp}/`) && !entry.line.endsWith(":addVersion"));
			assert(bodies.every(entry => entry.line === `POST ${gcp}/sts/v1/token` && !entry.body.includes(password)), `bodies sent to: ${bodies.map(entry => entry.line)}`);
			assert(!adaSeen.sent.some(entry => entry.line.includes(password)), "the password in an address");
			const adds = adaSeen.sent.filter(entry => entry.line.endsWith(":addVersion"));
			assert(adds.length === 1 && adds[0].line === `POST ${gcp}${secretPath(ADA)}:addVersion` && adds[0].bearer === adaSeen.tokens[0], `adds: ${adds.map(entry => entry.line)}`);
			assert(!(await kept(ada.page)).includes(password), "the password is kept in the page");
			await closeKeychain(ada);
			await clean(ada);
		});

		await check("gcp: while `latest` still answers an older version, a second browser reads the newest by number and logs in to pw with it", async () => {
			await control(gcp, "/_admin/lag?versions=1", { method: "POST" });
			const again = await App.open(env.browser, base);
			try {
				const seen = recorded(again);
				await signIn(again);
				const panel = await openKeychain(again);
				assert(/PW servers root · Password/.test((await listed(panel, 1))[0]), "the newest version was not read");
				const reads = seen.sent.filter(entry => entry.line.endsWith(":access")).map(entry => entry.line.replace(`GET ${gcp}${secretPath(ADA)}/versions/`, ""));
				// Each read: `latest` (answering version 1), then by number past it to the newest, 2, and 3, which is not there.
				assert(reads.length > 0 && reads.join().replaceAll("latest:access,2:access,3:access", "").replaceAll(",", "") === "", `reads: ${reads}`);
				await closeKeychain(again);
				await again.host("pw").locator(".host-more").click();
				const menu = again.page.locator("dialog.connect-as");
				await menu.waitFor();
				await menu.getByRole("button", { name: "Connect with the identity “PW servers” (root, password)" }).click();
				assert(await again.answerHostKey(), "the host key was not asked about");
				await again.waitConnected();
				await again.waitTerminal(/devsshd\$ $/);
				// The page asks for the version after the newest and is told 404: the end of the walk.
				await clean(again);
				return `reads: ${reads.join(" ")}`;
			} finally {
				await control(gcp, "/_admin/lag?versions=0", { method: "POST" });
				await again.close();
			}
		});

		await check("gcp: two devices of the person saving at once: the later save is applied again on top of the other, and both are kept", async () => {
			const laptop = await App.open(env.browser, base);
			const desktop = await App.open(env.browser, base);
			try {
				await signIn(laptop);
				await signIn(desktop);
				const laptopPanel = await openKeychain(laptop);
				const desktopPanel = await openKeychain(desktop);
				const before = (await secretOf(ADA)).versions;
				// The laptop's addVersion waits until the desktop's has been added, so that the number it expected is taken.
				await control(gcp, `/_admin/hold?sub=${encodeURIComponent(ADA)}`, { method: "POST" });
				await newIdentity(laptopPanel, "Laptop servers", "laptop password");
				await until("the laptop's save to be held", async () => (await counts()).held === 1);
				await newIdentity(desktopPanel, "Desktop servers", "desktop password");
				await desktop.toast(SAVED);
				await laptop.toast(SAVED);
				const after = await secretOf(ADA);
				// The desktop's, the laptop's (on the version before the desktop's), and the laptop's again on top.
				assert(after.versions === before + 3, `versions: ${before} then ${after.versions}`);
				await closeKeychain(laptop);
				const panel = await openKeychain(laptop);
				const identities = await listed(panel, 3);
				assert(["PW servers", "Laptop servers", "Desktop servers"].every(label => identities.some(row => row.startsWith(label))), `listed: ${identities}`);
				assert(!/replaced|another device/i.test(await laptop.page.locator("body").innerText()), "the laptop was told its save was replaced");
				await clean(laptop);
				await clean(desktop);
				return `versions ${before} → ${after.versions}`;
			} finally {
				await laptop.close();
				await desktop.close();
			}
		});

		await check("gcp: a newest version an administrator disabled is never saved over: the page says so and adds nothing", async () => {
			const panel = await openKeychain(ada);
			const before = await secretOf(ADA);
			const mark = adaSeen.sent.length;
			await control(gcp, `/_admin/disable?sub=${encodeURIComponent(ADA)}`, { method: "POST" });
			try {
				await newIdentity(panel, "Not saved", "not saved");
				const error = panel.locator(".field-error[role=alert]");
				await error.waitFor({ timeout: 10000 });
				const text = await error.innerText();
				assert(/disabled or destroyed/.test(text), `the form says: ${text}`);
				const writes = adaSeen.sent.slice(mark).filter(entry => entry.line.endsWith(":addVersion"));
				assert(writes.length === 0 && (await secretOf(ADA)).versions === before.versions, `${writes.length} writes were sent`);
				await panel.getByRole("button", { name: "Cancel" }).click();
				await closeKeychain(ada);
				// Google answers the disabled version 400 FAILED_PRECONDITION, which the browser logs.
				await ada.expectClean([/status of 40[04]/]);
				return text;
			} finally {
				await control(gcp, `/_admin/disable?sub=${encodeURIComponent(ADA)}&enabled=1`, { method: "POST" });
			}
		});

		await check("gcp: a person the administrator has not set up is offered no keychain; once set up, their keychain is empty and their token cannot reach the first person's secret", async () => {
			const grace = await App.open(env.browser, base, { url: null });
			try {
				await grace.context.addCookies([{ name: "devauth_user", value: "grace@example.test", url: issuer }]);
				const graceSeen = recorded(grace);
				await grace.page.goto(`${base}/?debug=1`);
				await signIn(grace);
				assert(/grace@example\.test/.test(await grace.page.locator(".account-text").innerText()), "the second person is not signed in");
				// Her secret is not there, and she is granted nothing: Google answers 403, and the page offers no keychain.
				await until("the second person's keychain to be refused", async () => (await counts()).denied >= 1 && graceSeen.sent.some(entry => entry.line.includes(secretId(GRACE))));
				await grace.page.waitForTimeout(1000);
				assert((await grace.page.getByRole("button", { name: KEYCHAIN_BUTTON }).count()) === 0, "a keychain is offered to a person not set up");
				assert(!(await grace.page.locator("body").innerText()).includes("PW servers"), "the first person's identity is shown");
				await control(gcp, `/_admin/provision?sub=${encodeURIComponent(GRACE)}`, { method: "PUT" });
				await grace.page.reload();
				const panel = await openKeychain(grace);
				const text = await panel.innerText();
				assert(/No identities yet/.test(text) && !text.includes("PW servers"), `the second person's panel: ${text}`);
				const token = await until("the second person's access token", async () => graceSeen.tokens.at(-1));
				const before = await counts();
				const attempts = [
					["read", await callAs(gcp, token, "GET", `${secretPath(ADA)}/versions/latest:access`)],
					["read by number", await callAs(gcp, token, "GET", `${secretPath(ADA)}/versions/1:access`)],
					["write", await callAs(gcp, token, "POST", `${secretPath(ADA)}:addVersion`, addBody("{}"))],
					["list", await callAs(gcp, token, "GET", `/secretmanager/v1/projects/${PROJECT}/secrets`)],
				];
				for (const [what, answer] of attempts) {
					assert(answer.status === 403 && answer.body.error?.status === "PERMISSION_DENIED", `${what} of the first person's secret: ${JSON.stringify(answer)}`);
				}
				const after = await counts();
				assert(after.denied === (before.denied ?? 0) + 4, `the fake saw ${JSON.stringify(after)}`);
				await newIdentity(panel, "Grace's servers", "grace's own password");
				await grace.toast(SAVED);
				const [adaSecret, graceSecret] = [await secretOf(ADA), await secretOf(GRACE)];
				assert(graceSecret.versions === 2 && graceSecret.members.join() === GRACE && adaSecret.members.join() === ADA, `the fake holds ${JSON.stringify(await secrets())}`);
				// No request of hers named the first person's secret.
				assert(!graceSeen.sent.some(entry => entry.line.includes(secretId(ADA))), "the second person's page asked for the first person's secret");
				await closeKeychain(grace);
				// Her page was told 403 while unprovisioned, and the relay's host list answers her 403 (the fake access
				// service knows only the first person).
				await grace.expectClean([/status of 40[34]/]);
				return "read, read by number, write and list of the first person's secret: 403 PERMISSION_DENIED";
			} finally {
				await grace.close();
			}
		});

		await check("gcp: a save that would make the secret larger than 64 KiB is refused in the page, and nothing is sent", async () => {
			// Another device of hers saved a large keychain.
			const seed = largeKeychain(LIMIT - 300);
			const added = await callAs(gcp, adaSeen.tokens.at(-1), "POST", `${secretPath(ADA)}:addVersion`, addBody(seed));
			assert(added.status === 200, `seeding: ${JSON.stringify(added)}`);
			const panel = await openKeychain(ada);
			const filler = await until("the large keychain to be read", async () => {
				const identities = await rows(panel, "identity");
				return identities.length > 50 && identities.length;
			});
			const before = await secretOf(ADA);
			const mark = adaSeen.sent.length;
			await newIdentity(panel, "One too many", "q".repeat(1000));
			const error = panel.locator(".field-error[role=alert]");
			await error.waitFor({ timeout: 10000 });
			const text = await error.innerText();
			assert(/This does not fit: Google Cloud Secret Manager keeps at most 64 KiB/.test(text) && /it would be 6[5-9] KiB/.test(text), `the form says: ${text}`);
			await ada.shot("22-gcp-keychain-too-large");
			const writes = adaSeen.sent.slice(mark).filter(entry => entry.line.endsWith(":addVersion"));
			assert(writes.length === 0, `${writes.length} writes were sent`);
			const after = await secretOf(ADA);
			assert(after.versions === before.versions && after.bytes === Buffer.byteLength(seed), `the secret changed: ${JSON.stringify(after)}`);
			await panel.getByRole("button", { name: "Cancel" }).click();
			await closeKeychain(ada);
			await clean(ada);
			return `${filler} identities, ${after.bytes} bytes; ${text.match(/would be (\d+ KiB)/)[1]} refused`;
		});

		await check("gcp: another person signing in on the same page gets their own keychain, with a new token, and the first person's is never asked for again", async () => {
			await signOut(ada);
			assert((await ada.page.getByRole("button", { name: KEYCHAIN_BUTTON }).count()) === 0, "the keychain outlived the sign-in");
			const mark = adaSeen.sent.length;
			const known = new Set(adaSeen.tokens);
			await ada.context.addCookies([{ name: "devauth_user", value: "grace@example.test", url: issuer }]);
			await signIn(ada);
			assert(/grace@example\.test/.test(await ada.page.locator(".account-text").innerText()), "the second person is not signed in");
			const panel = await openKeychain(ada);
			const identities = await listed(panel, 1);
			assert(identities[0].startsWith("Grace's servers"), `listed: ${identities}`);
			await closeKeychain(ada);
			const after = adaSeen.sent.slice(mark).filter(entry => entry.line.includes("/secretmanager/"));
			assert(after.length > 0 && after.every(entry => entry.line.includes(secretId(GRACE)) && !known.has(entry.bearer)), `after the swap: ${after.map(entry => entry.line)}`);
			await ada.expectClean([/status of 40[34]/]);
			return `${after.length} Secret Manager request(s) after the swap, all to the second person's secret with a new token`;
		});

		await ada.close();
	},
};
