// The AWS keychain (KEYCHAIN_DRIVER=aws; docs/KEYCHAIN.md, "AWS Secrets Manager"), in a real Chromium under the
// relay's real Content-Security-Policy, against a fake AWS on loopback (internal/devauth, AWS): STS exchanges the
// fake issuer's ID tokens, Secrets Manager checks every request's Signature Version 4 and session token and lets a
// person reach only `shellsetu/kc/<sub>/keychain`. The relay (scripts/e2e/server -keychain-aws) tells the page the
// fake's address as the keychain's test endpoint, which only a loopback relay and a loopback page honour. Its Vault
// signs the certificates and keeps no keychain: the AWS keychain must stay the AWS keychain beside it. A second person
// signs in from a second browser context, named by the fake issuer's "devauth_user" cookie. Nothing here contacts AWS.
"use strict";

const path = require("node:path");
const { App, KEYCHAIN_BUTTON, assert, repo, until } = require("./lib.cjs");

const PREFIX = "shellsetu/kc/";
const REGION = "eu-central-1";
const ADA = "sub-ada@example.test";
const GRACE = "sub-grace@example.test";
const LIMIT = 64 * 1024;

/** GET or PUT on the fake AWS's control endpoints. */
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

/** Fills the panel's "New identity" form with a password and submits it. */
async function newIdentity(app, panel, label, password) {
	await panel.getByRole("button", { name: "New identity" }).click();
	await panel.getByLabel("Label", { exact: true }).fill(label);
	await panel.getByLabel("User name on the server").fill("root");
	await panel.getByLabel("Password", { exact: true }).fill(password);
	await panel.getByRole("button", { name: "Save identity" }).click();
}

/** A page that records every request it sends (method, address, the Secrets Manager target and the credential's key, body). */
function recorded(app) {
	const sent = [];
	app.page.on("request", request => {
		const headers = request.headers();
		const key = /Credential=([A-Z0-9]+)\//.exec(headers.authorization ?? "")?.[1] ?? "";
		sent.push({ line: `${request.method()} ${request.url()}`, target: headers["x-amz-target"] ?? "", key, token: headers["x-amz-security-token"] ?? "", body: request.postData() ?? "" });
	});
	return sent;
}

/** Everything the page keeps or shows that could hold a secret, and the names of its IndexedDB databases. */
function kept(page) {
	return page.evaluate(async () => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href, document.cookie, [...document.querySelectorAll("input, textarea")].map(field => field.value), document.body.innerText, (await indexedDB.databases()).map(database => database.name)]));
}

/**
 * A keychain document (drivers/aws/document.ts) of password identities that is just under `bytes` long: what a person
 * who saved many long passwords has. IDs are 20 lowercase letters and digits, as the page makes them.
 */
function largeKeychain(bytes) {
	// Saved "on another device" after this browser's saves: a higher seq, as such a save has (the page waits for its
	// own last save to show, and takes a later one as it is).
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

/** Calls Secrets Manager the way the page does (aws4fetch), with the credentials an STS answer held. */
async function callAs(aws, credentials, operation, input) {
	const { AwsV4Signer } = require(path.join(repo, "web/node_modules/aws4fetch"));
	const signer = new AwsV4Signer({
		method: "POST",
		url: `${aws}/secretsmanager/`,
		headers: { "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": `secretsmanager.${operation}` },
		body: JSON.stringify(input),
		...credentials,
		service: "secretsmanager",
		region: REGION,
	});
	const signed = await signer.sign();
	const response = await fetch(signed.url, { method: "POST", headers: signed.headers, body: signed.body });
	return { status: response.status, body: await response.json() };
}

/** The credentials in an AssumeRoleWithWebIdentity answer. */
function credentialsIn(xml) {
	const element = name => new RegExp(`<${name}>([^<]+)</${name}>`).exec(xml)?.[1];
	return { accessKeyId: element("AccessKeyId"), secretAccessKey: element("SecretAccessKey"), sessionToken: element("SessionToken") };
}

module.exports = {
	async awskeychain(env, check) {
		const { base, issuer, vault, aws, password } = env.awsKeychain;
		const counts = () => control(aws, "/_admin/counts");
		const secrets = () => control(aws, "/_admin/secrets");
		const ada = await App.open(env.browser, base, { url: null });
		const sent = recorded(ada);
		ada.response = await ada.page.goto(`${base}/?debug=1`);
		/** AWS answers 400 for a secret not made yet; the browser logs it. Nothing else may be logged. */
		const clean = app => app.expectClean([/status of 400/]);

		await check("aws: after sign-in the AWS keychain is there, empty, with no passphrase, beside a Vault that keeps none", async () => {
			const policy = ada.response.headers()["content-security-policy"];
			assert(policy.includes(`connect-src 'self' ${issuer} ${vault} ${aws};`) && !policy.includes("amazonaws"), `policy: ${policy}`);
			await signIn(ada);
			const panel = await openKeychain(ada);
			const text = await panel.innerText();
			assert(/No identities yet/.test(text) && /AWS/.test(text) && !/vault/i.test(text), `panel: ${text}`);
			assert((await panel.locator("input[type=password]").count()) === 0, "a passphrase is asked for");
			assert(!/experimental/i.test(await ada.page.locator("body").innerText()), "the page says experimental");
			await ada.shot("21-aws-keychain-empty");
			const seen = await counts();
			assert(seen.AssumeRoleWithWebIdentity === 1 && !seen.signature_refused && !seen.identity_refused && !seen.denied, `the fake saw ${JSON.stringify(seen)}`);
			// Only the fake was asked about the keychain: not Vault's KV, not AWS itself.
			assert(!sent.some(entry => entry.line.includes(`${vault}/v1/secret`) || entry.line.includes("amazonaws")), "another keychain was asked");
			// The ID token went in the STS form's body, never in an address, and to no other place than STS and the relay's issuer.
			const sts = sent.filter(entry => entry.line === `POST ${aws}/sts/`);
			assert(sts.length === 1 && /WebIdentityToken=ey/.test(sts[0].body) && !sts[0].key, `STS requests: ${JSON.stringify(sts.map(entry => entry.line))}`);
			assert(!JSON.parse(await kept(ada.page)).at(-1).some(name => /keychain/.test(name)), "a browser keychain was made");
			await closeKeychain(ada);
			await clean(ada);
			return `${JSON.stringify(seen)}`;
		});

		await check("aws: an identity saved in the panel goes, signed, to the person's own secret only, and nowhere in the browser", async () => {
			const panel = await openKeychain(ada);
			await newIdentity(ada, panel, "PW servers", password);
			await ada.toast(/Identity saved in your keychain/);
			const listed = await until("the identity to be listed", async () => {
				const identities = await rows(panel, "identity");
				return identities.length === 1 && identities;
			});
			assert(/PW servers root · Password/.test(listed[0]), `listed: ${listed}`);
			const stored = await secrets();
			assert(stored.length === 1 && stored[0].name === `${PREFIX}${ADA}/keychain` && stored[0].version === 1, `the fake holds ${JSON.stringify(stored)}`);
			const carrying = sent.filter(entry => entry.body.includes(password));
			assert(carrying.length === 1 && carrying[0].line === `POST ${aws}/secretsmanager/` && carrying[0].target === "secretsmanager.CreateSecret" && /^ASIAE2E\d{13}$/.test(carrying[0].key) && carrying[0].token, `the password was sent in: ${JSON.stringify(carrying.map(entry => [entry.line, entry.target]))}`);
			assert(!(await kept(ada.page)).includes(password), "the password is kept in the page");
			const seen = await counts();
			assert(!seen.signature_refused && !seen.denied && seen.CreateSecret === 1, `the fake saw ${JSON.stringify(seen)}`);
			await closeKeychain(ada);
			await clean(ada);
		});

		await check("aws: the same person in a second browser reads it back and logs in to pw with it", async () => {
			const again = await App.open(env.browser, base);
			try {
				await signIn(again);
				const panel = await openKeychain(again);
				const identities = await rows(panel, "identity");
				assert(identities.length === 1 && /PW servers root · Password/.test(identities[0]), `listed: ${identities}`);
				await closeKeychain(again);
				await again.host("pw").locator(".host-more").click();
				const menu = again.page.locator("dialog.connect-as");
				await menu.waitFor();
				await menu.getByRole("button", { name: "Connect with the identity “PW servers” (root, password)" }).click();
				assert(await again.answerHostKey(), "the host key was not asked about");
				await again.waitConnected();
				await again.waitTerminal(/devsshd\$ $/);
				assert(/root@pw/.test(await again.statusBar()), `status bar: ${await again.statusBar()}`);
				await clean(again);
			} finally {
				await again.close();
			}
		});

		await check("aws: a second person sees an empty keychain, and their credentials cannot read the first person's secret", async () => {
			const grace = await App.open(env.browser, base, { url: null });
			try {
				await grace.context.addCookies([{ name: "devauth_user", value: "grace@example.test", url: issuer }]);
				let exchanged = "";
				const failed = [];
				grace.page.on("response", async response => {
					if (response.status() >= 400) failed.push(`${response.status()} ${response.url()}`);
					if (response.url() === `${aws}/sts/` && response.ok()) exchanged = await response.text();
				});
				await grace.page.goto(`${base}/?debug=1`);
				await signIn(grace);
				assert(/grace@example\.test/.test(await grace.page.locator(".account-text").innerText()), "the second person is not signed in");
				const panel = await openKeychain(grace);
				const text = await panel.innerText();
				assert(/No identities yet/.test(text) && !text.includes("PW servers"), `the second person's panel: ${text}`);
				await until("the second person's credentials", async () => exchanged);
				const theirs = credentialsIn(exchanged);
				assert(theirs.accessKeyId && theirs.sessionToken, "no credentials in the STS answer");
				const before = await counts();
				const read = await callAs(aws, theirs, "GetSecretValue", { SecretId: `${PREFIX}${ADA}/keychain` });
				const write = await callAs(aws, theirs, "PutSecretValue", { SecretId: `${PREFIX}${ADA}/keychain`, SecretString: "{}", ClientRequestToken: "e2e-overwrite" });
				const list = await callAs(aws, theirs, "ListSecrets", {});
				for (const [what, answer] of [["read", read], ["write", write], ["list", list]]) {
					assert(answer.status === 400 && answer.body.__type === "AccessDeniedException", `${what} of the first person's secret: ${JSON.stringify(answer)}`);
				}
				const after = await counts();
				assert(after.denied === (before.denied ?? 0) + 3 && !after.signature_refused, `the fake saw ${JSON.stringify(after)}`);
				// Their own secret is theirs to write, and the first person's is untouched.
				await newIdentity(grace, panel, "Grace's servers", "grace's own password");
				await grace.toast(/Identity saved in your keychain/);
				const stored = await secrets();
				assert(stored.length === 2 && stored[1].name === `${PREFIX}${GRACE}/keychain` && stored[0].name === `${PREFIX}${ADA}/keychain` && stored[0].version === 1, `the fake holds ${JSON.stringify(stored)}`);
				await closeKeychain(grace);
				// The fake access service knows only the first person, so the relay's host list answers the second 403;
				// AWS answered nothing but "not made yet" to the page itself.
				const unexpected = failed.filter(line => line !== `400 ${aws}/secretsmanager/` && !line.startsWith(`403 ${base}/api/v1/`));
				assert(unexpected.length === 0, `failed requests: ${unexpected.join(", ")}`);
				await grace.expectClean([/status of 40[03]/]);
				return "read, write and list of the first person's secret: AccessDeniedException";
			} finally {
				await grace.close();
			}
		});

		await check("aws: signing out drops the AWS credentials: after signing in again, new ones, and the old key is never used again", async () => {
			await openKeychain(ada);
			await closeKeychain(ada);
			const keysBefore = new Set(sent.filter(entry => entry.key).map(entry => entry.key));
			const exchangesBefore = (await counts()).AssumeRoleWithWebIdentity;
			assert(keysBefore.size >= 1, "no signed request before signing out");
			await signOut(ada);
			assert((await ada.page.getByRole("button", { name: KEYCHAIN_BUTTON }).count()) === 0, "the keychain outlived the sign-in");
			const mark = sent.length;
			await signIn(ada);
			const again = await openKeychain(ada);
			assert((await rows(again, "identity")).length === 1, "the keychain is not read again after signing in");
			await closeKeychain(ada);
			const after = sent.slice(mark).filter(entry => entry.key);
			const exchangesAfter = (await counts()).AssumeRoleWithWebIdentity;
			assert(exchangesAfter === exchangesBefore + 1, `STS exchanges: ${exchangesBefore} then ${exchangesAfter}`);
			assert(after.length > 0 && after.every(entry => !keysBefore.has(entry.key)), `a key from before the sign-out was used again: ${after.map(entry => entry.key)}`);
			await clean(ada);
			return `${keysBefore.size} key(s) before, ${new Set(after.map(entry => entry.key)).size} new after`;
		});

		await check("aws: a save that would make the secret larger than 64 KiB is refused in the page, and nothing is sent", async () => {
			const seed = largeKeychain(LIMIT - 300);
			await control(aws, `/_admin/secret?sub=${encodeURIComponent(ADA)}`, { method: "PUT", body: seed });
			const panel = await openKeychain(ada);
			const filler = await until("the large keychain to be read", async () => {
				const identities = await rows(panel, "identity");
				return identities.length > 50 && identities.length;
			});
			const before = await counts();
			const mark = sent.length;
			await newIdentity(ada, panel, "One too many", "q".repeat(1000));
			const error = panel.locator(".field-error[role=alert]");
			await error.waitFor({ timeout: 10000 });
			const text = await error.innerText();
			assert(/This does not fit: AWS Secrets Manager keeps at most 64 KiB/.test(text) && /it would be 6[5-9] KiB/.test(text), `the form says: ${text}`);
			await ada.shot("21-aws-keychain-too-large");
			const writes = sent.slice(mark).filter(entry => /PutSecretValue|CreateSecret/.test(entry.target));
			assert(writes.length === 0, `${writes.length} writes were sent`);
			const after = await counts();
			assert((after.PutSecretValue ?? 0) === (before.PutSecretValue ?? 0), `the fake saw ${JSON.stringify(after)}`);
			const [stored] = await secrets();
			assert(stored.bytes === Buffer.byteLength(seed) && stored.version === 1, `the secret changed: ${JSON.stringify(stored)}`);
			await panel.getByRole("button", { name: "Cancel" }).click();
			await closeKeychain(ada);
			await clean(ada);
			return `${filler} identities, ${stored.bytes} bytes; ${text.match(/would be (\d+ KiB)/)[1]} refused`;
		});

		await ada.close();
	},
};
