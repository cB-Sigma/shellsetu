// The signed-in path: the page signs in at a fake issuer (in place of Entra ID), gets its certificate from a fake
// Vault that signs with the development SSH server's CA, and reaches the servers a fake access service offers, through the
// real relay with the real clients for all three (scripts/e2e/server -signed-in). Nothing here contacts a real
// tenant, Vault or the access service. As in stages.cjs, every assertion is on what a person would see.
"use strict";

const { App, assert, sleep, until } = require("./lib.cjs");

/** GET or POST on one of the fakes' control endpoints. */
async function control(base, route, method = "GET") {
	const response = await fetch(base + route, { method });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.status === 204 ? null : response.json();
}

/** A page on the signed-in server that records the address of every request it makes. */
async function openSigned(env, url = "/?debug=1") {
	const app = await App.open(env.browser, env.signed.base, { url: null });
	app.requested = [];
	app.page.on("request", request => app.requested.push(request.url()));
	app.page.on("websocket", socket => app.requested.push(socket.url()));
	// The body of every request for a ticket, of every request for a certificate, and of every request at all.
	app.ticketRequests = [];
	app.certificateRequests = [];
	app.bodies = [];
	app.page.on("request", request => {
		const body = request.postData() ?? "";
		app.bodies.push(`${request.method()} ${request.url()}\n${body}`);
		if (request.method() !== "POST") return;
		const route = new URL(request.url()).pathname;
		if (route === "/api/v1/relay/tickets") app.ticketRequests.push(body);
		if (route === "/api/v1/certificates") app.certificateRequests.push(body);
	});
	await app.page.goto(env.signed.base + url);
	return app;
}

async function signIn(app) {
	await app.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
	await app.page.locator(".account-text").waitFor({ timeout: 15000 });
}

/** Whether a session the access service recorded names exactly this certificate of the fake Vault's. */
function namesCertificate(session, certificate) {
	return session.certificateSerial === certificate.serial && session.certificateFingerprint === certificate.fingerprint;
}

/** Whether a request carries a private key: the PEM armour, or OpenSSH's key format ("openssh-key-v1" in base64). */
function privateKeyIn(text) {
	return /PRIVATE KEY|b3BlbnNzaC1rZXktdjE/.test(text);
}

/** The identity card once it shows a certificate. */
async function certificateCard(app) {
	await app.page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });
	return app.page.locator(".identity").innerText();
}

module.exports = {
	async signin(env, check) {
		const { signed } = env;
		const app = await openSigned(env);
		const { page } = app;

		await check("signed out: the page asks for a sign-in and shows no servers, under a policy that admits only the issuer and Vault", async () => {
			await page.locator(".empty h2", { hasText: "Sign in to continue" }).waitFor();
			const response = await fetch(`${signed.base}/`);
			const csp = response.headers.get("content-security-policy") || "";
			assert(csp.includes(`connect-src 'self' ${signed.issuer} ${signed.vault};`), `unexpected policy: ${csp}`);
			assert((await page.locator(".host").count()) === 0, "servers are listed before sign-in");
			assert((await page.locator(".identity").count()) === 0, "an identity is offered before sign-in");
			assert(/once you are signed in/.test(await page.locator(".hosts").innerText()), "the host list does not say why it is empty");
			const anonymous = await fetch(`${signed.base}/api/v1/targets`);
			assert(anonymous.status === 401, `the host list answered ${anonymous.status} without a sign-in`);
			await app.shot("14-signed-out");
		});

		await check("signing in goes to the issuer with PKCE and comes back signed in, with a clean address", async () => {
			await signIn(app);
			const account = await page.locator(".account").innerText();
			assert(/Ada Lovelace/.test(account) && /ada@example\.test/.test(account), `account: ${account}`);
			const leave = app.requested.find(url => url.startsWith(`${signed.issuer}/authorize`));
			assert(leave, "the page never went to the issuer");
			const query = new URL(leave).searchParams;
			assert(query.get("response_type") === "code" && query.get("code_challenge_method") === "S256" && query.get("code_challenge").length === 43, `authorize request: ${leave}`);
			assert(query.get("redirect_uri") === `${signed.base}/` && !query.has("client_secret"), `authorize request: ${leave}`);
			const address = new URL(page.url());
			assert(!address.searchParams.has("code") && !address.searchParams.has("state"), `the address still carries the issuer's answer: ${page.url()}`);
			return account.replace(/\s+/g, " ").trim();
		});

		await check("a certificate arrives without any import: key made in the tab, signed through the relay by Vault, expiry shown", async () => {
			const card = await certificateCard(app);
			assert(/vault-jwt-ada@example\.test/.test(card) && /ED25519/.test(card) && /root/.test(card) && /Expires in (59m|58m|1h 00m)/.test(card), `identity card: ${card}`);
			assert(/never leaves it/.test(card), `the card does not say where the key lives: ${card}`);
			assert((await page.getByRole("button", { name: "Replace identity" }).count()) === 0, "a signed identity offers an import");
			// The relay logged in to Vault, not the browser, and revoked its token straight after.
			const counts = await control(signed.vault, "/_admin/counts");
			assert(counts.logins === 1 && counts.relayLogins === 1 && counts.browserLogins === 0 && counts.signed === 1 && counts.revoked === 1 && counts.tokens === 0, `Vault saw ${JSON.stringify(counts)}`);
			const toVault = app.requested.filter(url => url.startsWith(signed.vault));
			assert(toVault.length === 0, `the page asked Vault itself: ${toVault.join(", ")}`);
			// The relay was sent the public key, and nothing else.
			assert(app.certificateRequests.length === 1, `${app.certificateRequests.length} certificate requests`);
			const asked = JSON.parse(app.certificateRequests[0]);
			assert(JSON.stringify(Object.keys(asked)) === '["publicKey"]' && /^ssh-ed25519 AAAA[A-Za-z0-9+/=]+$/.test(asked.publicKey), `certificate request: ${app.certificateRequests[0]}`);
			await app.shot("14-signed-in");
		});

		await check("the servers come from the access service, for the person who signed in", async () => {
			await app.host("dev").waitFor();
			const names = await page.locator(".host-name").allInnerTexts();
			assert(JSON.stringify(names) === JSON.stringify(["dev", "down", "other"]), `hosts: ${names.join(", ")}`);
		});

		await check("connecting needs no import and no key file: a shell on dev, recorded by the access service with who and from where", async () => {
			await app.connect("dev");
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("echo signed-$((40+2))");
			await app.waitTerminal(/^signed-42$/m);
			const sessions = await control(signed.access, "/_admin/sessions");
			assert(sessions.length === 1, `the access service recorded ${sessions.length} sessions`);
			const [session] = sessions;
			assert(session.state === "OPEN" && session.email === "ada@example.test" && session.targetId === "peer-dev" && session.clientAddress === "127.0.0.1" && session.relayInstance === "e2e-relay", `recorded: ${JSON.stringify(session)}`);
			await app.shot("14-signed-shell");
			return `session ${session.sessionId}`;
		});

		await check("the access service is told which certificate the session logs in with: the serial and key fingerprint of the one Vault signed, and nothing else of it", async () => {
			const certificates = await control(signed.vault, "/_admin/certificates");
			assert(certificates.length === 1, `Vault signed ${certificates.length} certificates`);
			const [certificate] = certificates;
			assert(/^(0|[1-9]\d{0,19})$/.test(certificate.serial) && /^SHA256:[A-Za-z0-9+/]{43}$/.test(certificate.fingerprint), `Vault's certificate: ${JSON.stringify(certificate)}`);
			const [session] = await control(signed.access, "/_admin/sessions");
			assert(namesCertificate(session, certificate), `recorded ${JSON.stringify(session)}, signed ${JSON.stringify(certificate)}`);
			// The relay issued that certificate to this person, so it says the claim is verified.
			assert(session.certificateVerified === true, `recorded ${JSON.stringify(session)}: not verified`);
			// The card shows the same key, so what was reported is what the person sees they log in with.
			const shown = (await certificateCard(app)).match(/ED25519 · (\S+)…(\S+)/);
			const hash = certificate.fingerprint.replace("SHA256:", "");
			assert(shown && hash.startsWith(shown[1]) && hash.endsWith(shown[2]), `the card shows ${shown?.[0]}, the access service holds ${certificate.fingerprint}`);
			// It went with the ticket request and nowhere else: no address carries it, and no certificate or key was sent to the relay.
			const hint = encodeURIComponent(hash).slice(0, 20);
			const inAddress = app.requested.filter(url => url.includes(hint) || /certificate(Serial|Fingerprint)|cert_/i.test(url));
			assert(inAddress.length === 0, `the certificate is named in an address: ${inAddress[0]}`);
			const tickets = app.ticketRequests;
			assert(tickets.length === 1, `${tickets.length} ticket requests`);
			assert(JSON.stringify(Object.keys(JSON.parse(tickets[0])).sort()) === '["certificateFingerprint","certificateSerial","target"]', `ticket request: ${tickets[0]}`);
			assert(!/cert-v01|PRIVATE|ssh-ed25519/.test(tickets[0]), `ticket request: ${tickets[0]}`);
			return `serial ${certificate.serial}, ${certificate.fingerprint}`;
		});

		await check("a Files tab on the same server is a session of its own: its own ticket, recorded by the access service like the shell", async () => {
			const sockets = () => app.requested.filter(url => url.startsWith("ws")).length;
			const before = sockets();
			await app.openFiles("dev", { trust: false });
			assert((await app.tabs()).join() === "terminal:dev,files:dev", `tabs: ${await app.tabs()}`);
			assert(sockets() === before + 1, `${sockets() - before} WebSockets were opened for the Files tab`);
			const socket = new URL(app.requested.findLast(url => url.startsWith("ws")));
			assert(socket.searchParams.get("target") === "peer-dev" && (socket.searchParams.get("ticket") ?? "").length >= 43, `relay address: ${socket}`);
			const sessions = await until("the access service to record a second session", async () => {
				const all = await control(signed.access, "/_admin/sessions");
				return all.length === 2 && all;
			});
			const files = sessions[1];
			assert(files.state === "OPEN" && files.email === "ada@example.test" && files.targetId === "peer-dev" && files.clientAddress === "127.0.0.1" && files.sessionId !== sessions[0].sessionId, `recorded: ${JSON.stringify(files)}`);
			assert(sessions[0].state === "OPEN", "opening the files ended the shell's session");
			const listed = await app.page.locator(".pane:not([hidden]) .file-row .col-name").allInnerTexts();
			assert(listed.some(name => /^notes$/.test(name.trim())), `the Files tab lists ${listed.join(", ")}`);
			await app.shot("14-signed-files-tab");
			await app.tab("terminal", "dev").click();
			return `session ${files.sessionId}`;
		});

		await check("no token is ever in an address: the WebSocket carries a single-use ticket", async () => {
			const withToken = app.requested.filter(url => /eyJ[A-Za-z0-9_-]{10,}\./.test(url));
			assert(withToken.length === 0, `a token was sent in an address: ${withToken[0]}`);
			const socket = app.requested.find(url => url.startsWith("ws"));
			const ticket = new URL(socket).searchParams.get("ticket");
			assert(ticket && ticket.length >= 43 && new URL(socket).searchParams.get("target") === "peer-dev", `relay address: ${socket}`);
			// The ticket has been used, and the old way in (a name, no ticket) is closed.
			const outcomes = await page.evaluate(async urls => {
				const tryOpen = url =>
					new Promise(resolve => {
						const socket = new WebSocket(url);
						socket.onopen = () => resolve("opened");
						socket.onerror = () => resolve("refused");
					});
				return Promise.all(urls.map(tryOpen));
			}, [socket, socket.replace(/&ticket=.*/, "")]);
			assert(JSON.stringify(outcomes) === JSON.stringify(["refused", "refused"]), `a used ticket and no ticket: ${outcomes.join(", ")}`);
			app.problems.length = 0;
		});

		await check("the private key is in no request: every certificate request carried a public key only", async () => {
			const leaked = app.bodies.filter(privateKeyIn);
			assert(leaked.length === 0, `a private key was sent: ${leaked[0]?.split("\n")[0]}`);
			assert(app.certificateRequests.length >= 1 && app.certificateRequests.every(body => /^\{"publicKey":"ssh-ed25519 AAAA[A-Za-z0-9+/=]+"\}$/.test(body)), `certificate requests: ${app.certificateRequests.join(" | ")}`);
			return `${app.bodies.length} requests, ${app.certificateRequests.length} for a certificate`;
		});

		await check("nothing secret is stored: no token and no key in localStorage or sessionStorage", async () => {
			const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
			assert(!/eyJ|PRIVATE KEY|hvs\.|ssh-ed25519-cert/.test(stored), `storage holds a secret: ${stored.slice(0, 200)}`);
			assert(/shellsetu\.signin\.resume/.test(stored), "the tab does not remember that it was signed in");
		});

		await check("the certificate is renewed before it expires, with a new key, and the open shell stays", async () => {
			const before = (await certificateCard(app)).match(/ED25519 · (\S+)/)[1];
			await control(signed.vault, "/_admin/ttl?seconds=45", "POST");
			await page.getByRole("button", { name: "Renew certificate now" }).click();
			await app.toast(/Certificate renewed/);
			const renewed = await until("the card to show the short certificate", async () => {
				const card = await page.locator(".identity").innerText();
				return /Expires in \d+s|Expires in 0m/.test(card) && card;
			});
			const first = renewed.match(/ED25519 · (\S+)/)[1];
			assert(first !== before, "the renewed certificate is for the same key");
			const signedBefore = (await control(signed.vault, "/_admin/counts")).signed;
			// 45 seconds valid: renewed by itself 30 seconds after it arrived (the least gap), so within about 35 seconds.
			await control(signed.vault, "/_admin/ttl?seconds=3600", "POST");
			await until("Vault to sign again without anyone asking", async () => (await control(signed.vault, "/_admin/counts")).signed > signedBefore, 50000, 250);
			const card = await until("the card to show the hour-long certificate", async () => {
				const text = await page.locator(".identity").innerText();
				return /Expires in (59m|58m|1h 00m)/.test(text) && text;
			});
			assert(card.match(/ED25519 · (\S+)/)[1] !== first, "the automatic renewal kept the key");
			assert((await app.pill()) === "Connected", "the open shell did not survive the renewal");
			await app.run("echo still-$((1+1))");
			await app.waitTerminal(/^still-2$/m);
			await page.locator(".host", { hasText: "dev" }).locator(".host-main").click({ modifiers: ["Control"] });
			await until("a second session with the new certificate", async () => (await page.locator(".tab").count()) === 3 && (await app.pill()) === "Connected");
			await app.waitTerminal(/devsshd\$ $/);
			return `keys ${before} → ${first} → renewed`;
		});

		await check("a session opened after the renewal is recorded with the new certificate, the earlier ones keep theirs", async () => {
			const certificates = await control(signed.vault, "/_admin/certificates");
			const sessions = await until("the access service to record the third session", async () => {
				const all = await control(signed.access, "/_admin/sessions");
				return all.length === 3 && all;
			});
			assert(certificates.length >= 3, `Vault signed ${certificates.length} certificates`);
			assert(namesCertificate(sessions[0], certificates[0]) && namesCertificate(sessions[1], certificates[0]), `the first two sessions: ${JSON.stringify(sessions.slice(0, 2))}`);
			assert(namesCertificate(sessions[2], certificates.at(-1)), `recorded ${JSON.stringify(sessions[2])}, last signed ${JSON.stringify(certificates.at(-1))}`);
			assert(sessions[2].certificateSerial !== sessions[0].certificateSerial && sessions[2].certificateFingerprint !== sessions[0].certificateFingerprint, "the renewed certificate was reported as the first one");
			assert(sessions.every(session => session.certificateVerified === true), `verified: ${sessions.map(session => session.certificateVerified).join(", ")}`);
			return `serials ${sessions.map(session => session.certificateSerial).join(", ")}`;
		});

		await check("the access service cuts a session: the relay closes it and the page says access ended, without reconnecting", async () => {
			const cut = await control(signed.access, "/_admin/cut", "POST");
			assert(cut.cut === 3, `the access service marked ${cut.cut} sessions`);
			const banner = page.locator(".banner:visible", { hasText: "Access ended" });
			await banner.waitFor({ timeout: 10000 });
			assert(/administrator disconnected it, or your access/.test(await banner.innerText()), `banner: ${await banner.innerText()}`);
			await sleep(2500);
			assert((await app.pill()) !== "Connected" && (await page.locator(".banner:visible", { hasText: /Reconnecting/ }).count()) === 0, "the page tried to come back by itself");
			// The Files tab was cut the same way, and says so in the same words.
			await app.tab("files", "dev").click();
			const filesBanner = page.locator(".pane:not([hidden]) .banner", { hasText: "Access ended" });
			await filesBanner.waitFor({ timeout: 10000 });
			assert((await app.pill()) !== "Connected" && (await page.locator(".pane:not([hidden]) .files-message", { hasText: "Not connected" }).count()) === 1, "the Files tab still looks connected");
			await app.shot("14-access-ended-files");
			await app.tab("terminal", "dev (2)").click();
			const sessions = await until("the access service to hear that all three ended", async () => {
				const all = await control(signed.access, "/_admin/sessions");
				return all.every(session => session.state === "ENDED") && all;
			});
			assert(sessions.every(session => session.endReason === "DISCONNECTED") && sessions[0].bytesToBrowser > 0, `recorded: ${JSON.stringify(sessions)}`);
			await app.shot("14-access-ended");
			app.problems.length = 0;
		});

		await check("access taken away: connecting is refused with the access service's reason, in words", async () => {
			await control(signed.access, "/_admin/revoke?target=peer-dev", "POST");
			await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
			const banner = page.locator(".banner:visible", { hasText: "Access refused" });
			await banner.waitFor({ timeout: 10000 });
			assert(/access rules do not let your device reach this server/.test(await banner.innerText()), `banner: ${await banner.innerText()}`);
			await control(signed.access, "/_admin/revoke?target=peer-dev&restore=1", "POST");
			await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
			await app.waitConnected();
			app.problems.length = 0;
		});

		await check("a reload signs in again by itself, gets a new certificate, and reconnects the tabs in one click", async () => {
			const signedBefore = (await control(signed.vault, "/_admin/counts")).signed;
			page.once("dialog", dialog => dialog.accept());
			await page.reload();
			await page.locator(".account-text").waitFor({ timeout: 20000 });
			await certificateCard(app);
			assert((await control(signed.vault, "/_admin/counts")).signed === signedBefore + 1, "the reload did not get a new certificate");
			await until("the tabs to come back", async () => (await app.tabs()).join() === "terminal:dev,files:dev,terminal:dev (2)");
			const card = page.locator(".connect-failure").first();
			assert(/Connect to start a new shell here/.test(await card.innerText()), `restored tab: ${await card.innerText()}`);
			await page.getByRole("button", { name: /Reconnect all 3 tabs/ }).click();
			await app.waitConnected();
			await app.run("echo back-$((2+3))");
			await app.waitTerminal(/^back-5$/m);
			await app.tab("files", "dev").click();
			await app.waitConnected();
			await page.locator(".pane:not([hidden]) .file-row").first().waitFor();
			await app.tab("terminal", "dev (2)").click();
			assert(!/[?&]code=/.test(page.url()), `the address carries a code: ${page.url()}`);
		});

		await check("signing out ends the sessions, forgets the certificate and the sign-in, and tells the issuer", async () => {
			await page.getByRole("button", { name: "Sign out" }).click();
			await page.locator("dialog", { hasText: "Sign out?" }).getByRole("button", { name: "Sign out" }).click();
			await page.locator(".empty h2", { hasText: "Sign in to continue" }).waitFor({ timeout: 15000 });
			assert(app.requested.some(url => url.startsWith(`${signed.issuer}/logout`)), "the issuer was not told");
			assert((await page.locator(".tab").count()) === 0 && (await page.locator(".host").count()) === 0 && (await page.locator(".identity").count()) === 0, "something of the signed-in page is left");
			const stored = await page.evaluate(() => JSON.stringify({ ...sessionStorage }));
			assert(stored === "{}", `sessionStorage after sign-out: ${stored}`);
			const sessions = await until("the access service to hear that every session ended", async () => {
				const all = await control(signed.access, "/_admin/sessions");
				return all.every(session => session.state === "ENDED") && all;
			});
			assert(sessions.at(-1).endReason === "CLIENT_CLOSED", `last session: ${JSON.stringify(sessions.at(-1))}`);
			await page.reload();
			await page.locator(".empty h2", { hasText: "Sign in to continue" }).waitFor();
			await app.shot("14-signed-out-again");
		});

		await check("no console errors and no policy violations on the signed-in path", () => app.expectClean());
		await app.close();
	},

	// A link that names a server, followed by someone who is not signed in yet.
	async signinlink(env, check) {
		const { signed } = env;
		const app = await openSigned(env, "/?debug=1&open=unknown-name,PEER-DEV&kind=files");
		const { page } = app;
		const address = () => new URL(page.url()).searchParams;

		await check("signed out with a link: the page asks for a sign-in, opens nothing, and keeps the link", async () => {
			await page.locator(".empty h2", { hasText: "Sign in to continue" }).waitFor();
			await sleep(400);
			assert((await page.locator(".tab").count()) === 0 && (await page.locator(".toast").count()) === 0, "the link was acted on before the sign-in");
			assert(address().get("open") === "unknown-name,PEER-DEV" && address().get("kind") === "files", `address: ${page.url()}`);
		});

		await check("signing in comes back to the link: the server's Files tab opens, recorded by the access service, and the address is clean", async () => {
			const before = (await control(signed.access, "/_admin/sessions")).length;
			await signIn(app);
			await app.answerHostKey();
			await app.waitConnected();
			await page.locator(".pane:not([hidden]) .file-row").first().waitFor();
			assert((await app.tabs()).join() === "files:dev", `tabs: ${await app.tabs()}`);
			for (const name of ["open", "kind", "code", "state"]) assert(!address().has(name), `the address still carries ${name}: ${page.url()}`);
			assert(address().has("debug"), `the address lost the rest: ${page.url()}`);
			// The link stays in this tab: the issuer is not told which server was asked for.
			const leave = app.requested.find(url => url.startsWith(`${signed.issuer}/authorize`));
			assert(leave && !/PEER-DEV|unknown-name/i.test(leave), `authorize request: ${leave}`);
			const stored = await page.evaluate(() => JSON.stringify({ ...sessionStorage }));
			assert(!/PEER-DEV|pending/.test(stored), `sessionStorage after the sign-in: ${stored}`);
			const sessions = await until("the access service to record the session", async () => {
				const all = await control(signed.access, "/_admin/sessions");
				return all.length === before + 1 && all;
			});
			const session = sessions.at(-1);
			assert(session.state === "OPEN" && session.targetId === "peer-dev" && session.email === "ada@example.test", `recorded: ${JSON.stringify(session)}`);
			await app.shot("15-signed-link-files");
			return page.url().replace(signed.base, "");
		});

		await check("signed in, a link to a server the access service does not list for this person opens nothing and says so", async () => {
			page.once("dialog", dialog => dialog.accept());
			// Loading the link signs in again through the issuer by itself, as any reload does.
			await page.goto(`${signed.base}/?debug=1&open=peer-secret,10.9.8.7`);
			const toast = page.locator(".toast", { hasText: "not among the servers you can reach from this device" });
			await toast.waitFor({ timeout: 20000 });
			assert(/a terminal on “peer-secret” \(also tried: 10\.9\.8\.7\)/.test(await toast.innerText()), `message: ${await toast.innerText()}`);
			await until("the Files tab of before to come back", async () => (await app.tabs()).join() === "files:dev");
			await sleep(400);
			assert((await page.locator(".tab").count()) === 1, "the link opened a tab");
			assert(!address().has("open"), `address: ${page.url()}`);
			const asked = app.requested.filter(url => /peer-secret|10\.9\.8\.7/.test(url) && !url.startsWith(`${signed.base}/?`));
			assert(asked.length === 0, `the link's text was sent somewhere: ${asked[0]}`);
		});

		await check("no console errors and no policy violations when following a link", () => app.expectClean());
		await app.close();
	},
};
