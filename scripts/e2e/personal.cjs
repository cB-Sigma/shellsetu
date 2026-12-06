// Personal connections: a server reached by an address a person typed, which is not in the host list. Against
// relays of their own (scripts/e2e/server -allowed-networks ...), where the development SSH server stands at the
// documentation address 192.0.2.10 and the listed server "dev" is given the address 192.0.2.20: without sign-in,
// with sign-in and the fake access service, and with a fake Vault that keeps keychains. The other groups' relays are started
// without the setting, and the first checks of each group here are that they offer none of this. As in stages.cjs,
// every assertion is on what a person would see, and on what the fakes saw.
"use strict";

const { App, assert, sleep, until } = require("./lib.cjs");

const ADDRESS = "192.0.2.10";
const LISTED_ADDRESS = "192.0.2.20";
const OUTSIDE = "198.51.100.7";

/** GET or POST on one of the fakes' control endpoints. */
async function control(base, route, method = "GET") {
	const response = await fetch(base + route, { method });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.status === 204 ? null : response.json();
}

async function signIn(app) {
	await app.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
	await app.page.locator(".account-text").waitFor({ timeout: 15000 });
	await app.page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });
}

/** A page on `base` that records the address of every request and WebSocket. */
async function openOn(env, base, url = "/?debug=1") {
	const app = await App.open(env.browser, base, { url: null });
	app.requested = [];
	app.page.on("request", request => app.requested.push(request.url()));
	app.page.on("websocket", socket => app.requested.push(socket.url()));
	await app.page.goto(base + url);
	return app;
}

const newConnectionButton = app => app.page.getByRole("button", { name: "New connection", exact: true });

/** Opens "New connection" from the sidebar. */
async function openDialog(app) {
	await newConnectionButton(app).first().click();
	const dialog = app.page.locator("dialog.new-connection");
	await dialog.waitFor();
	return dialog;
}

/** Fills "New connection" and presses Connect (or "Open files"). */
async function submit(dialog, { address, name = "", files = false }) {
	await dialog.getByLabel("Address").fill(address);
	await dialog.getByLabel("Name (optional)").fill(name);
	await dialog.getByRole("button", { name: files ? "Open files" : "Connect", exact: true }).click();
}

/** The sentence under the address field. */
async function refusal(dialog) {
	const error = dialog.locator(".field-error");
	await error.waitFor();
	return (await error.innerText()).replace(/\s+/g, " ").trim();
}

async function cancel(app) {
	await app.page.locator("dialog.new-connection").getByRole("button", { name: "Cancel" }).click();
	await app.page.locator("dialog.new-connection").waitFor({ state: "detached" });
}

/** The person's own connections as the sidebar lists them: "name address". */
function personalRows(app) {
	return app.page.locator(".personal-hosts .host").evaluateAll(rows => rows.map(row => `${row.querySelector(".host-name").textContent} ${row.querySelector(".host-addr").textContent}`));
}

/** The localStorage entries that hold personal connections, by key. */
function storedInBrowser(page) {
	return page.evaluate(() => Object.fromEntries(Object.entries(localStorage).filter(([key]) => key.startsWith("shellsetu.personal.v1"))));
}

/** Closes the tab in front, saying yes when a live one asks first. */
async function closeTab(app) {
	const { page } = app;
	const before = await page.locator(".tab").count();
	await page.locator(".tab[aria-selected=true] .tab-close").click();
	const sure = page.getByRole("button", { name: /^Close (session|files)$/ });
	await until("the tab to close", async () => {
		if (await sure.count()) await sure.click();
		return (await page.locator(".tab").count()) === before - 1;
	});
}

async function closeTabs(app) {
	while (await app.page.locator(".tab").count()) await closeTab(app);
}

/** What the relay was asked to open: the `target` of every relay WebSocket. */
function relayTargets(app) {
	return app.requested.filter(url => url.startsWith("ws") && url.includes("/api/v1/relay")).map(url => new URL(url).searchParams.get("target"));
}

/** No sign of personal connections on a page whose relay was started without the setting. */
async function expectAbsent(app, base) {
	const { page } = app;
	await app.host("dev").waitFor();
	const config = await (await fetch(`${base}/api/v1/config`)).json();
	assert(!("personalConnections" in config), `the server's settings: ${JSON.stringify(config)}`);
	assert((await newConnectionButton(app).count()) === 0, "the sidebar offers a new connection");
	assert((await page.locator(".personal-hosts").count()) === 0, "the sidebar has a Personal section");
	await page.locator(".palette-hint").click();
	const palette = page.locator("dialog.palette");
	await palette.waitFor();
	await palette.locator("input").fill("New connection");
	assert(/Nothing matches/.test(await palette.innerText()), `the palette offers it: ${(await palette.innerText()).slice(0, 200)}`);
	await page.keyboard.press("Escape");
	await palette.waitFor({ state: "detached" });
	assert(Object.keys(await storedInBrowser(page)).length === 0, "something was stored");
}

module.exports = {
	// Without sign-in: what an administrator gets who sets SSH_ALLOWED_NETWORKS on the trial.
	async personal(env, check) {
		const { dev } = env;
		const { base } = env.personal;

		const plain = await openOn(env, env.base);
		await check("without the setting there is no trace of personal connections, and an address is an unknown server", async () => {
			await expectAbsent(plain, env.base);
			const probe = await fetch(`${env.base}/api/v1/relay?target=addr:${ADDRESS}`);
			assert(probe.status === 404 && (await probe.json()).code === "unknown_target", `the relay answered ${probe.status} for an address`);
		});
		await plain.expectClean();
		await plain.close();

		const app = await openOn(env, base);
		const { page } = app;
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));

		await check("with the setting: New connection in the sidebar and the palette, and an empty Personal section under the hosts", async () => {
			await app.host("dev").waitFor();
			const config = await (await fetch(`${base}/api/v1/config`)).json();
			assert(config.personalConnections === true && !/192\.0\.2|2001:db8/.test(JSON.stringify(config)), `the server's settings: ${JSON.stringify(config)}`);
			await page.locator(".personal-hosts").waitFor();
			assert(/Personal\s*0/i.test(await page.locator(".personal-hosts .section-head").innerText()), `section: ${await page.locator(".personal-hosts").innerText()}`);
			await page.locator(".palette-hint").click();
			const palette = page.locator("dialog.palette");
			await palette.locator("input").fill("New connection");
			await palette.locator(".palette-item", { hasText: "New connection" }).click();
			const dialog = page.locator("dialog.new-connection");
			await dialog.waitFor();
			const text = await dialog.innerText();
			assert(/IP address/.test(text) && /SSH port/.test(text) && /answers as an SSH server/.test(text) && /saved in this browser/.test(text) && /never a password or a key/.test(text), `dialog: ${text}`);
			assert(/My key/.test(text) && /Password/.test(text) && !/Certificate from sign-in/.test(text), `the logins offered: ${text}`);
			await dialog.getByLabel("Address").fill(ADDRESS);
			await dialog.getByLabel("Name (optional)").fill("lab");
			await app.shot("16-personal-dialog");
			await cancel(app);
		});

		await check("what is not an address, or one no relay would dial, is said before the relay is asked", async () => {
			const dialog = await openDialog(app);
			const asked = app.requested.length;
			await submit(dialog, { address: "db-1.internal.example" });
			assert(/Host names are not supported/.test(await refusal(dialog)), `a name: ${await refusal(dialog)}`);
			await submit(dialog, { address: "127.0.0.1" });
			assert(/loopback/.test(await refusal(dialog)), `loopback: ${await refusal(dialog)}`);
			await submit(dialog, { address: "::ffff:169.254.169.254" });
			assert(/link-local/.test(await refusal(dialog)), `mapped link-local: ${await refusal(dialog)}`);
			await submit(dialog, { address: `${ADDRESS}:022` });
			assert(/IP address with an optional port/.test(await refusal(dialog)), `a port written another way: ${await refusal(dialog)}`);
			await dialog.getByLabel("Port").fill("70000");
			await submit(dialog, { address: ADDRESS });
			assert(/1 to 65535/.test(await refusal(dialog)), `port 70000: ${await refusal(dialog)}`);
			await dialog.getByLabel("Port").fill("22");
			assert(app.requested.length === asked, `the relay was asked: ${app.requested.slice(asked).join(", ")}`);
			await cancel(app);
		});

		await check("an address outside the allowed networks is refused by the relay in a sentence, and nothing is saved or opened", async () => {
			const dialog = await openDialog(app);
			await submit(dialog, { address: OUTSIDE, name: "elsewhere" });
			const said = await refusal(dialog);
			assert(said === `This service does not connect to ${OUTSIDE}: this address is not in the networks this service may connect to.`, `sentence: ${said}`);
			await app.shot("16-personal-refused");
			assert((await page.locator(".tab").count()) === 0, "a tab opened");
			assert((await personalRows(app)).length === 0 && Object.keys(await storedInBrowser(page)).length === 0, "the refused address was saved");
			assert(relayTargets(app).length === 0, `a session was asked for: ${relayTargets(app)}`);
			await cancel(app);
			return said;
		});

		await check("typing a listed server's address opens that server from the list, and says so", async () => {
			const dialog = await openDialog(app);
			await submit(dialog, { address: LISTED_ADDRESS, name: "not-this" });
			await app.toast(/192\.0\.2\.20 is “dev”, a server in your list/);
			await app.answerHostKey();
			await app.waitConnected();
			assert((await app.tabs()).join() === "terminal:dev", `tabs: ${await app.tabs()}`);
			assert(relayTargets(app).join() === "dev", `the relay was asked for ${relayTargets(app)}`);
			assert((await personalRows(app)).length === 0, `saved as a connection of the person's own: ${await personalRows(app)}`);
			// And the relay itself says the same to a page that asks anyway.
			const probe = await fetch(`${base}/api/v1/relay?target=addr:${LISTED_ADDRESS}`, { headers: { Origin: base } });
			const body = await probe.json();
			assert(probe.status === 409 && body.code === "listed_target" && body.target === "dev", `the relay answered ${probe.status} ${JSON.stringify(body)}`);
			await closeTabs(app);
		});

		await check("a new connection to an allowed address: a shell there, and the server listed under Personal", async () => {
			const dialog = await openDialog(app);
			await submit(dialog, { address: ` ${ADDRESS} `, name: "lab" });
			await dialog.waitFor({ state: "detached" });
			assert(await app.answerHostKey(), "the host key of a new address was not asked about");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("echo personal-$((6*7))");
			await app.waitTerminal(/personal-42/);
			assert((await app.tabs()).join() === "terminal:lab", `tabs: ${await app.tabs()}`);
			assert(relayTargets(app).at(-1) === `addr:${ADDRESS}`, `the relay was asked for ${relayTargets(app)}`);
			assert((await personalRows(app)).join() === `lab ${ADDRESS}`, `Personal: ${await personalRows(app)}`);
			assert(/root@192\.0\.2\.10|root@lab/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			await app.shot("16-personal-sidebar");
		});

		await check("its files open in a Files tab from the same row", async () => {
			await app.openFiles("lab", { trust: false });
			const listed = await page.locator(".pane:not([hidden]) .file-row .col-name").allInnerTexts();
			assert(listed.some(name => /^hello\.txt$/.test(name.trim())), `the Files tab lists ${listed.join(", ")}`);
			assert((await app.tabs()).join() === "terminal:lab,files:lab", `tabs: ${await app.tabs()}`);
		});

		await check("it is saved in this browser: name, address and user, nothing secret; and the working login is remembered like any server's", async () => {
			const stored = await storedInBrowser(page);
			assert(Object.keys(stored).join() === "shellsetu.personal.v1", `keys: ${Object.keys(stored)}`);
			const document = JSON.parse(stored["shellsetu.personal.v1"]);
			assert(document.v === 1 && document.hosts.length === 1, `stored: ${stored["shellsetu.personal.v1"]}`);
			const [{ at, ...host }] = document.hosts;
			assert(JSON.stringify(host) === JSON.stringify({ address: ADDRESS, name: "lab", user: "root" }) && at > 0, `stored: ${JSON.stringify(document.hosts)}`);
			const everything = await page.evaluate(() => JSON.stringify(Object.entries(localStorage)));
			assert(!/PRIVATE KEY|ssh-ed25519-cert/.test(everything), "a key is in the browser's storage");
			const connections = JSON.parse(await page.evaluate(() => localStorage.getItem("shellsetu.connections.v1")));
			assert(connections.some(entry => entry.id === `addr:${ADDRESS}` && entry.user === "root"), `saved connections: ${JSON.stringify(connections)}`);
		});

		await check("a reload brings the list and its tabs back, and a click reconnects", async () => {
			page.once("dialog", dialog => void dialog.accept());
			await page.reload();
			await until("both tabs after a reload", async () => (await app.tabs()).join() === "terminal:lab,files:lab");
			assert((await personalRows(app)).join() === `lab ${ADDRESS}`, `Personal: ${await personalRows(app)}`);
			await closeTabs(app);
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.connect("lab", { trust: false });
			await app.waitTerminal(/devsshd\$ $/);
			await closeTabs(app);
		});

		await check("a link cannot open an address: not a saved one, not its name, not a new one", async () => {
			const before = relayTargets(app).length;
			for (const open of [ADDRESS, "lab", `addr:${ADDRESS}`, "192.0.2.11", `${ADDRESS},lab,addr%3A${ADDRESS}`]) {
				await page.goto(`${base}/?debug=1&open=${open}`);
				const toast = page.locator(".toast", { hasText: "not among the servers you can reach from this device" });
				await toast.waitFor();
				assert(/Nothing was opened/.test(await toast.innerText()), `message: ${await toast.innerText()}`);
				await page.locator(".personal-hosts .host").first().waitFor();
				await sleep(400);
				assert((await page.locator(".tab").count()) === 0 && (await page.locator("dialog[open]").count()) === 0, `the link ?open=${open} opened something`);
				assert(!new URL(page.url()).searchParams.has("open"), `address: ${page.url()}`);
			}
			assert(relayTargets(app).length === before, `the relay was asked for ${relayTargets(app).slice(before)}`);
			// A link to the listed server still works, by its address too.
			await page.goto(`${base}/?debug=1&open=${LISTED_ADDRESS}`);
			await page.locator("dialog.identity-dialog").waitFor();
			await page.keyboard.press("Escape");
		});

		await check("rename and remove from “Connect as…”; removing forgets what was remembered about it", async () => {
			await page.goto(`${base}/?debug=1`);
			await app.host("lab").locator(".host-more").click();
			const menu = page.locator("dialog.connect-as");
			await menu.waitFor();
			assert(/Your own connection/.test(await menu.innerText()) && (await menu.innerText()).includes(ADDRESS), `menu: ${await menu.innerText()}`);
			await menu.getByRole("button", { name: "Rename lab" }).click();
			const prompt = page.locator("dialog[open]").last();
			await prompt.locator("input").fill("dev");
			await prompt.getByRole("button", { name: "Rename", exact: true }).click();
			await prompt.locator(".field-error", { hasText: "is the name of a server in your list" }).waitFor();
			await prompt.locator("input").fill("lab two");
			await prompt.getByRole("button", { name: "Rename", exact: true }).click();
			await until("the new name in the sidebar", async () => (await personalRows(app)).join() === `lab two ${ADDRESS}`);
			await app.host("lab two").locator(".host-more").click();
			await page.locator("dialog.connect-as").getByRole("button", { name: "Remove lab two" }).click();
			await page.getByRole("button", { name: "Remove", exact: true }).click();
			await until("the connection to go", async () => (await personalRows(app)).length === 0);
			assert(Object.keys(await storedInBrowser(page)).length === 0, `still stored: ${JSON.stringify(await storedInBrowser(page))}`);
			const connections = JSON.parse((await page.evaluate(() => localStorage.getItem("shellsetu.connections.v1"))) ?? "[]");
			assert(!connections.some(entry => entry.id === `addr:${ADDRESS}`), `saved connections: ${JSON.stringify(connections)}`);
			assert((await app.host("dev").count()) === 1, "the listed server went with it");
		});
		// The relay's refusal of the address outside the networks is logged by the browser as a failed request.
		await app.expectClean([/Failed to load resource: the server responded with a status of 403/]);
		await app.close();
	},

	// With sign-in and the access service: a personal connection asks it nothing and tells it nothing.
	async personalsignin(env, check) {
		const { base, access } = env.personal.signed;

		const plain = await openOn(env, env.signed.base);
		await check("signed in, without the setting: no trace of personal connections", async () => {
			await signIn(plain);
			await expectAbsent(plain, env.signed.base);
		});
		await plain.expectClean();
		await plain.close();

		const app = await openOn(env, base);
		const { page } = app;
		await signIn(app);
		await app.host("dev").waitFor();

		await check("a personal session makes no authorize or sessions call and is in no heartbeat; only the person's servers are read", async () => {
			const before = await control(access, "/_admin/calls");
			const dialog = await openDialog(app);
			assert(/Certificate from sign-in/.test(await dialog.innerText()), `the logins offered: ${await dialog.innerText()}`);
			await submit(dialog, { address: ADDRESS, name: "lab" });
			await dialog.waitFor({ state: "detached" });
			await app.answerHostKey();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("echo signed-$((6*7))");
			await app.waitTerminal(/signed-42/);
			// Several heartbeats pass (the suite's relay reports every half second).
			await sleep(1600);
			const after = await control(access, "/_admin/calls");
			assert(after.authorize === before.authorize && after.sessions === before.sessions, `the access service was asked: before ${JSON.stringify(before)}, after ${JSON.stringify(after)}`);
			assert(after.targets > before.targets, `the person's servers were not read: ${JSON.stringify(after)}`);
			const sessions = await control(access, "/_admin/sessions");
			assert(sessions.length === 0, `the access service has sessions on record: ${JSON.stringify(sessions)}`);
			assert(relayTargets(app).join() === `addr:${ADDRESS}`, `the relay was asked for ${relayTargets(app)}`);
			assert(app.requested.every(url => !/eyJ/.test(url)), "a token is in an address");
			return `targets ${before.targets}→${after.targets}, authorize ${after.authorize}, sessions ${after.sessions}`;
		});

		await check("without a keychain it is saved in the browser, under the signed-in person", async () => {
			const stored = await storedInBrowser(page);
			assert(Object.keys(stored).join() === "shellsetu.personal.v1:ada@example.test", `keys: ${Object.keys(stored)}`);
			assert(JSON.parse(Object.values(stored)[0]).hosts[0].address === ADDRESS, `stored: ${Object.values(stored)[0]}`);
			assert((await personalRows(app)).join() === `lab ${ADDRESS}`, `Personal: ${await personalRows(app)}`);
		});

		await check("a listed server's address goes the listed way: authorized and recorded by the access service", async () => {
			const before = await control(access, "/_admin/calls");
			const dialog = await openDialog(app);
			await submit(dialog, { address: LISTED_ADDRESS });
			await app.toast(/192\.0\.2\.20 is “dev”, a server in your list/);
			await app.answerHostKey();
			await app.waitConnected();
			const sessions = await until("the access service's record of the session", async () => {
				const recorded = await control(access, "/_admin/sessions");
				return recorded.length === 1 && recorded;
			});
			assert(sessions[0].targetId === "peer-dev" && sessions[0].email === "ada@example.test" && sessions[0].state === "OPEN", `recorded: ${JSON.stringify(sessions)}`);
			const after = await control(access, "/_admin/calls");
			assert(after.authorize === before.authorize + 1 && after.sessions === before.sessions + 1, `calls: ${JSON.stringify(before)} → ${JSON.stringify(after)}`);
			assert(relayTargets(app).at(-1) === "peer-dev", `the relay was asked for ${relayTargets(app)}`);
			assert((await personalRows(app)).join() === `lab ${ADDRESS}`, `Personal: ${await personalRows(app)}`);
		});

		await check("outside the networks, and while the access service cannot be asked, nothing is opened and the reason is said", async () => {
			const tabs = (await app.tabs()).join();
			const dialog = await openDialog(app);
			await submit(dialog, { address: OUTSIDE });
			assert(/does not connect to 198\.51\.100\.7: this address is not in the networks/.test(await refusal(dialog)), `sentence: ${await refusal(dialog)}`);
			await control(access, "/_admin/unavailable", "POST");
			try {
				await submit(dialog, { address: "192.0.2.77" });
				await until("the sentence about the access check", async () => /access can't be checked right now/.test(await refusal(dialog)));
			} finally {
				await control(access, "/_admin/unavailable?restore=1", "POST");
			}
			await cancel(app);
			assert((await app.tabs()).join() === tabs && (await personalRows(app)).length === 1, `tabs: ${await app.tabs()}, Personal: ${await personalRows(app)}`);
		});
		// The refused ticket requests are logged by the browser as failed requests (403, 503); nothing else may be.
		await app.expectClean([/Failed to load resource: the server responded with a status of (403|503)/]);
		await closeTabs(app);
		await app.close();
	},

	// With a keychain: the list lives in the person's own folder in Vault and follows them to another browser.
	async personalkeychain(env, check) {
		const { base, vault } = env.personal.keychain;
		const counts = () => control(vault, "/_admin/counts");
		const paths = () => control(vault, "/_admin/keychain/paths");
		const noTokenLeft = () => until("every keychain token to be revoked", async () => (await counts()).tokensNotUsedToSign === 0);
		/** Vault answers 404 for a list that was never written; the browser logs that. */
		const vaultNoise = [/Failed to load resource: the server responded with a status of (403|404)/];

		// First as someone whose Vault has no keychain policy: the browser keeps the list.
		await control(vault, "/_admin/keychain?enabled=0", "POST");
		const app = await openOn(env, base);
		const { page } = app;
		await signIn(app);
		await app.host("dev").waitFor();
		await check("no keychain: a new connection is kept in the browser, and nothing of it reaches Vault", async () => {
			const dialog = await openDialog(app);
			assert(/saved in this browser/.test(await dialog.innerText()), `dialog: ${await dialog.innerText()}`);
			await submit(dialog, { address: ADDRESS, name: "lab" });
			await dialog.waitFor({ state: "detached" });
			await app.answerHostKey();
			await app.waitConnected();
			assert(Object.keys(await storedInBrowser(page)).join() === "shellsetu.personal.v1:ada@example.test", `keys: ${Object.keys(await storedInBrowser(page))}`);
			assert((await paths()).length === 0, `Vault holds ${await paths()}`);
			await closeTabs(app);
		});

		await check("the keychain arrives: moving the browser's connections there is offered once, and nothing moves without a yes", async () => {
			await control(vault, "/_admin/keychain?enabled=1", "POST");
			await page.reload();
			const offer = page.locator("dialog[open]", { hasText: "Move your connections to your keychain?" });
			await offer.waitFor({ timeout: 20000 });
			assert(/1 connection of your own/.test(await offer.innerText()) && /never a password or a key/.test(await offer.innerText()), `offer: ${await offer.innerText()}`);
			assert(!(await paths()).some(path => path.endsWith("/hosts")), `moved before the answer: ${await paths()}`);
			assert((await personalRows(app)).length === 0, "the browser's entry is shown as if it were in the keychain");
			await offer.getByRole("button", { name: "Cancel" }).click();
			await page.locator(".personal-local").waitFor();
			assert(/1 more connection is saved only in this browser/.test(await page.locator(".personal-local").innerText()), `line: ${await page.locator(".personal-local").innerText()}`);
			assert(!(await paths()).some(path => path.endsWith("/hosts")), `moved after a no: ${await paths()}`);
			// Not asked again after a reload; the line stays.
			await page.reload();
			await page.locator(".personal-local").waitFor({ timeout: 20000 });
			await sleep(500);
			assert((await page.locator("dialog[open]").count()) === 0, "the offer came again");
		});

		await check("moved on request: the list is one document in the person's folder in Vault, gone from the browser, and no Vault token stays alive", async () => {
			await page.locator(".personal-local").getByRole("button", { name: "Move to keychain" }).click();
			await app.toast(/1 connection moved to your keychain/);
			await until("the list under Personal", async () => (await personalRows(app)).join() === `lab ${ADDRESS}`);
			const stored = await paths();
			assert(stored.filter(path => path.endsWith("/hosts")).length === 1 && stored.every(path => /^shellsetu\/[0-9a-f-]+\//.test(path)), `Vault holds ${stored}`);
			assert(Object.keys(await storedInBrowser(page)).length === 0, `still in the browser: ${JSON.stringify(await storedInBrowser(page))}`);
			assert((await page.locator(".personal-local").count()) === 0, "the line is still there");
			await noTokenLeft();
		});

		await check("a new connection is saved to the keychain, not to the browser", async () => {
			const dialog = await openDialog(app);
			assert(/saved in your keychain/.test(await dialog.innerText()), `dialog: ${await dialog.innerText()}`);
			// Nothing listens there: the connection is saved because the relay accepts the address, whatever the server does.
			await submit(dialog, { address: "2001:DB8:0:0::7", name: "six" });
			await dialog.waitFor({ state: "detached" });
			await until("both under Personal", async () => (await personalRows(app)).join() === `lab ${ADDRESS},six 2001:db8::7`);
			assert(Object.keys(await storedInBrowser(page)).length === 0, `in the browser: ${JSON.stringify(await storedInBrowser(page))}`);
			await closeTabs(app);
			await noTokenLeft();
		});
		await app.expectClean(vaultNoise);
		await app.close();

		// Another browser profile, as on another device: nothing in its storage, the list comes from Vault.
		const second = await openOn(env, base);
		await check("on another device the list is there after sign-in, and a connection works; removing it there removes it from Vault's list", async () => {
			await signIn(second);
			await until("the list from the keychain", async () => (await personalRows(second)).join() === `lab ${ADDRESS},six 2001:db8::7`, 20000);
			assert(/in your keychain/.test(await second.page.locator(".personal-hosts .section-head").getAttribute("title")), "the section does not say where the list is kept");
			await second.connect("lab");
			await second.waitTerminal(/devsshd\$ $/);
			await closeTabs(second);
			await second.host("six").locator(".host-more").click();
			await second.page.locator("dialog.connect-as").getByRole("button", { name: "Remove six" }).click();
			assert(/every device/.test(await second.page.locator("dialog[open]").last().innerText()), "the question does not say it goes everywhere");
			await second.page.getByRole("button", { name: "Remove", exact: true }).click();
			await until("one connection left", async () => (await personalRows(second)).join() === `lab ${ADDRESS}`);
			assert(Object.keys(await storedInBrowser(second.page)).length === 0, "the second browser stored the list");
			await noTokenLeft();
		});
		await second.expectClean(vaultNoise);
		await second.close();
	},
};
