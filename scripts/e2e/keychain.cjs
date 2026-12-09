// The keychain: keys and identities kept in the signed-in person's own folder in Vault's KV store, and logging in
// with them. Against a relay with sign-in whose fake Vault (internal/devauth) also keeps keychains, under the policy
// scripts/vaultkeychain writes (scripts/e2e/server -signed-in ... -keychain). `pw` takes a password, `dev` the
// certificate that goes with the development key. Nothing here contacts a real Vault. As in stages.cjs, every
// assertion is on what a person would see, and on what the fake Vault saw.
"use strict";

const fs = require("node:fs");
const { App, KEYCHAIN_BUTTON, assert, sleep, until } = require("./lib.cjs");

/** GET or POST on the fake Vault's control endpoints. */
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

/** The "Connect as…" menu of a host. */
async function connectAs(app, name) {
	await app.host(name).locator(".host-more").click();
	const menu = app.page.locator("dialog.connect-as");
	await menu.waitFor();
	return menu;
}

function choose(scope, label) {
	return scope.locator(".login-options label", { hasText: label }).click();
}

/** Everything the page keeps or shows that could hold a secret: both storages, the address, cookies, every field, the text. */
function kept(page) {
	return page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href, document.cookie, [...document.querySelectorAll("input, textarea")].map(field => field.value), document.body.innerText]));
}

/**
 * The saved connections, as one flat list, the most recently used first: with a Vault keychain they are kept in the
 * person's folder (the fake Vault's "connections" documents), and this browser holds only what has not reached it yet.
 */
async function saved(page, vault) {
	const local = await page.evaluate(() =>
		Object.entries(localStorage)
			.filter(([key]) => key.startsWith("shellsetu.connections.v1"))
			.flatMap(([, value]) => JSON.parse(value)),
	);
	const kept = Object.values(await control(vault, "/_admin/keychain/connections")).flatMap(document => document.connections ?? []);
	const seen = new Set();
	return [...local, ...kept]
		.sort((a, b) => b.at - a.at)
		.filter(entry => {
			const pair = `${entry.id} ${entry.user}`;
			if (seen.has(pair)) return false;
			seen.add(pair);
			return true;
		});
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

/** The keychain panel, opened from the sidebar's button and read from Vault. */
async function openKeychain(app) {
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

/** The rows of a section of the panel, as their text on one line each. */
function rows(panel, kind) {
	return panel.locator(`.keychain-row[data-kind=${kind}]`).evaluateAll(items => items.map(item => item.innerText.replace(/\s+/g, " ").trim()));
}

module.exports = {
	async keychain(env, check) {
		const { base, vault, password } = env.keychain;
		const { dev } = env;
		const keyText = fs.readFileSync(dev.file("id_ed25519"), "utf8");
		const keyBody = keyText.split("\n")[1];
		// A Vault that was never set up for the keychain: there is a mount, and nobody has a policy for it.
		await control(vault, "/_admin/keychain?enabled=0", "POST");

		const app = await App.open(env.browser, base, { url: null });
		const { page } = app;
		/** What leaves the page: every request as "METHOD url\nbody", every WebSocket address and frame. */
		const sent = [];
		page.on("request", request => sent.push(`${request.method()} ${request.url()}\n${request.postData() ?? ""}`));
		page.on("websocket", socket => {
			sent.push(`WS ${socket.url()}\n`);
			socket.on("framesent", frame => sent.push(`FRAME ${base}\n${Buffer.isBuffer(frame.payload) ? frame.payload.toString("latin1") : String(frame.payload)}`));
		});
		page.on("dialog", dialog => void dialog.accept());
		await page.goto(`${base}/?debug=1`);
		const counts = () => control(vault, "/_admin/counts");
		/** Vault logins and revocations of the second browser of the same person (the saved connections' check). */
		const elsewhere = { logins: 0, revoked: 0 };
		// What the keychain holds of keys and identities; the saved connections' document, which holds nothing secret,
		// is checked apart (saved).
		const stored = async () => (await control(vault, "/_admin/keychain/paths")).filter(path => !path.endsWith("/connections"));
		/** No token of a keychain operation is alive: every one that was logged in for it has been revoked. */
		const expectNoTokenLeft = async () => {
			const seen = await until("every keychain token to be revoked", async () => {
				const now = await counts();
				return now.tokensNotUsedToSign === 0 && now;
			});
			return `${seen.logins} logins, ${seen.revoked} revoked`;
		};
		/** Vault answers 404 for what is not there and 403 for what is not allowed; the browser logs both. Nothing else may be logged. */
		const expectOnly = async pattern => {
			const others = app.problems.filter(problem => !pattern.test(problem));
			app.problems.length = 0;
			assert(others.length === 0, `the page reported: ${others.join(" | ")}`);
			assert((await app.cspViolations()).length === 0, `policy violations: ${await app.cspViolations()}`);
		};

		await check("a Vault without the keychain policy: no keychain anywhere on the page, and no error", async () => {
			await signIn(app);
			await app.host("pw").waitFor();
			const asked = await until("Vault to be asked what this person may do", async () => sent.find(entry => entry.startsWith(`POST ${vault}/v1/sys/capabilities-self`)));
			assert(/"paths":\["secret\/data\/shellsetu\/[0-9a-f-]{36}\/index","secret\/metadata\/shellsetu\/[0-9a-f-]{36}\/keys\/probe"\]/.test(asked), `the question: ${asked}`);
			await expectNoTokenLeft();
			assert((await page.getByRole("button", { name: KEYCHAIN_BUTTON }).count()) === 0, "a keychain button is shown");
			const menu = await connectAs(app, "pw");
			await choose(menu, "Password");
			await menu.locator("input[type=password]").fill("typed and not sent");
			assert(!/keychain/i.test(await menu.innerText()), `the menu mentions a keychain: ${await menu.innerText()}`);
			assert((await menu.locator("input[type=checkbox]").count()) === 0, "saving is offered without a keychain");
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
			await page.getByRole("button", { name: "Settings", exact: true }).click();
			const settings = page.locator("dialog.settings");
			await settings.waitFor();
			assert(!/keychain/i.test(await settings.innerText()), "the settings mention a keychain");
			await page.keyboard.press("Escape");
			await settings.waitFor({ state: "detached" });
			assert(!/keychain/i.test(await page.locator("body").innerText()), "the page mentions a keychain");
			// The mount itself was never touched: the question about what is allowed came first, and the answer was no.
			assert(!sent.some(entry => entry.includes(`${vault}/v1/secret/`)), "the KV mount was asked for something");
			await app.expectClean();
		});

		await check("with the policy: a keychain button appears after sign-in, and the empty keychain says what it is for", async () => {
			await control(vault, "/_admin/keychain?enabled=1", "POST");
			await page.reload();
			await page.locator(".account-text").waitFor({ timeout: 20000 });
			await page.getByRole("button", { name: KEYCHAIN_BUTTON }).waitFor({ timeout: 20000 });
			const panel = await openKeychain(app);
			const text = await panel.innerText();
			assert(/No identities yet/.test(text) && /No keys yet/.test(text) && /This browser stores none of them/.test(text), `panel: ${text}`);
			await app.shot("18-keychain-empty");
			await closeKeychain(app);
			await expectOnly(/status of 404/);
			return expectNoTokenLeft();
		});

		await check("a typed password is not saved unless asked: the box is there, unticked, and connecting leaves the keychain empty", async () => {
			const menu = await connectAs(app, "pw");
			await choose(menu, "Password");
			assert((await menu.locator("input[type=checkbox]").count()) === 0, "saving is offered before there is a password");
			await menu.locator("input[type=password]").fill(password);
			const box = menu.getByRole("checkbox", { name: "Save as an identity in my keychain" });
			assert(!(await box.isChecked()), "saving is the default");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			assert(await app.answerHostKey(), "the host key was not asked about");
			await app.waitConnected();
			assert((await stored()).length === 0, `something was saved: ${await stored()}`);
			assert(!(await saved(page, vault)).some(entry => entry.identity), "the saved connection names an identity");
			await closeTab(app);
		});

		await check("ticking “Save as an identity in my keychain” saves the user name and password in Vault and connects", async () => {
			const menu = await connectAs(app, "pw");
			await choose(menu, "Password");
			await menu.locator("input[type=password]").fill(password);
			// From the password field: Tab to the box, Space ticks it, Tab to the label.
			await page.keyboard.press("Tab");
			await page.keyboard.press("Space");
			const box = menu.getByRole("checkbox", { name: "Save as an identity in my keychain" });
			assert(await box.isChecked(), "the box cannot be ticked from the keyboard");
			await page.keyboard.press("Tab");
			await page.keyboard.type("PW servers");
			assert((await menu.getByLabel("Label of the identity").inputValue()) === "PW servers", "Tab did not reach the label");
			assert(/Whoever administers that Vault can read them/.test(await menu.innerText()), `the menu does not say who can read it: ${await menu.innerText()}`);
			// The menu fades in: the picture waits for it.
			await sleep(250);
			await app.shot("18-keychain-save-checkbox");
			await page.keyboard.press("Enter");
			await app.toast(/Identity “PW servers” saved in your keychain/);
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert(/root@pw/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			const paths = await stored();
			assert(paths.length === 2 && /^shellsetu\/[0-9a-f-]{36}\/identities\/[a-z0-9]{20}$/.test(paths[0]) && /^shellsetu\/[0-9a-f-]{36}\/index$/.test(paths[1]), `Vault holds: ${paths.join(", ")}`);
			// The password went to Vault once, in the body of the write to the person's own folder, and nowhere else.
			const carrying = sent.filter(entry => entry.includes(password) && !entry.startsWith("FRAME"));
			assert(carrying.length === 1 && new RegExp(`^POST ${vault}/v1/secret/data/shellsetu/[0-9a-f-]{36}/identities/[a-z0-9]{20}\\n`).test(carrying[0]), `the password was sent in: ${carrying.map(entry => entry.split("\n")[0]).join(", ")}`);
			await closeTab(app);
			return expectNoTokenLeft();
		});

		await check("the next plain click on that server logs straight in with the identity: nothing typed, nothing asked", async () => {
			const [entry] = (await saved(page, vault)).filter(one => one.identity);
			assert(entry && entry.name === "pw" && entry.user === "root" && Object.keys(entry.identity).sort().join() === "id,label" && entry.identity.label === "PW servers", `saved: ${JSON.stringify(await saved(page, vault))}`);
			const before = await counts();
			const fetches = () => sent.filter(entry => new RegExp(`^GET ${vault}/v1/secret/data/shellsetu/[^/]+/identities/`).test(entry)).length;
			const fetched = fetches();
			await app.host("pw").locator(".host-main").click();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await page.locator("dialog[open]").count()) === 0, "something was asked on the way");
			await app.run("echo keychain-$((40+2))");
			await app.waitTerminal(/^keychain-42$/m);
			// One fetch of the identity, and every login on the way (that one, and the saved connection's visit) revoked.
			assert(fetches() === fetched + 1, `the identity was fetched ${fetches() - fetched} times`);
			await expectNoTokenLeft();
			const after = await counts();
			assert(after.logins > before.logins && after.logins - before.logins === after.revoked - before.revoked, `Vault saw ${JSON.stringify(before)} then ${JSON.stringify(after)}`);
			const menu = await connectAs(app, "pw");
			assert(/A click on pw connects as root with the identity “PW servers” from your keychain, which last worked/.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
			return expectNoTokenLeft();
		});

		await check("the saved connection is kept in Vault, not this browser, and a second browser of the same person uses it", async () => {
			await until("the saved connection to reach Vault", async () => {
				const kept = Object.values(await control(vault, "/_admin/keychain/connections")).flatMap(document => document.connections ?? []);
				return kept.some(one => one.name === "pw" && one.identity?.label === "PW servers");
			});
			const local = await page.evaluate(() => Object.keys(localStorage).filter(key => key.startsWith("shellsetu.connections.v1")));
			assert(local.length === 0, `this browser still keeps: ${local.join(", ")}`);
			const second = await App.open(env.browser, base, { url: null });
			second.page.on("request", request => {
				if (request.url() === `${vault}/v1/auth/jwt/login`) elsewhere.logins++;
				if (request.url() === `${vault}/v1/auth/token/revoke-self`) elsewhere.revoked++;
			});
			try {
				await second.page.goto(base);
				await signIn(second);
				const menu = await connectAs(second, "pw");
				await until("the saved connection to be read from Vault", async () => /A click on pw connects as root with the identity “PW servers” from your keychain, which last worked/.test(await menu.innerText()));
				await second.page.keyboard.press("Escape");
			} finally {
				await second.close();
				App.latest = app;
			}
			return expectNoTokenLeft();
		});

		await check("reconnecting that tab fetches the password again: it was not kept", async () => {
			const reads = () => sent.filter(entry => new RegExp(`^GET ${vault}/v1/secret/data/shellsetu/[^/]+/identities/`).test(entry)).length;
			const before = reads();
			await page.locator(".statusbar").getByRole("button", { name: /Reconnect/ }).first().click();
			await until("the tab to connect again", async () => reads() === before + 1 && (await app.pill()) === "Connected");
			assert((await page.locator("dialog[open]").count()) === 0, "the reconnect asked for something");
			await closeTab(app);
		});

		await check("a key is added to the keychain from the panel: listed by type and fingerprint, never by its text", async () => {
			const panel = await openKeychain(app);
			await panel.getByRole("button", { name: "Add key" }).click();
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.getByRole("heading", { name: "Add a key to your keychain" }).waitFor();
			const inputs = dialog.locator("input[type=file]");
			await inputs.nth(0).setInputFiles(dev.file("id_ed25519"));
			await inputs.nth(1).setInputFiles(dev.file("id_ed25519-cert.pub"));
			await dialog.locator(".facts").waitFor();
			// What the import dialog says the key is, is what the keychain lists it by.
			const fingerprint = (await dialog.locator(".facts .fp").first().innerText()).trim();
			assert(/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint), `fingerprint: ${fingerprint}`);
			await dialog.getByLabel("Label in the keychain").fill("Dev key");
			await dialog.getByRole("button", { name: "Save in my keychain" }).click();
			await dialog.waitFor({ state: "detached" });
			await app.toast(/Key “Dev key” saved in your keychain/);
			const [row] = await until("the key to be listed", async () => {
				const listed = await rows(panel, "key");
				return listed.length === 1 && listed;
			});
			assert(row.includes("Dev key") && row.includes("ED25519") && row.includes(fingerprint) && /with certificate/.test(row) && /Not used by an identity/.test(row), `row: ${row}`);
			assert(!(await page.locator("body").innerText()).includes(keyBody), "the key's text is on the page");
			// It was saved, not taken into this tab: the sidebar still shows the certificate from sign-in only.
			assert((await page.getByRole("button", { name: "Replace identity" }).count()) === 0, "the saved key became the tab's identity");
			return row;
		});

		await check("an identity is made from a user name and that key, in the panel, with the keyboard", async () => {
			const panel = page.locator("dialog.keychain");
			await panel.getByRole("button", { name: "New identity" }).click();
			await page.keyboard.type("Dev root");
			await page.keyboard.press("Tab");
			await page.keyboard.type("root");
			await page.keyboard.press("Tab");
			await page.keyboard.press("ArrowRight");
			assert(await panel.getByRole("radio", { name: "A saved key" }).isChecked(), "the arrow key did not choose the saved key");
			await page.keyboard.press("Tab");
			assert((await panel.getByLabel("Key", { exact: true }).evaluate(select => select.selectedOptions[0].textContent)) === "Dev key (ED25519)", "the saved key is not offered");
			// Past Cancel to "Save identity".
			await page.keyboard.press("Tab");
			await page.keyboard.press("Tab");
			await page.keyboard.press("Enter");
			await app.toast(/Identity saved in your keychain/);
			const identities = await until("both identities to be listed", async () => {
				const listed = await rows(panel, "identity");
				return listed.length === 2 && listed;
			});
			assert(/PW servers root · Password Used by your saved connections to pw/.test(identities[0]), `first identity: ${identities[0]}`);
			assert(/Dev root root · Key “Dev key” Not used by a saved connection in this browser/.test(identities[1]), `second identity: ${identities[1]}`);
			assert(/Used by 1 identity/.test((await rows(panel, "key"))[0]), `key row: ${await rows(panel, "key")}`);
			await app.shot("18-keychain-panel");
			await closeKeychain(app);
			return expectNoTokenLeft();
		});

		await check("Connect as… offers the identities; choosing one logs in with its user name and saved key", async () => {
			const menu = await connectAs(app, "dev");
			const offered = await menu.locator(".keychain-identities .saved-main").evaluateAll(buttons => buttons.map(button => button.getAttribute("aria-label")));
			assert(offered.join(" | ") === "Connect with the identity “PW servers” (root, password) | Connect with the identity “Dev root” (root, saved key)", `offered: ${offered.join(" | ")}`);
			assert((await menu.locator(".login-options label").count()) === 3, "the three ways to log in are no longer offered");
			// The menu fades in: the picture waits for it.
			await sleep(250);
			await app.shot("18-keychain-connect-as");
			// From the user field back to the identities: Shift+Tab over "Open files" of the last one, to its button.
			await menu.getByRole("button", { name: "Connect with the identity “Dev root” (root, saved key)" }).focus();
			await page.keyboard.press("Enter");
			assert(await app.answerHostKey(), "the host key was not asked about");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert(/root@dev/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			assert((await page.locator("dialog[open]").count()) === 0, "something was asked on the way");
			const entry = (await saved(page, vault)).find(one => one.name === "dev");
			assert(entry && entry.login === "key" && entry.identity.label === "Dev root", `saved: ${JSON.stringify(entry)}`);
			// The key was read from Vault for this connection; the page has it nowhere.
			assert(sent.some(entry => new RegExp(`^GET ${vault}/v1/secret/data/shellsetu/[^/]+/keys/`).test(entry)), "the key was not fetched");
			return expectNoTokenLeft();
		});

		await check("importing a key to connect offers to save it, unticked; ticked, the key is in the keychain too", async () => {
			const menu = await connectAs(app, "dev");
			await choose(menu, "My key");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.waitFor();
			const inputs = dialog.locator("input[type=file]");
			await inputs.nth(0).setInputFiles(dev.file("id_ed25519"));
			await inputs.nth(1).setInputFiles(dev.file("id_ed25519-cert.pub"));
			await dialog.locator(".facts").waitFor();
			const box = dialog.getByRole("checkbox", { name: "Save this key in my keychain" });
			assert(!(await box.isChecked()), "saving the key is the default");
			assert((await dialog.getByLabel("Label in the keychain").count()) === 0, "a label is asked for before saving was chosen");
			await box.focus();
			await page.keyboard.press("Space");
			await dialog.getByLabel("Label in the keychain").fill("Second key");
			await dialog.getByRole("button", { name: "Use and connect" }).click();
			await dialog.waitFor({ state: "detached" });
			await app.toast(/Key “Second key” saved in your keychain/);
			await until("a second tab on dev", async () => (await app.tabs()).join() === "terminal:dev,terminal:dev (2)" && (await app.pill()) === "Connected");
			const keys = (await stored()).filter(entry => /\/keys\//.test(entry));
			assert(keys.length === 2, `keys in Vault: ${keys.join(", ")}`);
			await closeTab(app);
			await closeTab(app);
		});

		await check("renaming an identity changes its label everywhere it shows, without reading its secret", async () => {
			const reads = () => sent.filter(entry => new RegExp(`^GET ${vault}/v1/secret/data/shellsetu/[^/]+/(identities|keys)/`).test(entry)).length;
			const before = reads();
			const panel = await openKeychain(app);
			await panel.getByRole("button", { name: "Rename identity PW servers" }).click();
			const prompt = page.locator("dialog", { hasText: "Rename identity" }).last();
			await prompt.locator("input").fill("Password servers");
			await page.keyboard.press("Enter");
			await until("the new label in the panel", async () => /Password servers/.test((await rows(panel, "identity"))[0]));
			assert(reads() === before, "a secret was read to rename");
			await closeKeychain(app);
			const menu = await connectAs(app, "pw");
			assert(/Connect as root with identity “Password servers”/.test(await menu.locator(".saved-connections .saved-main").first().getAttribute("aria-label")), "the saved connection shows the old label");
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
		});

		await check("deleting a key that an identity uses says so and asks; cancelled, nothing is deleted", async () => {
			const panel = await openKeychain(app);
			await panel.getByRole("button", { name: "Delete key Dev key" }).click();
			const question = page.locator("dialog", { hasText: "which an identity uses?" }).last();
			await question.waitFor();
			const text = await question.innerText();
			assert(/Delete the key “Dev key”, which an identity uses\?/.test(text) && /The identity “Dev root” logs in with it and will stop working/.test(text), `question: ${text}`);
			await question.getByRole("button", { name: "Cancel" }).click();
			await question.waitFor({ state: "detached" });
			assert((await rows(panel, "key")).length === 2 && (await stored()).filter(entry => /\/keys\//.test(entry)).length === 2, "the key was deleted without a yes");
			// A key no identity uses asks too, and says that nothing depends on it.
			await panel.getByRole("button", { name: "Delete key Second key" }).click();
			const plain = page.locator("dialog", { hasText: "Delete the key “Second key”?" }).last();
			assert(/No identity uses it/.test(await plain.innerText()), `question: ${await plain.innerText()}`);
			await plain.getByRole("button", { name: "Delete key" }).click();
			await until("the second key to go", async () => (await rows(panel, "key")).length === 1 && (await stored()).filter(entry => /\/keys\//.test(entry)).length === 1);
		});

		await check("confirmed, the key is gone from Vault; its identity says so, and connecting with it falls back to the other logins", async () => {
			const panel = page.locator("dialog.keychain");
			await panel.getByRole("button", { name: "Delete key Dev key" }).click();
			await page.locator("dialog", { hasText: "which an identity uses?" }).last().getByRole("button", { name: "Delete key" }).click();
			await until("the key to go", async () => (await rows(panel, "key")).length === 0);
			assert((await stored()).every(entry => !/\/keys\//.test(entry)), `Vault still holds: ${await stored()}`);
			assert(/Dev root root · Key that is no longer in the keychain/.test((await rows(panel, "identity"))[1]), `identity: ${(await rows(panel, "identity"))[1]}`);
			await closeKeychain(app);

			const menu = await connectAs(app, "dev");
			await menu.getByRole("button", { name: "Connect with the identity “Dev root” (root, saved key)" }).click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Key not in your keychain" }).waitFor();
			assert(/The saved key that “Dev root” logs in with is not in your keychain any more\. Choose another way to log in\./.test(await card.innerText()), `card: ${await card.innerText()}`);
			assert((await card.locator(".login-options label").count()) === 3, "the other ways to log in are not offered");
			await choose(card, "Certificate from sign-in");
			await card.getByRole("button", { name: "Retry" }).click();
			await app.waitConnected();
			// What worked is what the next click on this server uses: it does not go through the keychain.
			const entry = (await saved(page, vault)).find(one => one.name === "dev");
			assert(entry && !entry.identity && !entry.login, `saved: ${JSON.stringify(entry)}`);
			await closeTab(app);
		});

		await check("an identity that was deleted: the server's saved connection says it is gone and offers the logins; a password gets in", async () => {
			const panel = await openKeychain(app);
			await panel.getByRole("button", { name: "Delete identity Password servers" }).click();
			const question = page.locator("dialog", { hasText: "Delete the identity “Password servers”?" }).last();
			assert(/Its password is removed from Vault with every earlier version\. Your saved connection to pw logs in with it/.test(await question.innerText()), `question: ${await question.innerText()}`);
			await question.getByRole("button", { name: "Delete identity" }).click();
			await until("the identity to go", async () => (await rows(panel, "identity")).length === 1);
			const left = await stored();
			assert(left.length === 1 && /\/index$/.test(left[0]), `Vault still holds: ${left.join(", ")}`);
			await closeKeychain(app);

			await app.host("pw").locator(".host-main").click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Identity not in your keychain" }).waitFor();
			// The browser knows the identity by the label it had when the connection was saved.
			assert(/The identity “PW servers” is not in your keychain any more\. Choose another way to log in\./.test(await card.innerText()), `card: ${(await card.innerText()).replace(/\s+/g, " ")}`);
			assert((await card.locator(".login-options label").count()) === 3, "the other ways to log in are not offered");
			await choose(card, "Password");
			await card.getByRole("button", { name: "Retry" }).click();
			const dialog = page.locator("dialog.auth-prompt");
			await dialog.waitFor();
			await dialog.locator("input").fill(password);
			await page.keyboard.press("Enter");
			await app.waitConnected();
			const entry = (await saved(page, vault)).find(one => one.name === "pw");
			assert(entry && !entry.identity && entry.login === "password", `saved: ${JSON.stringify(entry)}`);
			await closeTab(app);
			return expectNoTokenLeft();
		});

		await check("Vault says no in the middle: the tab says the keychain can't be reached, and gets in once it can", async () => {
			const panel = await openKeychain(app);
			await panel.getByRole("button", { name: "New identity" }).click();
			await page.keyboard.type("Again");
			await page.keyboard.press("Tab");
			await page.keyboard.type("root");
			await page.keyboard.press("Tab");
			await page.keyboard.press("Tab");
			await page.keyboard.type(password);
			await page.keyboard.press("Enter");
			await app.toast(/Identity saved in your keychain/);
			await closeKeychain(app);
			await expectOnly(/status of 404/);

			await control(vault, "/_admin/keychain?enabled=0", "POST");
			const menu = await connectAs(app, "pw");
			await menu.getByRole("button", { name: "Connect with the identity “Again” (root, password)" }).click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Keychain can't be reached" }).waitFor();
			assert(/so “Again” could not be fetched\. Try again, or choose another way to log in\./.test(await card.innerText()), `card: ${await card.innerText()}`);
			assert((await card.locator(".login-options label").count()) === 3, "the other ways to log in are not offered");
			await expectNoTokenLeft();
			await control(vault, "/_admin/keychain?enabled=1", "POST");
			await card.getByRole("button", { name: "Try the keychain again" }).click();
			await app.waitConnected();
			assert((await page.locator("dialog[open]").count()) === 0, "something was asked on the way");
			await expectOnly(/status of 403/);
		});

		await check("no secret is kept or shown: not in storage, the address, a field or the page's text", async () => {
			const all = await kept(page);
			assert(!all.includes(password), "the password is kept or shown");
			assert(!all.includes(keyBody) && !/PRIVATE KEY/.test(all), "a private key is kept or shown");
			assert(!/hvs\.|eyJ[A-Za-z0-9_-]{10,}\./.test(all), "a token is kept or shown");
			// What the browser does keep of the identity that is in use: which one it is, and nothing more.
			const entry = (await saved(page, vault)).find(one => one.name === "pw");
			assert(entry && JSON.stringify(Object.keys(entry.identity).sort()) === '["id","label"]' && /^[a-z0-9]{20}$/.test(entry.identity.id) && entry.identity.label === "Again", `saved: ${JSON.stringify(entry)}`);
		});

		await check("no secret left the page except to Vault: none in an address, none in a request to the relay", async () => {
			const first = entry => entry.split("\n")[0];
			const secret = entry => entry.includes(password) || entry.includes(keyBody) || /PRIVATE KEY/.test(entry);
			const inAddress = sent.filter(entry => secret(first(entry)) || /hvs\.|eyJ[A-Za-z0-9_-]{10,}\./.test(first(entry)));
			assert(inAddress.length === 0, `a secret or token in an address: ${first(inAddress[0] ?? "")}`);
			const carrying = sent.filter(entry => !entry.startsWith("FRAME") && secret(entry)).map(first);
			assert(carrying.length > 0 && carrying.every(line => new RegExp(`^POST ${vault}/v1/secret/data/shellsetu/[0-9a-f-]{36}/(keys|identities)/[a-z0-9]{20}$`).test(line)), `secrets were sent in: ${carrying.join(", ")}`);
			// What the relay carries is the SSH connection, which is encrypted: no frame holds the password or the key.
			assert(!sent.some(entry => entry.startsWith("FRAME") && secret(entry)), "a secret is readable in a WebSocket frame");
			const toRelay = sent.filter(entry => first(entry).includes(base) && secret(entry));
			assert(toRelay.length === 0, `a secret went to the relay: ${first(toRelay[0] ?? "")}`);
			// Vault tokens travel in a header, sign-in tokens in the login's body: neither is ever part of an address.
			const logins = () => sent.filter(entry => first(entry) === `POST ${vault}/v1/auth/jwt/login`).length;
			const revocations = () => sent.filter(entry => first(entry) === `POST ${vault}/v1/auth/token/revoke-self`).length;
			// An operation still finishing when this check starts revokes its login a moment later, between counting the
			// page's requests and asking Vault: count both again until they agree, or the time runs out.
			let total = await counts();
			const agree = () => revocations() + elsewhere.revoked === total.revoked && logins() + elsewhere.logins === total.logins;
			await until("the page's Vault requests and Vault's counts to agree", async () => {
				total = await counts();
				return agree();
			}).catch(() => undefined);
			assert(agree(), `the page logged in ${logins()} times and revoked ${revocations()} (the second browser ${JSON.stringify(elsewhere)}); Vault saw ${JSON.stringify(total)}`);
			return `${carrying.length} writes to Vault carried a secret`;
		});

		await check("no Vault token is left alive after all of it, and signing out takes the keychain off the page", async () => {
			const detail = await expectNoTokenLeft();
			const total = await counts();
			// Every token still alive is one a certificate was signed with (the signing flow's own, not the keychain's).
			assert(total.tokens === total.logins - total.revoked && total.tokens <= total.signed, `tokens: ${JSON.stringify(total)}`);
			await page.getByRole("button", { name: "Sign out" }).click();
			await page.locator("dialog", { hasText: "Sign out?" }).getByRole("button", { name: "Sign out" }).click();
			await page.locator(".empty h2", { hasText: "Sign in to continue" }).waitFor({ timeout: 15000 });
			assert((await page.getByRole("button", { name: KEYCHAIN_BUTTON }).count()) === 0, "the keychain button outlived the sign-in");
			await sleep(300);
			return detail;
		});

		await check("no console errors and no policy violations with a keychain", () => app.expectClean());
		await app.close();
	},
};
