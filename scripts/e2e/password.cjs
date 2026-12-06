// Logging in without the usual certificate: a password, the server's own questions (keyboard-interactive), and the
// choice between the ways to log in. Against two more development SSH servers (run.cjs): `pw` takes a password,
// `otp` asks for the password and then a one-time code itself. Neither trusts the CA of the other servers, so a
// certificate does not get in there. As in stages.cjs, every assertion is on what a person would see.
// The `savedconnections` group is about what the page remembers of a connection that worked: the user and the name
// of the login, per server, and never anything it logged in with.
"use strict";

const { App, assert, sleep, until } = require("./lib.cjs");

/** The "Connect as…" menu of a host. */
async function connectAs(app, name) {
	await app.host(name).locator(".host-more").click();
	const menu = app.page.locator("dialog.connect-as");
	await menu.waitFor();
	return menu;
}

/** The ways to log in a chooser offers, as "label" or "label*" for the one chosen. */
function choices(scope) {
	return scope.locator(".login-options label").evaluateAll(labels => labels.map(label => label.textContent.trim() + (label.querySelector("input").checked ? "*" : "")));
}

function choose(scope, label) {
	return scope.locator(".login-options label", { hasText: label }).click();
}

/** The question dialog, once it is up. */
async function question(app, timeout = 15000) {
	const dialog = app.page.locator("dialog.auth-prompt");
	await dialog.waitFor({ timeout });
	return dialog;
}

/** Everything the page keeps or shows that could hold a secret: both storages, the address, cookies, every field. */
function kept(page) {
	return page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href, document.cookie, [...document.querySelectorAll("input, textarea")].map(field => field.value), document.body.innerText]));
}

/** Records what leaves the page: every request with its body, every WebSocket address and frame. */
function watchTraffic(app) {
	const sent = [];
	app.page.on("request", request => sent.push(`${request.url()}\n${request.postData() ?? ""}`));
	app.page.on("websocket", socket => {
		sent.push(socket.url());
		socket.on("framesent", frame => sent.push(Buffer.isBuffer(frame.payload) ? frame.payload.toString("latin1") : String(frame.payload)));
	});
	return sent;
}

/** The localStorage entries that hold saved connections, as [key, parsed value]. */
function savedIn(page) {
	return page.evaluate(() => Object.entries(localStorage).filter(([key]) => key.startsWith("shellsetu.connections.")).map(([key, value]) => [key, JSON.parse(value)]));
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

/** Answers the password question and waits for the connection. */
async function typePassword(app, password, heading = "Password for root@pw") {
	const dialog = await question(app);
	assert((await dialog.locator("h2").innerText()) === heading, `heading: ${await dialog.locator("h2").innerText()}`);
	await dialog.locator("input").fill(password);
	await app.page.keyboard.press("Enter");
	await dialog.waitFor({ state: "detached" });
	await app.waitConnected();
}

async function signIn(app) {
	await app.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
	await app.page.locator(".account-text").waitFor({ timeout: 15000 });
}

module.exports = {
	async password(env, check) {
		const { password, code, base, pw } = env.password;
		const { dev } = env;
		const app = await App.open(env.browser, base);
		const { page } = app;
		const sent = watchTraffic(app);
		// Reloading with a live session asks first.
		page.on("dialog", dialog => void dialog.accept());
		await page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });

		await check("Connect as… offers the imported key (chosen) and a password, and works from the keyboard alone", async () => {
			const menu = await connectAs(app, "pw");
			assert((await choices(menu)).join() === "My key*,Password", `choices: ${await choices(menu)}`);
			assert((await menu.locator("input[type=password]").count()) === 0, "a password is asked for before Password was chosen");
			await app.shot("16-login-choice");
			// From the user field: Tab to the port, Tab to Connect, Tab into the radio group, Down to Password, Tab to its field.
			await page.keyboard.press("Tab");
			await page.keyboard.press("Tab");
			await page.keyboard.press("Tab");
			await page.keyboard.press("ArrowDown");
			assert((await choices(menu)).join() === "My key,Password*", `after the Down key: ${await choices(menu)}`);
			await page.keyboard.press("Tab");
			assert(await menu.locator("input[type=password]").evaluate(field => field === document.activeElement), "Tab did not reach the password field");
			await page.keyboard.type(password);
			await app.shot("16-login-choice-password");
			await page.keyboard.press("Enter");
			assert(await app.answerHostKey(), "the host key was not asked about");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert(/root@pw/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			assert((await page.locator("dialog[open]").count()) === 0, "a typed password was asked for again");
			assert((await page.locator(".identity-import").count()) === 1, "a key was imported along the way");
			await app.run("echo in-$((20+3))");
			await app.waitTerminal(/^in-23$/m);
		});

		await check("the password is nowhere but in the SSH connection: not in a request, a frame, the address, storage or the page", async () => {
			assert(sent.some(entry => entry.includes("/api/v1/relay?target=pw")), "no relay connection was seen");
			const leaked = sent.find(entry => entry.includes(password));
			assert(!leaked, `the password left the page in the clear: ${leaked?.slice(0, 80)}`);
			assert(!(await kept(page)).includes(password), "the page still holds the password somewhere it can be read");
			const tabs = await page.evaluate(() => localStorage.getItem("shellsetu.tabs.v1"));
			assert(tabs.includes('"login":"password"'), `the saved tab does not say how it logs in: ${tabs}`);
		});

		await check("a Files tab logs in the same way; with no password typed it is asked for while connecting", async () => {
			const menu = await connectAs(app, "pw");
			await choose(menu, "Password");
			await menu.getByRole("button", { name: "Open files as this user" }).click();
			const dialog = await question(app);
			assert((await dialog.locator("h2").innerText()) === "Password for root@pw", `heading: ${await dialog.locator("h2").innerText()}`);
			assert((await dialog.locator("input").count()) === 1 && (await dialog.locator("input").getAttribute("type")) === "password", "the password field shows what is typed");
			assert(/Signing in\s*waiting for your answer/.test(await page.locator(".pane:not([hidden]) .steps").innerText()), "the connect card does not say it is waiting");
			await app.shot("16-password-question");
			await page.keyboard.type(password);
			await page.keyboard.press("Enter");
			await dialog.waitFor({ state: "detached" });
			await app.waitConnected();
			await page.locator(".pane:not([hidden]) .file-row", { hasText: "pw.txt" }).waitFor();
			assert((await app.tabs()).join() === "terminal:pw,files:pw", `tabs: ${await app.tabs()}`);
		});

		await check("a wrong password is refused in a sentence; Retry asks for it again and gets in", async () => {
			const menu = await connectAs(app, "pw");
			await choose(menu, "Password");
			await menu.locator("input[type=password]").fill("not-the-password");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Password refused" }).waitFor();
			const text = await card.innerText();
			assert(text.includes("The server refused the password, or an answer to one of its questions, for this user."), `card: ${text}`);
			assert(!text.includes("not-the-password"), "the card shows the password");
			assert((await choices(card)).join() === "My key,Password*", `the card's choices: ${await choices(card)}`);
			await app.shot("16-password-refused");
			await card.getByRole("button", { name: "Retry" }).click();
			const dialog = await question(app);
			await dialog.locator("input").fill(password);
			await dialog.getByRole("button", { name: "Log in" }).click();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			await page.locator(".tab[aria-selected=true] .tab-close").click();
			await page.getByRole("button", { name: "Close session" }).click();
		});

		await check("a server's own questions: the typed password answers its password prompt, the one-time code is asked for in the server's words", async () => {
			const menu = await connectAs(app, "otp");
			await choose(menu, "Password");
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.answerHostKey();
			const dialog = await question(app);
			assert((await dialog.locator("h2").innerText()) === "otp asks", `heading: ${await dialog.locator("h2").innerText()}`);
			const labels = await dialog.locator("label").allInnerTexts();
			assert(labels.join("|") === "Verification code:", `asked: ${labels.join("|")} (the password must not be asked for again)`);
			assert((await dialog.locator("input").getAttribute("type")) === "text", "an answer the server lets show is hidden");
			await app.shot("16-server-question");
			await dialog.locator("input").fill(code);
			await dialog.getByRole("button", { name: "Continue" }).click();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert(/root@otp/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
		});

		await check("with no password typed the server's two questions come one after the other; a wrong code is refused", async () => {
			const menu = await connectAs(app, "otp");
			await choose(menu, "Password");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			let dialog = await question(app);
			assert((await dialog.locator("label").allInnerTexts()).join("|") === "Password:" && (await dialog.locator("input").getAttribute("type")) === "password", "the server's password prompt is not a hidden field");
			await dialog.locator("input").fill(password);
			await page.keyboard.press("Enter");
			await until("the second question", async () => (await page.locator("dialog.auth-prompt label").allInnerTexts()).join("|") === "Verification code:");
			dialog = await question(app);
			assert((await dialog.locator("input").inputValue()) === "", "the second question starts with the first answer in it");
			await dialog.locator("input").fill("000000");
			await page.keyboard.press("Enter");
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Password refused" }).waitFor();
		});

		await check("closing the question stops the login and says so", async () => {
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("button", { name: "Retry" }).click();
			await question(app);
			await page.keyboard.press("Escape");
			await card.getByRole("heading", { name: "Login not finished" }).waitFor();
			assert((await card.innerText()).includes("The server's question was closed without an answer, so the login was stopped."), `card: ${await card.innerText()}`);
			assert((await page.locator("dialog[open]").count()) === 0, "the question is still up");
			await card.getByRole("button", { name: "Close tab" }).click();
		});

		await check("a server that takes certificates only says so; switching the card to My key asks for the key and connects that same tab", async () => {
			const menu = await connectAs(app, "dev");
			await choose(menu, "Password");
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.answerHostKey().catch(() => undefined);
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "No password login here" }).waitFor();
			assert((await card.innerText()).includes("This server does not take a password for this user"), `card: ${await card.innerText()}`);
			const before = (await app.tabs()).join();
			await choose(card, "My key");
			await card.getByRole("button", { name: "Retry" }).click();
			const importing = page.locator("dialog.identity-dialog");
			await importing.waitFor();
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await app.tabs()).join() === before, `tabs: ${await app.tabs()} (before: ${before})`);
			assert(/root@dev/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
		});

		await check("after a reload a password tab says the password was not kept, and asks for it on Connect", async () => {
			await page.locator(".tab", { hasText: "pw" }).first().click();
			await page.reload();
			await page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.locator("h2", { hasText: "root@pw" }).waitFor();
			assert((await card.innerText()).includes("Connect and type the password again: it was never stored."), `card: ${await card.innerText()}`);
			assert(!(await kept(page)).includes(password), "the password survived the reload");
			await card.getByRole("button", { name: "Connect", exact: true }).click();
			const dialog = await question(app);
			await dialog.locator("input").fill(password);
			await page.keyboard.press("Enter");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
		});

		await check("a dropped password session reconnects by itself as far as the password, and asks for it again", async () => {
			await app.run("echo before-the-drop");
			await app.waitTerminal(/^before-the-drop$/m);
			await pw.stop("SIGKILL");
			await page.locator(".banner", { hasText: "Connection lost" }).waitFor();
			await pw.start();
			const dialog = await question(app, 40000);
			assert((await dialog.locator("h2").innerText()) === "Password for root@pw", `heading: ${await dialog.locator("h2").innerText()}`);
			await dialog.locator("input").fill(password);
			await page.keyboard.press("Enter");
			await app.waitConnected(30000);
			await app.waitTerminal(/— reconnected \d\d:\d\d:\d\d —/);
			assert((await app.terminal()).includes("before-the-drop"), "the terminal lost its contents");
		});

		await check("still nothing of the password outside the SSH connections, and no errors on the page", async () => {
			const leaked = sent.find(entry => entry.includes(password) || entry.includes("not-the-password") || entry.includes(code));
			assert(!leaked, `a secret left the page in the clear: ${leaked?.slice(0, 80)}`);
			assert(!(await kept(page)).includes(password), "the page still holds the password somewhere it can be read");
			// The server refusing connections while it was down is expected noise in the console.
			await app.expectClean([/WebSocket connection to/]);
		});
		await app.close();

		const fresh = await App.open(env.browser, base);
		await check("without a key, a click on a host asks for one and offers the password instead", async () => {
			await fresh.page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });
			await fresh.host("pw").locator(".host-main").click();
			const importing = fresh.page.locator("dialog.identity-dialog");
			await importing.waitFor();
			await fresh.shot("16-import-or-password");
			await importing.getByRole("button", { name: "Log in with a password instead" }).click();
			await importing.waitFor({ state: "detached" });
			await fresh.answerHostKey();
			const dialog = await question(fresh);
			await dialog.locator("input").fill(password);
			await fresh.page.keyboard.press("Enter");
			await fresh.waitConnected();
			await fresh.waitTerminal(/devsshd\$ $/);
			assert((await fresh.tabs()).join() === "terminal:pw", `tabs: ${await fresh.tabs()}`);
		});
		await fresh.expectClean();
		await fresh.close();

		const linked = await App.open(env.browser, base, { url: "/?debug=1&open=pw&kind=files" });
		await check("a link to a server's files goes the same way: the key is asked for, the password gets in", async () => {
			const importing = linked.page.locator("dialog.identity-dialog");
			await importing.waitFor({ timeout: 20000 });
			assert(/to open the files on\s+pw/.test(await importing.innerText()), `dialog: ${await importing.innerText()}`);
			await importing.getByRole("button", { name: "Log in with a password instead" }).click();
			await linked.answerHostKey();
			const dialog = await question(linked);
			await dialog.locator("input").fill(password);
			await linked.page.keyboard.press("Enter");
			await linked.waitConnected();
			await linked.page.locator(".pane:not([hidden]) .file-row", { hasText: "pw.txt" }).waitFor();
			assert((await linked.tabs()).join() === "files:pw", `tabs: ${await linked.tabs()}`);
			assert(!new URL(linked.page.url()).searchParams.has("open"), `address: ${linked.page.url()}`);
		});
		await linked.expectClean();
		await linked.close();
	},

	async passwordsignin(env, check) {
		const { password, signed } = env.password;
		const { dev } = env;
		const app = await App.open(env.browser, signed.base);
		const { page } = app;
		await signIn(app);
		await page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });

		await check("with certificates from sign-in: a click on a host connects with the certificate, nothing chosen, nothing asked", async () => {
			await app.host("dev").locator(".host-main").click();
			assert(await app.answerHostKey(), "the host key was not asked about");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await page.locator("dialog[open]").count()) === 0, "something was asked on the way");
		});

		await check("Connect as… offers the certificate from sign-in (chosen), a key of one's own and a password", async () => {
			const menu = await connectAs(app, "pw");
			assert((await choices(menu)).join() === "Certificate from sign-in*,My key,Password", `choices: ${await choices(menu)}`);
			assert(/The certificate you were given at sign-in/.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			await app.shot("17-login-choice-signed-in");
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
		});

		await check("a server that refuses the certificate: the card offers the other ways, and Password gets in", async () => {
			await app.host("pw").locator(".host-main").click();
			await app.answerHostKey();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Sign-in refused" }).waitFor();
			assert((await choices(card)).join() === "Certificate from sign-in*,My key,Password", `the card's choices: ${await choices(card)}`);
			assert((await page.locator("dialog[open]").count()) === 0, "a refused certificate turned into a question");
			await choose(card, "Password");
			assert((await choices(card)).join() === "Certificate from sign-in,My key,Password*", `after choosing: ${await choices(card)}`);
			await sleep(250);
			await app.shot("17-refused-certificate-choice");
			await card.getByRole("button", { name: "Retry" }).click();
			const dialog = await question(app);
			await dialog.locator("input").fill(password);
			await page.keyboard.press("Enter");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert(/root@pw/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
		});

		await check("the access service is told the certificate of the sessions that log in with it, and of the password session nothing at all", async () => {
			const sessions = await until("the access service to record the three sessions", async () => {
				const all = await (await fetch(`${signed.access}/_admin/sessions`)).json();
				return all.length === 3 && all;
			});
			const [certificate] = await (await fetch(`${signed.vault}/_admin/certificates`)).json();
			const named = session => session.certificateSerial === certificate.serial && session.certificateFingerprint === certificate.fingerprint;
			const [onDev, refused, withPassword] = sessions;
			assert(onDev.targetId === "peer-dev" && named(onDev), `the session on dev: ${JSON.stringify(onDev)}, signed ${JSON.stringify(certificate)}`);
			// The attempt the server refused was a session to the relay all the same, and said which certificate it would try.
			assert(refused.targetId === "peer-pw" && refused.state === "ENDED" && named(refused), `the refused attempt: ${JSON.stringify(refused)}`);
			assert(withPassword.targetId === "peer-pw" && withPassword.state === "OPEN", `the password session: ${JSON.stringify(withPassword)}`);
			const keys = Object.keys(withPassword).filter(key => /cert/i.test(key));
			assert(keys.length === 0, `the password session is recorded with ${keys.join(", ")}: ${JSON.stringify(withPassword)}`);
		});

		await check("what got in after the refusal is remembered for this person: the next click on that host asks for the password at once", async () => {
			await closeTab(app);
			await app.host("pw").locator(".host-main").click();
			await typePassword(app, password);
			await app.waitTerminal(/devsshd\$ $/);
			assert((await page.locator(".connect-card", { hasText: "Sign-in refused" }).count()) === 0, "the certificate was tried again first");
			assert((await app.tabs()).join() === "terminal:dev,terminal:pw", `tabs: ${await app.tabs()}`);
			const stored = await savedIn(page);
			assert(stored.length === 1 && /^shellsetu\.connections\.v1:.+@/.test(stored[0][0]), `saved under: ${stored.map(([key]) => key).join()}`);
			const forHost = name => stored[0][1].filter(entry => entry.name === name).map(({ user, login }) => `${user}/${login ?? "default"}`).join();
			assert(forHost("pw") === "root/password" && forHost("dev") === "root/default", `saved: ${JSON.stringify(stored[0][1])}`);
			const menu = await connectAs(app, "pw");
			assert((await choices(menu)).join() === "Certificate from sign-in,My key,Password*", `the menu starts with: ${await choices(menu)}`);
			assert(/A click on pw connects as root with Password, which last worked\./.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
			// A host with nothing but the default behind it still connects with the certificate, nothing asked.
			const other = await connectAs(app, "otp");
			assert((await choices(other)).join() === "Certificate from sign-in*,My key,Password" && (await other.locator(".saved-connections").count()) === 0, `otp: ${await other.innerText()}`);
			await page.keyboard.press("Escape");
			await other.waitFor({ state: "detached" });
			assert(!(await kept(page)).includes(password), "the password was kept somewhere");
		});

		await check("My key: the key is imported beside the certificate from sign-in, which stays the identity", async () => {
			const menu = await connectAs(app, "dev");
			await choose(menu, "My key");
			assert(/You are asked for your private key when you connect/.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await page.locator("dialog.identity-dialog").waitFor();
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await app.tabs()).join() === "terminal:dev,terminal:pw,terminal:dev (2)", `tabs: ${await app.tabs()}`);
			const card = await page.locator(".identity").innerText();
			assert(/vault-jwt-ada@example\.test/.test(card) && !/devsshd-user/.test(card), `identity card: ${card}`);
			const again = await connectAs(app, "dev");
			await choose(again, "My key");
			assert(/ED25519 · .*Replace.*Forget/s.test(await again.innerText()), `menu: ${await again.innerText()}`);
			await page.keyboard.press("Escape");
		});
		await sleep(200);
		await app.expectClean();
		await app.close();
	},

	async savedconnections(env, check) {
		const { password, base } = env.password;
		const { dev } = env;
		const app = await App.open(env.browser, base);
		const { page } = app;
		const sent = watchTraffic(app);
		page.on("dialog", dialog => void dialog.accept());
		await page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });
		const saved = async () => (await savedIn(page)).flatMap(([, entries]) => entries);
		const savedRows = menu => menu.locator(".saved-connections li .saved-main").evaluateAll(rows => rows.map(row => row.getAttribute("aria-label")));

		await check("with nothing saved the menu says what a click uses (the default) and lists nothing", async () => {
			const menu = await connectAs(app, "pw");
			assert((await menu.locator(".saved-connections").count()) === 0, "saved connections are listed before any");
			assert(/A click on pw connects as root with My key\./.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			assert((await saved()).length === 0, `storage: ${JSON.stringify(await saved())}`);
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
		});

		await check("a login that got in with something other than the default is remembered: the next click uses it, no menu, no key asked for", async () => {
			const menu = await connectAs(app, "pw");
			await choose(menu, "Password");
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.answerHostKey();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			const entries = await saved();
			assert(entries.length === 1 && entries[0].id === "pw" && entries[0].name === "pw" && entries[0].user === "root" && entries[0].login === "password", `saved: ${JSON.stringify(entries)}`);
			await closeTab(app);
			await app.host("pw").locator(".host-main").click();
			// Without the saved connection this click opens the key import dialog (the `password` group shows that).
			await typePassword(app, password);
			assert((await page.locator("dialog.identity-dialog").count()) === 0, "a key was asked for");
			await app.waitTerminal(/devsshd\$ $/);
			assert(/root@pw/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
		});

		await check("the Files button and a link to the server use the saved connection too", async () => {
			await app.page.getByRole("button", { name: "Open files on pw", exact: true }).click();
			await typePassword(app, password);
			await page.locator(".pane:not([hidden]) .file-row", { hasText: "pw.txt" }).waitFor();
			assert((await app.tabs()).join() === "terminal:pw,files:pw", `tabs: ${await app.tabs()}`);
			// Another tab of the same browser: the same storage, no tabs of its own in front.
			const linked = new App(await app.context.newPage(), base);
			await linked.page.goto(`${base}/?debug=1`);
			// The tabs of the first page come back here as placeholders; closed, so the link has a tab to open.
			await linked.page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });
			await until("the restored tabs", async () => (await linked.tabs()).join() === "terminal:pw,files:pw");
			for (let left = 2; left > 0; left--) await linked.page.locator(".pane:not([hidden]) .connect-card").getByRole("button", { name: "Close tab" }).click();
			await linked.page.goto(`${base}/?debug=1&open=pw&kind=files`);
			await typePassword(linked, password);
			await linked.page.locator(".pane:not([hidden]) .file-row", { hasText: "pw.txt" }).waitFor();
			assert((await linked.tabs()).join() === "files:pw", `tabs: ${await linked.tabs()}`);
			assert((await linked.page.locator("dialog.identity-dialog").count()) === 0, "the link asked for a key");
			await linked.expectClean();
			await linked.page.close();
			await page.bringToFront();
		});

		await check("a remembered login that is refused does not trap: the card offers the others, and what gets in replaces it", async () => {
			// As if a password had got in on `dev` before and the server stopped taking it: dev takes certificates only.
			await page.evaluate(() => {
				const entries = JSON.parse(localStorage.getItem("shellsetu.connections.v1"));
				entries.push({ id: "dev", name: "dev", user: "root", login: "password", at: Date.now() });
				localStorage.setItem("shellsetu.connections.v1", JSON.stringify(entries));
			});
			await app.host("dev").locator(".host-main").click();
			assert(await app.answerHostKey(), "the host key was not asked about");
			// The remembered password login is what was tried: the password is asked for, or the server says at once that
			// it takes none.
			const refused = page.locator(".pane:not([hidden]) .connect-card").getByRole("heading", { name: "No password login here" });
			const asked = await until("the password question or the refusal", async () => ((await page.locator("dialog.auth-prompt").count()) ? "asked" : (await refused.count()) ? "refused" : null));
			if (asked === "asked") {
				await page.locator("dialog.auth-prompt input").fill(password);
				await page.keyboard.press("Enter");
			}
			assert((await page.locator("dialog.identity-dialog").count()) === 0, "the default login (a key) was used instead of the remembered one");
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "No password login here" }).waitFor();
			assert((await choices(card)).join() === "My key,Password*", `the card's choices: ${await choices(card)}`);
			assert((await saved()).some(entry => entry.id === "dev" && entry.login === "password"), "a refused login changed what is saved");
			await choose(card, "My key");
			await card.getByRole("button", { name: "Retry" }).click();
			await page.locator("dialog.identity-dialog").waitFor();
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			const forDev = (await saved()).filter(entry => entry.id === "dev");
			assert(forDev.length === 1 && forDev[0].user === "root" && forDev[0].login === undefined, `saved for dev: ${JSON.stringify(forDev)}`);
			await closeTab(app);
			await app.host("dev").locator(".host-main").click();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await page.locator("dialog[open]").count()) === 0, "the replaced login still asks for a password");
		});

		await check("several users on one server: the menu lists them, newest first, and one click connects as that one", async () => {
			// A second user name that worked on dev, longer ago (the development server has one account).
			await page.evaluate(() => {
				const entries = JSON.parse(localStorage.getItem("shellsetu.connections.v1"));
				entries.push({ id: "dev", name: "dev", user: "deploy", login: "password", at: 1000 });
				localStorage.setItem("shellsetu.connections.v1", JSON.stringify(entries));
			});
			const menu = await connectAs(app, "dev");
			assert((await savedRows(menu)).join("|") === "Connect as root with My key|Connect as deploy with Password", `rows: ${(await savedRows(menu)).join("|")}`);
			assert((await menu.locator(".saved-connections li[data-default]").count()) === 1 && (await menu.locator(".saved-connections li").first().getAttribute("data-default")) !== null, "the newest is not marked as what a click uses");
			assert(/A click on dev connects as root with My key, which last worked\./.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			assert((await menu.locator("#connect-as-user").inputValue()) === "root" && (await choices(menu)).join() === "My key*,Password", "the form does not start with what a click uses");
			await app.shot("18-saved-connections-menu");
			// By keyboard: back from the user field to the row's own button, Enter.
			await page.keyboard.press("Shift+Tab");
			await page.keyboard.press("Shift+Tab");
			await page.keyboard.press("Shift+Tab");
			assert((await page.evaluate(() => document.activeElement?.getAttribute("aria-label"))) === "Connect as deploy with Password", `focus is on: ${await page.evaluate(() => document.activeElement?.getAttribute("aria-label"))}`);
			await page.keyboard.press("Enter");
			await menu.waitFor({ state: "detached" });
			// The new tab logs in as deploy with a password: it is asked for, or dev says at once that it takes none.
			const card = page.locator(".pane:not([hidden]) .connect-card");
			const outcome = await until("the password question or the refusal", async () => {
				if (await page.locator("dialog.auth-prompt").count()) return page.locator("dialog.auth-prompt h2").innerText();
				if (await card.getByRole("heading", { name: "No password login here" }).count()) return `refused ${await card.locator(".connect-user input:not(.port-input)").inputValue()}`;
				return null;
			});
			assert(outcome === "Password for deploy@dev" || outcome === "refused deploy", `the saved connection opened: ${outcome}`);
			if (outcome.startsWith("Password")) await page.keyboard.press("Escape");
			assert((await choices(card)).join() === "My key,Password*", `the tab logs in with: ${await choices(card)}`);
			await card.getByRole("button", { name: "Close tab" }).click();
			assert((await app.tabs()).join() === "terminal:pw,files:pw,terminal:dev", `tabs: ${await app.tabs()}`);
		});

		await check("forget: a saved connection can be removed from the menu, and a click is back to the next one, then to the default", async () => {
			const menu = await connectAs(app, "dev");
			await menu.getByRole("button", { name: "Forget root with My key" }).click();
			assert((await savedRows(menu)).join("|") === "Connect as deploy with Password", `rows: ${(await savedRows(menu)).join("|")}`);
			assert(/A click on dev connects as deploy with Password, which last worked\./.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			assert(await menu.locator("#connect-as-user").evaluate(field => field === document.activeElement), "the keyboard was left on a button that is gone");
			await menu.getByRole("button", { name: "Forget deploy with Password" }).click();
			assert((await menu.locator(".saved-connections").count()) === 0, "the list is still shown");
			assert(/A click on dev connects as root with My key\./.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
			assert((await saved()).map(entry => `${entry.user}@${entry.id}`).join() === "root@pw", `saved: ${JSON.stringify(await saved())}`);
		});

		await check("nothing secret is stored with a saved connection: only the server, the user, the login's name and a time", async () => {
			const stored = await savedIn(page);
			assert(stored.length === 1 && stored[0][0] === "shellsetu.connections.v1", `keys: ${stored.map(([key]) => key).join()}`);
			for (const entry of stored[0][1]) {
				const extra = Object.keys(entry).filter(key => !["id", "name", "user", "login", "at"].includes(key));
				assert(extra.length === 0, `an entry holds more than it should: ${extra.join()}`);
				assert(["certificate", "key", "password", undefined].includes(entry.login) && typeof entry.at === "number", `entry: ${JSON.stringify(entry)}`);
			}
			const everything = await page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), document.cookie]));
			assert(!everything.includes(password), "storage holds the password");
			assert(!/PRIVATE KEY|ssh-ed25519-cert|eyJ[A-Za-z0-9_-]{10,}\./.test(everything), `storage holds a key, certificate or token: ${everything.slice(0, 200)}`);
			assert(!(await kept(page)).includes(password), "the page still holds the password somewhere it can be read");
			const leaked = sent.find(entry => entry.includes(password));
			assert(!leaked, `the password left the page in the clear: ${leaked?.slice(0, 80)}`);
		});

		await check("Settings clears every saved connection; a click is the default again", async () => {
			await page.getByRole("button", { name: "Settings", exact: true }).click();
			const settings = page.locator("dialog.settings");
			await settings.waitFor();
			const row = settings.locator(".setting", { hasText: "saved connection" });
			await row.scrollIntoViewIfNeeded();
			assert(/1 saved connection\b/.test(await row.innerText()), `row: ${await row.innerText()}`);
			await sleep(250);
			await app.shot("18-settings-clear-saved");
			const clear = settings.getByRole("button", { name: "Clear saved connections" });
			await clear.focus();
			await page.keyboard.press("Enter");
			await app.toast(/Saved connections cleared/);
			assert(/0 saved connections/.test(await row.innerText()) && (await clear.isDisabled()), `row: ${await row.innerText()}`);
			assert((await savedIn(page)).length === 0, "storage still holds saved connections");
			await settings.getByRole("button", { name: "Done" }).click();
			await settings.waitFor({ state: "detached" });
			const menu = await connectAs(app, "pw");
			assert((await menu.locator(".saved-connections").count()) === 0 && /A click on pw connects as root with My key\./.test(await menu.innerText()), `menu: ${await menu.innerText()}`);
			assert((await choices(menu)).join() === "My key*,Password", `choices: ${await choices(menu)}`);
			await page.keyboard.press("Escape");
		});

		await check("storage that holds garbage is read as nothing saved, and the page works", async () => {
			await page.evaluate(() => localStorage.setItem("shellsetu.connections.v1", '{"not":"a list"'));
			const menu = await connectAs(app, "otp");
			assert((await menu.locator(".saved-connections").count()) === 0 && (await menu.locator("#connect-as-user").inputValue()) === "root", `menu: ${await menu.innerText()}`);
			await page.keyboard.press("Escape");
			await menu.waitFor({ state: "detached" });
			await page.evaluate(() => localStorage.setItem("shellsetu.connections.v1", JSON.stringify([{ id: "dev", name: "dev", user: "root", login: "password", at: 5, password: "kept-by-mistake" }, { id: "dev", user: "no name", at: "x" }, 7])));
			const again = await connectAs(app, "dev");
			assert((await savedRows(again)).join("|") === "Connect as root with Password", `rows: ${(await savedRows(again)).join("|")}`);
			assert(!(await again.innerText()).includes("kept-by-mistake"), "a field that is not part of a saved connection is shown");
			await page.keyboard.press("Escape");
			await again.waitFor({ state: "detached" });
			await app.expectClean();
		});
		await app.close();
	},
};
