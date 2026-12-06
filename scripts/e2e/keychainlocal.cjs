// The browser keychain (KEYCHAIN_DRIVER auto with no Vault, the standalone default): set up with a passphrase, an
// identity saved and used, locked by reload, by "Lock now", by another tab and after a minute without use, unlocked in
// the tab's own question and in "Provide from Keychain", exported, and imported into another browser. Against a
// relay without sign-in and without Vault (KEYCHAIN_AUTOLOCK_MIN=1) whose `pw` takes a password and whose `sug` has
// bin/fakesudo. As in stages.cjs, every assertion is on what a person would see, and on what the browser stores.
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { App, KEYCHAIN_BUTTON, assert, sleep, until } = require("./lib.cjs");

const PASSPHRASE = "correct battery staple horse";
const DATABASE = "shellsetu-keychain-local";

/** Everything the browser keeps for this page in IndexedDB's keychain, as text, and its records' ciphertext bytes. */
function stored(page) {
	return page.evaluate(async name => {
		const names = (await indexedDB.databases()).map(database => database.name);
		if (!names.includes(name)) return { names, text: "", bytes: "", records: 0, header: null };
		const database = await new Promise((resolve, reject) => {
			const request = indexedDB.open(name);
			request.onsuccess = () => resolve(request.result);
			request.onerror = () => reject(request.error);
		});
		const transaction = database.transaction(["meta", "records"], "readonly");
		const all = store => new Promise(resolve => (transaction.objectStore(store).getAll().onsuccess = event => resolve(event.target.result)));
		const header = await new Promise(resolve => (transaction.objectStore("meta").get("header").onsuccess = event => resolve(event.target.result)));
		const [meta, records] = await Promise.all([all("meta"), all("records")]);
		database.close();
		const text = JSON.stringify([meta, records], (key, value) => (value instanceof Uint8Array ? Array.from(value) : value));
		const bytes = records.map(record => Array.from(record.ct, byte => String.fromCharCode(byte)).join("")).join("");
		return { names, text, bytes, records: records.length, header: header && { kdf: header.kdf, salt: header.salt.length, dek: header.dek.ct.length } };
	}, DATABASE);
}

/** Everything the page keeps or shows that could hold a secret, IndexedDB aside. */
function kept(page) {
	return page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href, document.cookie, [...document.querySelectorAll("input, textarea")].map(field => field.value), document.body.innerText]));
}

async function openKeychain(app) {
	await app.page.getByRole("button", { name: KEYCHAIN_BUTTON }).click();
	const panel = app.page.locator("dialog.keychain");
	await panel.waitFor();
	return panel;
}

async function closeKeychain(app) {
	await app.page.getByRole("button", { name: "Close keychain" }).click();
	await app.page.locator("dialog.keychain").waitFor({ state: "detached" });
}

async function setUp(app, passphrase) {
	const panel = await openKeychain(app);
	await panel.getByLabel("Passphrase", { exact: true }).fill(passphrase);
	await panel.getByLabel("The same passphrase again").fill(passphrase);
	const started = Date.now();
	await panel.getByRole("button", { name: "Create keychain" }).click();
	await panel.getByRole("button", { name: "Lock now" }).waitFor({ timeout: 30000 });
	return { panel, ms: Date.now() - started };
}

async function unlockIn(scope, passphrase) {
	await scope.getByLabel("Keychain passphrase").fill(passphrase);
	await scope.getByRole("button", { name: "Unlock" }).click();
}

async function connectAs(app, name) {
	await app.host(name).locator(".host-more").click();
	const menu = app.page.locator("dialog.connect-as");
	await menu.waitFor();
	return menu;
}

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

async function paletteRun(app, title) {
	await app.page.keyboard.press("Control+Shift+K");
	const palette = app.page.locator("dialog.palette");
	await palette.waitFor();
	await app.page.keyboard.type(title);
	await palette.getByRole("option", { name: new RegExp(title) }).first().click();
	await palette.waitFor({ state: "detached" });
}

module.exports = {
	async localkeychain(env, check) {
		const { base, password } = env.localKeychain;
		const app = await App.open(env.browser, base);
		const { page } = app;
		const sent = [];
		page.on("request", request => sent.push(`${request.method()} ${request.url()}\n${request.postData() ?? ""}`));
		page.on("websocket", socket => socket.on("framesent", frame => sent.push(Buffer.isBuffer(frame.payload) ? frame.payload.toString("latin1") : String(frame.payload))));
		await app.host("pw").waitFor();

		await check("standalone: a keychain to set up, with its limits said, and nothing about Vault", async () => {
			const panel = await openKeychain(app);
			const text = await panel.innerText();
			assert(/no recovery/.test(text) && /this browser only/.test(text) && /Safari/.test(text) && /Clearing this site's data/.test(text), `the panel: ${text}`);
			assert(!/vault/i.test(text), "the panel mentions Vault");
			assert((await page.locator("dialog.keychain input[type=password]").count()) === 2, "no passphrase fields");
			await panel.getByLabel("Passphrase", { exact: true }).fill("short");
			assert(/at least 10 characters/.test(await panel.innerText()), "a short passphrase is not refused");
			assert(await panel.getByRole("button", { name: "Create keychain" }).isDisabled(), "a short passphrase can be used");
			await app.shot("20-local-setup");
			await closeKeychain(app);
			assert(!/vault/i.test(await page.locator("body").innerText()), "the page mentions Vault");
			assert((await stored(page)).records === 0, "something was stored before setup");
		});

		await check("set up: Argon2id in the SSH client, an empty keychain, and a reminder to export a backup", async () => {
			const { panel, ms } = await setUp(app, PASSPHRASE);
			env.numbers["browser keychain setup (Argon2id 64 MiB, 3 passes)"] = `${ms} ms`;
			assert(/Export a backup now/.test(await panel.innerText()), "no backup reminder");
			const now = await stored(page);
			assert(now.header && now.header.kdf.memoryKiB === 65536 && now.header.kdf.passes === 3 && now.header.salt === 16 && now.header.dek === 48, `the header: ${JSON.stringify(now.header)}`);
			assert(now.records === 1, `${now.records} records`);
			await closeKeychain(app);
			return `${ms} ms to set up`;
		});

		await check("an identity saved from “Connect as…” connects; the browser stores it encrypted only", async () => {
			const menu = await connectAs(app, "pw");
			await menu.locator(".login-options label", { hasText: "Password" }).click();
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("checkbox", { name: "Save as an identity in my keychain" }).check();
			await menu.getByLabel("Label of the identity").fill("Pw root");
			const said = await menu.innerText();
			assert(/encrypted and stored in this browser/.test(said) && !/Vault/.test(said), `the menu: ${said}`);
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.answerHostKey();
			await app.waitConnected();
			const now = await stored(page);
			assert(now.records === 2, `${now.records} records`);
			for (const secret of [password, "Pw root"]) assert(!now.text.includes(secret) && !now.bytes.includes(secret), `“${secret}” is stored in the clear`);
			assert(!(await kept(page)).includes(password), "the password is kept elsewhere in the page");
			await closeTab(app);
		});

		await check("after a reload it is locked; the tab asks for the keychain's passphrase, says when it is wrong, then connects", async () => {
			await page.reload();
			await app.host("pw").waitFor();
			const menu = await connectAs(app, "pw");
			// A locked keychain lists nothing: nothing of it is readable until it is unlocked.
			assert((await menu.getByRole("button", { name: /Connect with the identity/ }).count()) === 0, "identities are listed while locked");
			await page.keyboard.press("Escape");
			const panel = await openKeychain(app);
			assert(/locked in this tab/.test(await panel.innerText()), `the panel: ${await panel.innerText()}`);
			await unlockIn(panel, "not the passphrase");
			await panel.getByText("That passphrase does not open this keychain.").waitFor({ timeout: 20000 });
			await unlockIn(panel, PASSPHRASE);
			await panel.locator(".keychain-row[data-kind=identity]", { hasText: "Pw root" }).waitFor({ timeout: 20000 });
			await panel.getByRole("button", { name: "Lock now" }).click();
			await panel.getByLabel("Keychain passphrase").waitFor();
			await closeKeychain(app);
			// The saved connection to pw logs in with the identity: a click asks for the keychain first.
			await app.host("pw").click();
			const dialog = page.locator("dialog.auth-prompt");
			await dialog.waitFor();
			assert(/Unlock your keychain/.test(await dialog.innerText()), `the question: ${await dialog.innerText()}`);
			await dialog.locator("input").fill("still not it");
			await page.keyboard.press("Enter");
			await dialog.getByText("That passphrase does not unlock your keychain.").waitFor({ timeout: 20000 });
			await dialog.locator("input").fill(PASSPHRASE);
			await page.keyboard.press("Enter");
			await app.answerHostKey().catch(() => undefined);
			await app.waitConnected(30000);
			await closeTab(app);
		});

		await check("locked again: “Provide from Keychain” unlocks in its own dialog, then types the password at the prompt", async () => {
			await paletteRun(app, "Lock keychain");
			const menu = await connectAs(app, "sug");
			await menu.locator(".login-options label", { hasText: "Password" }).click();
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.answerHostKey();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("bin/fakesudo");
			await app.waitTerminal(/\[sudo\] password for root: $/);
			await page.locator(".assist-offer").waitFor();
			await page.getByRole("button", { name: "Provide from Keychain" }).click();
			const picker = page.locator("dialog.keychain-picker");
			await picker.waitFor();
			assert((await picker.getByRole("option").count()) === 0, "identities are listed while locked");
			// Typed into the picker's own field: nothing reaches the terminal.
			await page.keyboard.type(PASSPHRASE);
			await page.keyboard.press("Enter");
			await picker.getByRole("option", { name: /Pw root/ }).waitFor({ timeout: 20000 });
			assert(!(await app.terminal()).includes(PASSPHRASE.slice(0, 6)), "the passphrase reached the terminal");
			await app.shot("20-local-picker");
			await page.keyboard.type("Pw");
			await page.keyboard.press("ArrowDown");
			await page.keyboard.press("Enter");
			await picker.waitFor({ state: "detached" });
			await sleep(300);
			assert(!/accepted/.test(await app.terminal()), "Enter was pressed for the person");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/fakesudo: accepted\n.*devsshd\$ $/s);
			assert(!(await app.terminal()).includes(password), "the password is on the screen");
		});

		await check("another tab: locking one locks the other", async () => {
			const second = await app.context.newPage();
			await second.goto(`${base}/?debug=1`);
			await second.getByRole("button", { name: KEYCHAIN_BUTTON }).click();
			const panel = second.locator("dialog.keychain");
			await unlockIn(panel, PASSPHRASE);
			await panel.getByRole("button", { name: "Lock now" }).waitFor({ timeout: 20000 });
			const here = await openKeychain(app);
			await here.getByRole("button", { name: "Lock now" }).waitFor();
			await panel.getByRole("button", { name: "Lock now" }).click();
			await here.getByLabel("Keychain passphrase").waitFor({ timeout: 5000 });
			await second.close();
			await closeKeychain(app);
		});

		await check("unused for a minute, it locks itself (KEYCHAIN_AUTOLOCK_MIN=1)", async () => {
			const panel = await openKeychain(app);
			await unlockIn(panel, PASSPHRASE);
			await panel.getByRole("button", { name: "Lock now" }).waitFor({ timeout: 20000 });
			const started = Date.now();
			await panel.getByLabel("Keychain passphrase").waitFor({ timeout: 75000 });
			const seconds = Math.round((Date.now() - started) / 1000);
			assert(seconds >= 50, `locked after ${seconds} s`);
			await closeKeychain(app);
			return `locked after ${seconds} s`;
		});

		await check("export, then import into another browser's new keychain with the backup's passphrase", async () => {
			const panel = await openKeychain(app);
			await unlockIn(panel, PASSPHRASE);
			await panel.getByRole("button", { name: "Export backup" }).waitFor({ timeout: 20000 });
			const downloading = page.waitForEvent("download");
			await panel.getByRole("button", { name: "Export backup" }).click();
			const download = await downloading;
			assert(/^shellsetu-keychain-\d{4}-\d{2}-\d{2}\.shellsetu-keychain$/.test(download.suggestedFilename()), `file name: ${download.suggestedFilename()}`);
			const file = path.join(env.work, download.suggestedFilename());
			await download.saveAs(file);
			const text = fs.readFileSync(file, "utf8");
			assert(!text.includes(password) && !text.includes("Pw root") && JSON.parse(text).format === "shellsetu-keychain", "the backup is not ciphertext only");
			await closeKeychain(app);

			// Another browser: site data of its own, so no keychain yet.
			const other = await App.open(env.browser, base);
			await other.host("pw").waitFor();
			const { panel: fresh } = await setUp(other, "another long passphrase");
			await fresh.getByRole("button", { name: "Import backup" }).click();
			await fresh.locator("input[type=file]").setInputFiles(file);
			await fresh.getByLabel("The backup's passphrase").fill("a wrong passphrase");
			await fresh.getByRole("button", { name: "Import", exact: true }).click();
			await fresh.getByText("That passphrase does not open this backup.").waitFor({ timeout: 20000 });
			await fresh.getByLabel("The backup's passphrase").fill(PASSPHRASE);
			await fresh.getByRole("button", { name: "Import", exact: true }).click();
			await other.toast(/Imported 0 keys and 1 identity/, 20000);
			await fresh.locator(".keychain-row[data-kind=identity]", { hasText: "Pw root" }).waitFor();
			await other.page.getByRole("button", { name: "Close keychain" }).click();
			const menu = await connectAs(other, "pw");
			await menu.getByRole("button", { name: "Connect with the identity “Pw root” (root, password)" }).click();
			await other.answerHostKey();
			await other.waitConnected();
			await other.expectClean();
			await other.close();
		});

		await check("deleted and set up again in another tab: this tab's save is refused by IndexedDB's own commit, and it locks", async () => {
			// The second tab's reads of the header and the index are held at what they were (as if they ran just before
			// the other tab deleted the keychain): only the check inside IndexedDB's commit transaction can refuse the save.
			const second = new App(await app.context.newPage(), base);
			await second.page.addInitScript(() => {
				const get = IDBObjectStore.prototype.get;
				const held = new Map();
				IDBObjectStore.prototype.get = function (key) {
					const request = get.call(this, key);
					const name = `${this.name}/${key}`;
					if (this.transaction.mode === "readonly" && held.has(name)) Object.defineProperty(request, "result", { get: () => held.get(name) });
					return request;
				};
				window.__holdKeychainReads = name =>
					new Promise((resolve, reject) => {
						const opening = indexedDB.open(name);
						opening.onerror = () => reject(opening.error);
						opening.onsuccess = () => {
							const database = opening.result;
							const transaction = database.transaction(["meta", "records"], "readonly");
							const header = get.call(transaction.objectStore("meta"), "header");
							const index = get.call(transaction.objectStore("records"), "index");
							transaction.oncomplete = () => {
								held.set("meta/header", header.result);
								held.set("records/index", index.result);
								database.close();
								resolve(Boolean(header.result && index.result));
							};
						};
					});
			});
			await second.page.goto(`${base}/?debug=1`);
			await second.host("pw").waitFor();
			const theirs = await openKeychain(second);
			await unlockIn(theirs, PASSPHRASE);
			await theirs.getByRole("button", { name: "Lock now" }).waitFor({ timeout: 20000 });
			await closeKeychain(second);
			assert(await second.page.evaluate(name => window.__holdKeychainReads(name), DATABASE), "nothing to hold");

			// This tab deletes the keychain and sets up a new one, with another passphrase.
			const panel = await openKeychain(app);
			const forgot = panel.getByRole("button", { name: "Forgot the passphrase?" });
			await (await forgot.count() ? forgot : panel.getByRole("button", { name: "Delete keychain" })).click();
			await page.getByRole("dialog", { name: "Delete the keychain in this browser?" }).getByRole("button", { name: "Delete keychain" }).click();
			await panel.getByRole("button", { name: "Create keychain" }).waitFor({ timeout: 10000 });
			await panel.getByLabel("Passphrase", { exact: true }).fill("a third long passphrase");
			await panel.getByLabel("The same passphrase again").fill("a third long passphrase");
			await panel.getByRole("button", { name: "Create keychain" }).click();
			await panel.getByRole("button", { name: "Lock now" }).waitFor({ timeout: 30000 });
			await closeKeychain(app);
			const fresh = await stored(page);
			await sleep(500);

			// The other tab, which still sees the old keychain, saves an identity: refused, and it locks.
			const menu = await connectAs(second, "pw");
			await menu.locator(".login-options label", { hasText: "Password" }).click();
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("checkbox", { name: "Save as an identity in my keychain" }).check();
			await menu.getByLabel("Label of the identity").fill("Stale tab");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await menu.getByText(/deleted or replaced/).waitFor({ timeout: 20000 });
			await second.page.keyboard.press("Escape");
			const locked = await openKeychain(second);
			await locked.getByLabel("Keychain passphrase").waitFor({ timeout: 5000 });
			const now = await stored(page);
			assert(now.records === 1 && now.text === fresh.text, `the new keychain was written to: ${now.records} records`);
			await second.page.close();
		});

		await check("nothing secret left the page or sits in its storage, and the policy was never violated", async () => {
			// The SSH password goes inside the SSH connection (encrypted frames), never in a request; the passphrase nowhere.
			assert(!sent.some(entry => entry.includes(PASSPHRASE)), "the passphrase was sent");
			assert(!sent.some(entry => /^(GET|POST|PUT|DELETE) /.test(entry) && entry.includes(password)), "the password went in a request");
			const storage = await kept(page);
			assert(!storage.includes(PASSPHRASE) && !storage.includes(password), "a secret is kept by the page");
			assert((await app.cspViolations()).length === 0, `policy violations: ${await app.cspViolations()}`);
		});
		await app.expectClean();
		await app.close();
	},
};
