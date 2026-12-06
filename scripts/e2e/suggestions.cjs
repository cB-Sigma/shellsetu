// Terminal suggestions: autocomplete from the server's history, its files and the built-in catalogue, and "Provide
// from Keychain" at a password prompt. Against `sug`, a development server with a history file, bin/fakesudo (asks
// "[sudo] password for root:" the way sudo does), a log of every exec request's command line, and an EMPTY PATH for
// exec requests: a lookup that started any program besides the shell would find nothing. As in stages.cjs, every
// assertion is on what a person would see, or on what the server saw.
"use strict";

const fs = require("node:fs");
const { App, KEYCHAIN_BUTTON, assert, sleep, spread, typingLatency, until } = require("./lib.cjs");

const MARKER = "# webssh-suggest";

/** The exec requests the server has seen: which connection sent each ("3 <command>"), and the command line. */
function execEntries(sug) {
	let text = "";
	try {
		text = fs.readFileSync(sug.execLog, "utf8");
	} catch {
		return [];
	}
	return text
		.split("\n")
		.filter(Boolean)
		.map(line => ({ connection: line.slice(0, line.indexOf(" ")), command: line.slice(line.indexOf(" ") + 1) }));
}

/** The command lines of the exec requests the server has seen (line breaks in one are written as \n). */
function execLog(sug) {
	return execEntries(sug).map(entry => entry.command);
}

/** Opens Settings, sets the Autocomplete switch, and closes them again. */
async function setAutocomplete(app, on) {
	const { page } = app;
	await page.keyboard.press("Control+,");
	const settings = page.locator("dialog.settings");
	await settings.waitFor();
	const toggle = settings.getByRole("switch", { name: "Autocomplete" });
	if (on) await toggle.check();
	else await toggle.uncheck();
	await page.keyboard.press("Escape");
	await settings.waitFor({ state: "detached" });
	await app.focusTerminal();
}

/** Types a command line, presses Tab and waits well past the lookup delay. */
async function typeAndWait(app, line) {
	await app.page.keyboard.type(line, { delay: 30 });
	await app.page.keyboard.press("Tab");
	await sleep(1200);
}

/** The grey text after the cursor, or "" when there is none. */
async function ghost(page) {
	const element = page.locator(".pane:not([hidden]) .assist-ghost");
	return (await element.count()) ? (await element.innerText()).trim() : "";
}

/** Measures typing at the prompt (the line is cleared after) and records it as a measurement. */
async function measureTyping(env, app, label) {
	const text = "git status --short";
	const { keys, reads } = await typingLatency(app.page, text);
	await clearLine(app);
	const painted = spread(keys.map(key => key.painted));
	const drawn = spread(keys.map(key => key.drawn));
	env.numbers[`typing latency, ${label}`] = `keydown to echo painted: median ${painted.median.toFixed(1)} ms, p95 ${painted.p95.toFixed(1)} ms (drawn: median ${drawn.median.toFixed(1)} ms) over ${keys.length} keys; ${reads} layout reads`;
	return { painted, reads, keys: keys.length };
}

/**
 * Whether the active terminal's cursor blinks (ssh/cursorBlink.ts switches an attribute on its element), watched for
 * two seconds after the pause that follows typing.
 */
async function cursorBlinks(page) {
	await sleep(1100);
	return page.evaluate(async () => {
		const host = window.shellSetuDebug.active().element;
		const seen = new Set();
		for (let i = 0; i < 20; i++) {
			seen.add(host.hasAttribute("data-cursor-off"));
			await new Promise(resolve => setTimeout(resolve, 100));
		}
		return seen.size === 2;
	});
}

/** Clears the shell's line (Ctrl+U goes to the shell) and waits for the prompt to stand alone. */
async function clearLine(app) {
	await app.page.keyboard.press("Control+u");
	await app.waitTerminal(/devsshd\$ $/);
}

async function control(base, route, method = "GET") {
	const response = await fetch(base + route, { method });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.status === 204 ? null : response.json();
}

/** Everything the page keeps or shows that could hold a secret. */
function kept(page) {
	return page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href, document.cookie, [...document.querySelectorAll("input, textarea")].map(field => field.value), document.body.innerText]));
}

module.exports = {
	async suggest(env, check) {
		const { sug } = env;
		const app = await App.open(env.browser, env.suggestBase);
		const { page } = app;
		await app.importIdentity(sug.file("id_ed25519"), sug.file("id_ed25519-cert.pub"));
		await app.connect("sug");
		await app.waitTerminal(/devsshd\$ $/);
		await app.focusTerminal();

		await check("ghost text from the server's history: typed, shown in grey, accepted with → and not run", async () => {
			await page.keyboard.type("git st", { delay: 30 });
			const shown = await until("the grey suggestion", async () => (await ghost(page)) === "atus" && "atus");
			await app.shot("19-suggest-ghost");
			await page.keyboard.press("ArrowRight");
			await app.waitTerminal(/devsshd\$ git status$/);
			assert((await ghost(page)) === "", `still grey: ${await ghost(page)}`);
			// Nothing ran: no output after the line, and git's own answer never came.
			await sleep(300);
			assert(/devsshd\$ git status$/.test(await app.terminal()), `the terminal: ${(await app.terminal()).slice(-200)}`);
			await clearLine(app);
			return `ghost "${shown}"`;
		});

		await check("every lookup is one fixed command string with the marker, its values on stdin; the history is read once", async () => {
			const lines = execLog(sug);
			const distinct = [...new Set(lines)];
			assert(lines.length >= 1 && distinct.length === 1, `the server saw: ${distinct.map(line => line.slice(0, 40)).join(" | ")}`);
			assert(distinct[0].startsWith("IFS= read -r m;") && distinct[0].endsWith(` ${MARKER}`), `the history lookup: ${distinct[0]}`);
			assert(lines.length === 1, `${lines.length} history lookups`);
			// What was typed is in no command line.
			assert(!lines.some(line => line.includes("git st")), "typed text reached a command line");
			return `${lines.length} lookup, ${distinct[0].length} bytes`;
		});

		await check("path completion from the server: ~/no offers notes/, Tab opens the list, Enter types the choice without running it", async () => {
			await page.keyboard.type("cat ~/no", { delay: 30 });
			await until("a path suggestion", async () => (await ghost(page)) === "tes/");
			await page.keyboard.press("Tab");
			const list = page.getByRole("listbox", { name: "Suggestions" });
			await list.waitFor();
			const options = await list.getByRole("option").allInnerTexts();
			assert(options.some(text => text.startsWith("notes/")) && options.some(text => text.startsWith("notes-link/")), `options: ${options.join(" | ")}`);
			assert((await list.getByRole("option", { selected: true }).count()) === 1, "no option is selected");
			const described = await page.evaluate(() => document.activeElement?.getAttribute("aria-activedescendant"));
			assert(described && (await page.locator(`[id="${described}"]`).count()) === 1, "the terminal's input does not name the chosen option");
			await app.shot("19-suggest-list");
			await page.keyboard.press("ArrowDown");
			await page.keyboard.press("ArrowUp");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/devsshd\$ cat ~\/notes\/$/);
			await sleep(300);
			assert(!/Is a directory/.test(await app.terminal()), "the command ran");
			await clearLine(app);
		});

		await check("an absolute path, and names with spaces typed escaped", async () => {
			await page.keyboard.type(`ls ${sug.root}/sp`, { delay: 20 });
			await until("the name with spaces", async () => (await ghost(page)) === "ace\\ name.txt");
			await page.keyboard.press("ArrowRight");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/space name\.txt'?\ndevsshd\$ $/);
		});

		await check("path lookups are not one per keystroke, and all are the same fixed string", async () => {
			const lines = execLog(sug);
			const paths = lines.filter(line => line.startsWith("[ -n \"$ZSH_VERSION\" ]"));
			const distinct = new Set(paths);
			assert(paths.length >= 2 && paths.length <= 4 && distinct.size === 1, `${paths.length} path lookups, ${distinct.size} different strings`);
			assert([...distinct][0].endsWith(` ${MARKER}`), "no marker");
			assert(!lines.some(line => /notes|space|cat |ls /.test(line)), "a typed value reached a command line");
			return `${paths.length} path lookups for ${"cat ~/no".length + `ls ${sug.root}/sp`.length} keystrokes`;
		});

		await check("autocomplete is off in the alternate screen (a full-screen program)", async () => {
			await app.run("printf '\\033[?1049h'; cat");
			await until("the alternate screen", () => page.evaluate(() => window.shellSetuDebug.active().term.buffer.active.type === "alternate"));
			await page.keyboard.type("git st", { delay: 30 });
			await sleep(500);
			assert((await ghost(page)) === "", `ghost text in the alternate screen: ${await ghost(page)}`);
			assert((await page.getByRole("listbox", { name: "Suggestions" }).count()) === 0, "a list in the alternate screen");
			await page.keyboard.press("Control+c");
			await app.run("printf '\\033[?1049l'");
			await app.waitTerminal(/devsshd\$ $/);
		});

		await check("Settings turn ghost text and autocomplete off, per browser", async () => {
			await page.keyboard.press("Control+,");
			const settings = page.locator("dialog.settings");
			await settings.waitFor();
			await settings.getByRole("switch", { name: "Ghost text" }).uncheck();
			await page.keyboard.press("Escape");
			await settings.waitFor({ state: "detached" });
			await app.focusTerminal();
			// A folder not looked up yet: with ghost text on, this would start a path lookup.
			const lookups = execEntries(sug).length;
			await page.keyboard.type("cat /var/l", { delay: 30 });
			await sleep(1200);
			assert(execEntries(sug).length === lookups, `looked up with ghost text off: ${execLog(sug).slice(lookups).join(" | ")}`);
			await clearLine(app);
			await page.keyboard.type("git st", { delay: 30 });
			await sleep(500);
			assert((await ghost(page)) === "", "ghost text while it is off");
			// With nothing grey on screen, Tab is the shell's: no list opens.
			await page.keyboard.press("Tab");
			await sleep(300);
			assert((await page.getByRole("listbox", { name: "Suggestions" }).count()) === 0, "Tab opened the list with nothing shown");
			await clearLine(app);
			const stored = await page.evaluate(() => JSON.parse(localStorage.getItem("shellsetu.settings.v1")));
			assert(stored.ghostText === false && stored.autocomplete === true, `stored: ${JSON.stringify(stored)}`);
			await page.keyboard.press("Control+,");
			await settings.waitFor();
			await settings.getByRole("switch", { name: "Ghost text" }).check();
			await settings.getByRole("switch", { name: "Autocomplete" }).uncheck();
			await page.keyboard.press("Escape");
			await app.focusTerminal();
			await page.keyboard.type("git st", { delay: 30 });
			await sleep(500);
			assert((await ghost(page)) === "", "ghost text with autocomplete off");
			await page.keyboard.press("Tab");
			await clearLine(app);
			await page.keyboard.press("Control+,");
			await settings.waitFor();
			await settings.getByRole("switch", { name: "Autocomplete" }).check();
			await page.keyboard.press("Escape");
		});

		await check("the history read from the server is in no browser storage", async () => {
			const storage = await kept(page);
			assert(!storage.includes("systemctl restart nginx") && !storage.includes("docker compose up"), "history lines are stored or shown");
		});

		await check("a service without a keychain: the shortcut is the shell's, unlisted and silent", async () => {
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+L");
			await sleep(500);
			assert((await page.locator("dialog.keychain-picker").count()) === 0, "a picker opened");
			assert((await page.locator(".toast").count()) === 0, `a toast: ${await page.locator(".toast").allInnerTexts()}`);
			await page.getByRole("button", { name: "Keyboard shortcuts" }).click();
			const sheet = page.locator("dialog.shortcuts-sheet");
			await sheet.waitFor();
			assert(!(await sheet.innerText()).includes("Keychain"), "the sheet lists the keychain's shortcut");
			await page.keyboard.press("Escape");
			await sheet.waitFor({ state: "detached" });
		});

		await check("a service without a keychain: a sudo prompt offers nothing and takes a typed password", async () => {
			await app.focusTerminal();
			await clearLine(app);
			await app.run("bin/fakesudo");
			await app.waitTerminal(/\[sudo\] password for root: $/);
			await sleep(500);
			assert((await page.locator(".assist-offer").count()) === 0, "an offer was shown");
			await page.keyboard.type(env.sugKeychain.password);
			await page.keyboard.press("Enter");
			await app.waitTerminal(/fakesudo: accepted\ndevsshd\$ $/);
		});

		await check("typing with suggestions shown: the echo is painted promptly, and no layout is read per key", async () => {
			await app.focusTerminal();
			await clearLine(app);
			const { painted, reads, keys } = await measureTyping(env, app, "autocomplete on");
			// Loopback: a few milliseconds, the echo drawn in the next frame. A frame due when a key comes (an animation, a
			// frame asked for in the key's event) makes Chromium hold the echo until it is drawn: then the median is 25 ms
			// and more (DeferRendererTasksAfterInput; ssh/cursorBlink.ts).
			assert(painted.median < 20 && painted.p95 < 250, env.numbers["typing latency, autocomplete on"]);
			// The grid's geometry is measured once and kept (suggest/assist.ts), not read on every key.
			assert(reads <= 2, `${reads} layout reads while typing ${keys} keys`);
			return env.numbers["typing latency, autocomplete on"];
		});

		await check("idle in a session, nothing animates: no frame is due when a key comes, so its echo is not held back", async () => {
			// The certificate's meter is on screen (it moves every second) and the cursor blinks (the default).
			assert((await page.locator(".meter").count()) > 0, "no certificate meter on screen");
			await sleep(2000);
			const running = await page.evaluate(() => document.getAnimations().filter(animation => animation.playState === "running").map(animation => `${animation.animationName || animation.transitionProperty} on ${animation.effect?.target?.className}`));
			assert(running.length === 0, `running while idle: ${running.join(" | ")}`);
			assert(await cursorBlinks(page), "the cursor does not blink");
			return "no animation or transition running; the cursor blinks";
		});

		await check("a program's cursor requests (DECSCUSR): a blinking one blinks with nothing animating, a steady one stays", async () => {
			await app.run("printf '\\033[5 q'");
			await app.waitTerminal(/devsshd\$ $/);
			await sleep(1200);
			const running = await page.evaluate(() => document.getAnimations().map(animation => animation.animationName || animation.transitionProperty));
			assert(running.length === 0, `running after ESC [ 5 q: ${running.join(" | ")}`);
			assert(await cursorBlinks(page), "ESC [ 5 q: the cursor does not blink");
			await app.run("printf '\\033[2 q'");
			await app.waitTerminal(/devsshd\$ $/);
			assert(!(await cursorBlinks(page)), "ESC [ 2 q: the cursor still blinks");
			await app.run("printf '\\033[0 q'");
			await app.waitTerminal(/devsshd\$ $/);
			assert(await cursorBlinks(page), "ESC [ 0 q: the setting's blink is not back");
			await clearLine(app);
		});

		await check("suggestions are computed well under a frame", async () => {
			const stats = await page.evaluate(() => window.shellSetuDebug.active().assist.stats);
			env.numbers["suggestion computation, slowest of " + stats.computeCount] = `${stats.computeMaxMs.toFixed(2)} ms`;
			assert(stats.computeCount > 10 && stats.computeMaxMs < 8, JSON.stringify(stats));
			return `${stats.computeCount} computations, slowest ${stats.computeMaxMs.toFixed(2)} ms`;
		});
		await app.expectClean();
		await app.close();
	},

	async suggestoff(env, check) {
		const { sug } = env;
		const app = await App.open(env.browser, env.suggestBase);
		const { page } = app;
		await app.importIdentity(sug.file("id_ed25519"), sug.file("id_ed25519-cert.pub"));
		// Off before the connection exists, so not even the first keystroke may read anything.
		await page.keyboard.press("Control+,");
		const settings = page.locator("dialog.settings");
		await settings.waitFor();
		const hint = (await settings.innerText()).replace(/\s+/g, " ");
		await settings.getByRole("switch", { name: "Autocomplete" }).uncheck();
		await page.keyboard.press("Escape");
		await app.connect("sug");
		await app.waitTerminal(/devsshd\$ $/);
		await app.focusTerminal();

		await check("the Autocomplete setting says what it does on the server", async () => {
			for (const wanted of ["opens extra channels on the same SSH connection", "fixed read-only command", "audit log records", "Off: nothing is read from the server"]) assert(hint.includes(wanted), `the setting does not say “${wanted}”: ${hint}`);
		});

		await check("with autocomplete off, typing, Tab and waiting open no exec request at all", async () => {
			const before = execEntries(sug).length;
			await typeAndWait(app, "git st");
			await clearLine(app);
			await typeAndWait(app, "cat ~/no");
			await clearLine(app);
			await typeAndWait(app, `ls ${sug.root}/`);
			await clearLine(app);
			assert((await ghost(page)) === "" && (await page.getByRole("listbox", { name: "Suggestions" }).count()) === 0, "something was suggested");
			const after = execEntries(sug).length;
			assert(after === before, `${after - before} exec requests reached the server`);
			return "0 exec requests";
		});

		await check("typing with autocomplete off: the echo is painted promptly, and nothing is read or rendered per key", async () => {
			const { painted, reads } = await measureTyping(env, app, "autocomplete off");
			assert(painted.median < 20 && painted.p95 < 250, env.numbers["typing latency, autocomplete off"]);
			assert(reads === 0, `${reads} layout reads with nothing to show`);
			return env.numbers["typing latency, autocomplete off"];
		});

		let connection = "";
		await check("switched on in the same session, lookups start", async () => {
			const before = execEntries(sug).length;
			await setAutocomplete(app, true);
			await page.keyboard.type("git st", { delay: 30 });
			await until("the grey suggestion", async () => (await ghost(page)) === "atus");
			await clearLine(app);
			await page.keyboard.type("cat ~/no", { delay: 30 });
			await until("a path suggestion", async () => (await ghost(page)) === "tes/");
			await clearLine(app);
			const added = execEntries(sug).slice(before);
			assert(added.length >= 2 && new Set(added.map(entry => entry.connection)).size === 1, `lookups: ${JSON.stringify(added.map(entry => entry.connection))}`);
			connection = added[0].connection;
			return `${added.length} lookups on connection ${connection}`;
		});

		await check("switched off mid-session, no further exec request reaches the server", async () => {
			await setAutocomplete(app, false);
			const before = execEntries(sug).length;
			await typeAndWait(app, "git st");
			await clearLine(app);
			await typeAndWait(app, "cat ~/lo");
			await clearLine(app);
			assert((await ghost(page)) === "", "ghost text while off");
			const added = execEntries(sug).slice(before);
			assert(added.length === 0, `${added.length} exec requests after switching off (connection ${connection})`);
			await setAutocomplete(app, true);
		});
		await app.expectClean();
		await app.close();
	},

	async keychainprompt(env, check) {
		const { base, vault, password } = env.sugKeychain;
		await control(vault, "/_admin/keychain?enabled=1", "POST");
		const app = await App.open(env.browser, base, { url: null });
		const { page } = app;
		const sent = [];
		page.on("request", request => sent.push(`${request.method()} ${request.url()}\n${request.postData() ?? ""}`));
		page.on("websocket", socket => sent.push(`WS ${socket.url()}\n`));
		await page.goto(`${base}/?debug=1`);
		await page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
		await page.locator(".account-text").waitFor({ timeout: 15000 });
		await page.getByRole("button", { name: KEYCHAIN_BUTTON }).waitFor({ timeout: 20000 });

		await check("an identity with a password is saved for sug from “Connect as…”", async () => {
			await app.host("sug").locator(".host-more").click();
			const menu = page.locator("dialog.connect-as");
			await menu.waitFor();
			await menu.locator(".login-options label", { hasText: "Password" }).click();
			await menu.locator("input[type=password]").fill(password);
			await menu.getByRole("checkbox", { name: "Save as an identity in my keychain" }).check();
			await menu.getByLabel("Label of the identity").fill("Sug root");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.answerHostKey();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
		});

		await check("a sudo password prompt offers the keychain, near the cursor; Esc dismisses the offer", async () => {
			await app.run("bin/fakesudo");
			await app.waitTerminal(/\[sudo\] password for root: $/);
			const offer = page.locator(".assist-offer");
			await offer.waitFor();
			const said = (await offer.innerText()).replace(/\s+/g, " ");
			assert(said.includes("Password prompt — Provide from Keychain"), `the offer: ${said}`);
			await sleep(250);
			await app.shot("19-keychain-offer");
			await page.keyboard.press("Escape");
			await offer.waitFor({ state: "detached" });
			// Esc did not reach the program as part of the password.
			await page.keyboard.press("Control+c");
			await app.waitTerminal(/devsshd\$ $/);
		});

		await check("the picker shows the server and the prompt, this server's identity first; the password is typed without Enter", async () => {
			const before = sent.length;
			await app.run("bin/fakesudo");
			await page.locator(".assist-offer").waitFor();
			await page.getByRole("button", { name: "Provide from Keychain" }).click();
			const picker = page.locator("dialog.keychain-picker");
			await picker.waitFor();
			const text = await picker.innerText();
			assert(/sug/.test(text) && /\[sudo\] password for root:/.test(text), `the picker: ${text}`);
			const options = await picker.getByRole("option").allInnerTexts();
			assert(options.length >= 1 && /Sug root/.test(options[0]) && /saved for this server/.test(options[0]), `options: ${options.join(" | ")}`);
			await sleep(250);
			await app.shot("19-keychain-picker");
			await page.keyboard.type("sug");
			await page.keyboard.press("Enter");
			await picker.waitFor({ state: "detached" });
			await sleep(500);
			assert(!/accepted|Sorry/.test(await app.terminal()), "Enter was pressed for the person");
			assert(!(await app.terminal()).includes(password), "the password is on the screen");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/fakesudo: accepted\n.*devsshd\$ $/s);
			// The password was fetched from Vault by a read, and sent in no request of this page.
			const later = sent.slice(before);
			assert(later.some(entry => new RegExp(`^GET ${vault}/v1/secret/data/shellsetu/[^/]+/identities/`).test(entry)), "the password was not fetched from Vault");
			assert(!later.some(entry => entry.includes(password)), `the password is in: ${later.filter(entry => entry.includes(password)).map(entry => entry.split("\n")[0]).join(", ")}`);
			assert(!(await kept(page)).includes(password), "the password is kept in storage, a field or the page");
			const counts = await control(vault, "/_admin/counts");
			assert(counts.tokensNotUsedToSign === 0, `Vault tokens left: ${JSON.stringify(counts)}`);
		});

		await check("the shortcut opens the picker at any time, saying no prompt was detected", async () => {
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+L");
			const picker = page.locator("dialog.keychain-picker");
			await picker.waitFor();
			assert(/No prompt detected/.test(await picker.innerText()), `the picker: ${await picker.innerText()}`);
			await page.keyboard.press("Escape");
			await picker.waitFor({ state: "detached" });
			await sleep(300);
			assert(/devsshd\$ $/.test(await app.terminal()), "something was typed");
		});

		/** Requests to Vault of any kind (a login included) since `from`. */
		const vaultRequests = from => sent.slice(from).filter(entry => entry.includes(vault));

		await check("at a shell prompt, choosing is refused at once: no question, and no Vault request at all", async () => {
			const before = sent.length;
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+L");
			const picker = page.locator("dialog.keychain-picker");
			await picker.waitFor();
			await page.keyboard.press("Enter");
			await picker.locator(".notice[data-tone=error]").waitFor();
			assert(/command line/.test(await picker.innerText()), `the picker: ${await picker.innerText()}`);
			assert((await picker.getByRole("alertdialog").count()) === 0, "the question was asked at a shell prompt");
			await sleep(1000);
			const asked = vaultRequests(before);
			assert(asked.length === 0, `Vault was asked: ${asked.map(entry => entry.split("\n")[0]).join(", ")}`);
			await page.keyboard.press("Escape");
			await picker.waitFor({ state: "detached" });
			await sleep(300);
			assert(/devsshd\$ $/.test(await app.terminal()), "something was typed");
		});

		await check("where no prompt is detected, Enter and Esc on the question cancel; Tab and Space type it", async () => {
			await app.run("bin/fakeagain");
			await app.waitTerminal(/Password \(again\): $/);
			await page.keyboard.press("Control+Shift+L");
			const picker = page.locator("dialog.keychain-picker");
			await picker.waitFor();
			assert(/No prompt detected/.test(await picker.innerText()), `the picker: ${await picker.innerText()}`);
			const question = picker.getByRole("alertdialog", { name: "No password prompt detected" });
			for (const key of ["Enter", "Escape"]) {
				const before = sent.length;
				// This server's identity is chosen: Enter asks the question; Cancel has the focus.
				await page.keyboard.press("Enter");
				await question.waitFor();
				assert(/type it anyway\?/.test(await question.innerText()), `the question: ${await question.innerText()}`);
				assert((await page.evaluate(() => document.activeElement?.textContent)) === "Cancel", "Cancel does not have the focus");
				await page.keyboard.press(key);
				await question.waitFor({ state: "detached" });
				await sleep(1000);
				const asked = vaultRequests(before);
				assert(asked.length === 0, `${key} on the question asked Vault: ${asked.map(entry => entry.split("\n")[0]).join(", ")}`);
				assert((await picker.locator(".notice[data-tone=error]").count()) === 0, `${key}: ${await picker.innerText()}`);
				assert(await picker.isVisible(), `${key} closed the picker`);
				assert(/Password \(again\): $/.test(await app.terminal()), `${key}: something was typed`);
			}
			await page.keyboard.press("Enter");
			await question.waitFor();
			await page.keyboard.press("Tab");
			assert((await page.evaluate(() => document.activeElement?.textContent)) === "Type it anyway", "Tab did not reach “Type it anyway”");
			await page.keyboard.press("Space");
			await picker.waitFor({ state: "detached" });
			// Typed without Enter: the person presses it.
			await page.keyboard.press("Enter");
			await app.waitTerminal(/fakeagain: accepted\n.*devsshd\$ $/s);
			assert(!(await app.terminal()).includes(password), "the password is on the screen");
		});

		await check("the shortcuts are in the sheet", async () => {
			await page.getByRole("button", { name: "Keyboard shortcuts" }).click();
			const dialog = page.locator("dialog.shortcuts-sheet");
			await dialog.waitFor();
			const sheet = (await dialog.innerText()).replace(/\s+/g, " ");
			await page.keyboard.press("Escape");
			assert(sheet.includes("Provide a password from the Keychain") && sheet.includes("Ctrl Shift L") && sheet.includes("Accept the grey suggestion"), "the shortcuts are not in the sheet");
		});
		await app.close();
	},
};
