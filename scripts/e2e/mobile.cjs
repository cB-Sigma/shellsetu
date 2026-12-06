// The phone layout (styles/mobile.css, components/Drawer.tsx, components/KeyBar.tsx) on Playwright's emulation of
// real phones, portrait and landscape: the drawer instead of the sidebar, the key bar's keys reaching the shell as
// typed keys, tabs, a dialog as a sheet, the terminal above an on-screen keyboard, touch targets, and no sideways
// scrolling anywhere. With E2E_SHOTS set, a screenshot of each stage per device is kept there.
"use strict";

const { devices } = require("playwright");
const { App, KEYCHAIN_BUTTON, assert, until } = require("./lib.cjs");

// E2E_PHONES=<name,...> runs only some of them.
const PHONES = (process.env.E2E_PHONES || "Pixel 7,Pixel 7 landscape,iPhone 15 Pro,iPhone 15 Pro landscape").split(",");
// E2E_TABLETS=<name,...> likewise; empty runs none.
const TABLETS = (process.env.E2E_TABLETS ?? "iPad Pro 11,iPad Pro 11 landscape").split(",").filter(Boolean);

/** Nothing reaches past the screen's right edge, and the page itself does not scroll sideways. */
async function noSidewaysScroll(page, where) {
	const overflow = await page.evaluate(() => {
		const width = innerWidth;
		const problems = [];
		if (document.documentElement.scrollWidth > width) problems.push(`page ${document.documentElement.scrollWidth} wide`);
		for (const selector of [".app", ".main", ".topbar", ".workspace", ".pane:not([hidden])", ".statusbar", ".keybar", "dialog[open]"]) {
			for (const element of document.querySelectorAll(selector)) {
				const box = element.getBoundingClientRect();
				if (box.width === 0) continue;
				if (box.left < -0.5 || box.right > width + 0.5) problems.push(`${selector} spans ${Math.round(box.left)}..${Math.round(box.right)}`);
			}
		}
		// Rows that are not meant to scroll sideways do not.
		for (const selector of [".main", ".topbar", ".workspace"]) {
			const element = document.querySelector(selector);
			if (element && element.scrollWidth > element.clientWidth + 1) problems.push(`${selector} scrolls sideways`);
		}
		return problems;
	});
	assert(overflow.length === 0, `${where}: ${overflow.join(", ")}`);
}

/** Every button a finger needs in the rows of the phone layout is at least 44 px each way. */
async function touchTargets(page) {
	const small = await page.evaluate(() =>
		[...document.querySelectorAll(".topbar button, .statusbar button, .keybar button, dialog.drawer[open] .host button")]
			.filter(button => button.getClientRects().length > 0)
			.map(button => ({ name: button.getAttribute("aria-label") || button.textContent.trim(), box: button.getBoundingClientRect() }))
			.filter(({ box }) => box.width < 43.5 || box.height < 43.5)
			.map(({ name, box }) => `${name} ${Math.round(box.width)}×${Math.round(box.height)}`),
	);
	assert(small.length === 0, `too small for a finger: ${small.join(", ")}`);
}

function keyBar(page) {
	return page.getByRole("toolbar", { name: "Terminal keys" });
}

async function tapKey(page, name) {
	await keyBar(page).getByRole("button", { name, exact: true }).tap();
}

/** Waits for an open dialog (the drawer, a sheet) to have slid in all the way: a tap on a moving button can miss. */
async function settled(page, selector) {
	await page.locator(`${selector}[open]`).waitFor();
	await until(`${selector} in place`, () => page.evaluate(css => document.querySelector(css)?.getAnimations().length === 0, `${selector}[open]`));
}

async function openDrawer(app) {
	const { page } = app;
	await page.getByRole("button", { name: "Hosts and settings", exact: true }).tap();
	await settled(page, "dialog.drawer");
}

/** A tap where a finger would make it: on the button scrolled into view, once nothing under it moves. */
async function tapButton(locator) {
	await locator.scrollIntoViewIfNeeded();
	await locator.tap();
}

/** Imports the identity from the drawer's identity card, with taps, waiting for the sheet like for the drawer. */
async function importFromDrawer(app, dev) {
	const { page } = app;
	await tapButton(page.locator("dialog.drawer .identity-import"));
	await settled(page, "dialog.identity-dialog");
	await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"), { tap: true });
}

/** Runs a command with real key events and waits for the shell's next prompt, so nothing is typed ahead of it. */
async function runToPrompt(app, command) {
	const prompts = async () => ((await app.terminal()).match(/^devsshd\$ /gm) ?? []).length;
	const before = await prompts();
	await app.page.keyboard.type(command);
	await app.page.keyboard.press("Enter");
	await until(`the prompt after ${command}`, async () => (await prompts()) > before && /devsshd\$ $/.test(await app.terminal()));
}

/** Text a keyboard inserts in one go (its clipboard, a word it composed), as Chromium's IME path delivers it. */
async function insertText(page, text) {
	const cdp = await page.context().newCDPSession(page);
	await cdp.send("Input.insertText", { text });
	await cdp.detach();
}

/** Calls Chromium's input methods in order, or all at once (`together`: they land in one task, as on a busy phone). */
async function inputMethod(page, calls, together = false) {
	const cdp = await page.context().newCDPSession(page);
	if (together) await Promise.all(calls.map(([method, params]) => cdp.send(method, params)));
	else for (const [method, params] of calls) await cdp.send(method, params);
	await cdp.detach();
}

const composition = text => ["Input.imeSetComposition", { text, selectionStart: text.length, selectionEnd: text.length }];
const commit = text => ["Input.insertText", { text }];
/** The keydown an Android keyboard sends before each of its actions ("Unidentified", keyCode 229). */
const key229 = type => ["Input.dispatchKeyEvent", { type, key: "Unidentified", windowsVirtualKeyCode: 229 }];
const enterKey = type => ["Input.dispatchKeyEvent", { type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 }];

/** A keyboard that commits other text over the word it is composing (its clipboard, a text expansion). */
const commitOver = (composing, committed) => page => inputMethod(page, [composition(composing), commit(committed)]);

/**
 * Text no key types, from the keyboard (`act`): the paste question comes, once. With Cancel the shell gets none of it
 * and the line is clean after; with Paste it runs once (with the next Enter, where the shell takes bracketed paste). `marker`: the text prints <marker>X and <marker>Y if it runs.
 */
async function asksOnce(app, act, marker, answer = "Cancel") {
	const { page } = app;
	await act(page);
	const question = page.locator("dialog[open]", { hasText: /^Paste \d+ lines/ });
	await question.waitFor();
	await page.waitForTimeout(300);
	const asked = await page.locator("dialog[open]", { hasText: /^Paste / }).count();
	assert(asked === 1, `the paste question came ${asked} times`);
	await question.getByRole("button", { name: answer, exact: true }).click();
	await question.waitFor({ state: "detached" });
	// A shell that takes bracketed paste runs the pasted lines with the next Enter.
	await app.focusTerminal();
	await page.keyboard.type(`echo after-${marker}`);
	await page.keyboard.press("Enter");
	await app.waitTerminal(new RegExp(`^after-${marker}$`, "m"));
	const text = await app.terminal();
	const runs = (text.match(new RegExp(`^${marker}X$`, "gm")) ?? []).length;
	if (answer === "Paste") assert(runs === 1, `the pasted text ran ${runs} times`);
	else assert(runs === 0, `the text ran ${runs} time(s) without a question`);
}

/** A word a keyboard composes and then commits (compositionstart, update, end), as most phone keyboards type. */
async function composeText(page, text) {
	const cdp = await page.context().newCDPSession(page);
	await cdp.send("Input.imeSetComposition", { text, selectionStart: text.length, selectionEnd: text.length });
	await cdp.send("Input.insertText", { text });
	await cdp.detach();
}

/** A tap on the middle of the terminal: it takes the keyboard. */
async function tapTerminal(app) {
	const { page } = app;
	const box = await page.locator(".pane:not([hidden]) .term-mount").boundingBox();
	await page.touchscreen.tap(box.x + box.width / 2, box.y + box.height / 2);
	await until("the terminal to have the keyboard", () => page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")));
}

/** One phone, from an empty page to a shell, the key bar, the drawer, tabs and a dialog. */
async function phone(env, check, name) {
	const { dev } = env;
	const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
	const app = await App.open(env.browser, env.base, { device: devices[name] });
	const { page } = app;
	// A phone whose step failed skips the rest: they would only fail after it.
	let failed = false;
	const step = async (text, run) => {
		if (!failed) failed = !(await check(`${name}: ${text}`, run));
	};

	await step("the phone layout: a menu button instead of the sidebar, no sideways scroll", async () => {
		await page.locator(".app[data-layout=mobile] .topbar").waitFor();
		assert((await page.locator("aside.sidebar").isVisible()) === false, "the sidebar shows outside the drawer");
		await noSidewaysScroll(page, "empty");
		await touchTargets(page);
		const { width, height } = page.viewportSize();
		await app.shot(`${slug}-1-empty`);
		return `${width}×${height}`;
	});

	await step("the drawer opens from the menu button with the keyboard inside it, Esc closes it and gives the focus back", async () => {
		const toggle = page.getByRole("button", { name: "Hosts and settings", exact: true });
		assert((await toggle.getAttribute("aria-expanded")) === "false", "aria-expanded is not false while closed");
		await openDrawer(app);
		assert((await toggle.getAttribute("aria-expanded")) === "true", "aria-expanded is not true while open");
		assert(await page.evaluate(() => document.querySelector("dialog.drawer").contains(document.activeElement)), "the focus is not in the drawer");
		await page.locator("dialog.drawer .host").first().waitFor();
		await noSidewaysScroll(page, "drawer");
		await touchTargets(page);
		await app.shot(`${slug}-2-drawer`);
		await page.keyboard.press("Escape");
		await page.locator("dialog.drawer[open]").waitFor({ state: "detached" }).catch(() => undefined);
		await until("the drawer to close", async () => !(await page.locator("dialog.drawer[open]").count()));
		assert(await page.evaluate(() => document.activeElement?.id === "drawer-toggle"), "the focus did not go back to the menu button");
	});

	await step("Connect as… in the drawer has the Port field, on screen, with Default port once another is typed; the Keychain is named there too", async () => {
		await openDrawer(app);
		const keychain = page.locator("dialog.drawer").getByRole("button", { name: KEYCHAIN_BUTTON });
		const keychainBox = await keychain.boundingBox();
		assert(keychainBox && keychainBox.height >= 43.5 && keychainBox.x + keychainBox.width <= page.viewportSize().width, `the Keychain button is at ${JSON.stringify(keychainBox)}`);
		assert((await keychain.innerText()).includes("Keychain"), "the Keychain button does not say so");
		await tapButton(app.host("dev").locator(".host-more"));
		const menu = page.locator("dialog.connect-as");
		const port = menu.getByLabel("Port");
		await port.waitFor();
		const box = await port.boundingBox();
		const width = page.viewportSize().width;
		assert(box && box.x >= 0 && box.x + box.width <= width && box.width >= 40, `the port field is at ${JSON.stringify(box)} in ${width}`);
		await port.tap();
		await port.fill("2222");
		await menu.getByRole("button", { name: "Default port" }).tap();
		assert((await port.inputValue()) === "", `after Default port the field holds ${await port.inputValue()}`);
		await noSidewaysScroll(page, "connect as");
		await app.shot(`${slug}-2b-connect-as`);
		await page.keyboard.press("Escape");
		await until("Connect as… to close", async () => !(await menu.count()) || !(await menu.isVisible()));
		if (await page.locator("dialog.drawer[open]").count()) await page.keyboard.press("Escape");
		await until("the drawer to close", async () => !(await page.locator("dialog.drawer[open]").count()));
	});

	await step("import the identity from the drawer, open dev: the drawer closes on the shell", async () => {
		await openDrawer(app);
		await importFromDrawer(app, dev);
		await tapButton(app.host("dev").locator(".host-main"));
		await app.answerHostKey();
		await app.waitConnected();
		await app.waitTerminal(/devsshd\$ $/);
		await until("the drawer to close", async () => !(await page.locator("dialog.drawer[open]").count()));
		await keyBar(page).waitFor();
	});

	await step("type a command with the key bar's | and -, run it, see its output", async () => {
		await tapTerminal(app);
		await page.keyboard.type("echo keybar ");
		await tapKey(page, "Pipe");
		await page.keyboard.type(" tr a");
		await tapKey(page, "Minus");
		await page.keyboard.type("z A");
		await tapKey(page, "Minus");
		await page.keyboard.type("Z");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^KEYBAR$/m);
		// The key bar kept the keyboard in the terminal.
		assert(await page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")), "a key of the bar took the focus");
		await noSidewaysScroll(page, "shell");
		await touchTargets(page);
		await app.shot(`${slug}-3-shell`);
	});

	await step("sticky Ctrl applies to the next typed key (Ctrl+U), the arrows recall history, Esc and Tab reach the shell", async () => {
		await page.keyboard.type("echo never");
		await tapKey(page, "Ctrl");
		const ctrl = keyBar(page).getByRole("button", { name: "Ctrl", exact: true });
		assert((await ctrl.getAttribute("aria-pressed")) === "true", "Ctrl does not show as on");
		const described = await ctrl.evaluate(button => document.getElementById(button.getAttribute("aria-describedby"))?.textContent);
		assert(described === "on for the next key", `Ctrl is described as ${described}`);
		await page.keyboard.type("u");
		await until("Ctrl to go off again", async () => (await ctrl.getAttribute("aria-pressed")) === "false");
		await page.keyboard.type("echo ctrl-$((3*4))");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^ctrl-12$/m);
		await tapKey(page, "Up arrow");
		await page.keyboard.press("Enter");
		await until("the command run again", async () => ((await app.terminal()).match(/^ctrl-12$/gm) ?? []).length === 2);
		// Left arrow and Home move the cursor; Esc then Tab do no harm to the line.
		await page.keyboard.type("cho moved");
		await tapKey(page, "Home");
		await page.keyboard.type("e");
		await tapKey(page, "End");
		await tapKey(page, "Left arrow");
		await tapKey(page, "Right arrow");
		await page.keyboard.type("-ok");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^moved-ok$/m);
		assert(!/^never/m.test(await app.terminal()), "Ctrl+U did not clear the line");
		// Esc, then b: back a word (readline's Meta-b); Alt+b from the bar does the same.
		await page.keyboard.type("echo world");
		await tapKey(page, "Esc");
		await page.keyboard.type("bhello-");
		await tapKey(page, "Alt");
		await page.keyboard.type("b");
		await page.keyboard.type("say-");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^say-hello-world$/m);
		// Tab completes a file name in the shell (in a folder of its own: other groups add files to the home folder).
		await runToPrompt(app, "mkdir -p tabcheck && echo tab-$((5*5)) > tabcheck/only-file.txt");
		await page.keyboard.type("cat tabcheck/on");
		await tapKey(page, "Tab");
		await until("the name completed", async () => /cat tabcheck\/only-file\.txt $/m.test(await app.terminal()));
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^tab-25$/m);
	});

	await step("Paste goes through the terminal's paste path", async () => {
		await page.evaluate(() => navigator.clipboard.writeText("echo pasted-$((6*7))"));
		await tapKey(page, "Paste");
		await until("the text typed", async () => /echo pasted-\$\(\(6\*7\)\)$/m.test(await app.terminal()));
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^pasted-42$/m);
		// A line break asks first, as it does for every paste.
		await page.evaluate(() => navigator.clipboard.writeText("echo a\necho b\n"));
		await tapKey(page, "Paste");
		const question = page.locator("dialog", { hasText: "Paste 2 lines" });
		await question.waitFor();
		await question.getByRole("button", { name: "Cancel" }).tap();
		await question.waitFor({ state: "detached" });
	});

	await step("text a phone keyboard inserts in one go: a line break asks like a paste, a word goes as typed, Ctrl applies to a composed letter", async () => {
		await tapTerminal(app);
		// The keyboard's own clipboard reaches the page as inserted text, not as a paste event.
		await insertText(page, "echo k\necho l\n");
		const question = page.locator("dialog", { hasText: "Paste 2 lines" });
		await question.waitFor();
		await question.getByRole("button", { name: "Cancel" }).tap();
		await question.waitFor({ state: "detached" });
		await tapTerminal(app);
		await insertText(page, "echo word-");
		await page.keyboard.type("typed");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^word-typed$/m);
		assert(!/^k$/m.test(await app.terminal()), "the cancelled text ran");
		// A whole word committed with Ctrl on goes as typed (Ctrl on its first letter could be Enter: m, j, o), and Ctrl
		// stays on for the next key.
		await page.keyboard.type("echo composed-");
		await tapKey(page, "Ctrl");
		await composeText(page, "make");
		await until("the word typed", async () => /echo composed-make$/.test(await app.terminal()));
		assert((await keyBar(page).getByRole("button", { name: "Ctrl", exact: true }).getAttribute("aria-pressed")) === "true", "Ctrl went off with a word");
		await composeText(page, "u");
		const ctrl = keyBar(page).getByRole("button", { name: "Ctrl", exact: true });
		await until("Ctrl to go off again", async () => (await ctrl.getAttribute("aria-pressed")) === "false");
		await page.keyboard.type("echo composed-ok");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^composed-ok$/m);
		assert(!/^composed-make/m.test(await app.terminal()), "Ctrl+U from a composed letter did not clear the line");
	});

	await step("a composition that commits text no key types (a clipboard over a word being composed) asks like a paste, with Ctrl on too", async () => {
		await tapTerminal(app);
		await asksOnce(app, commitOver("ec", "echo C2X\necho C2Y\n"), "C2");
		await asksOnce(app, commitOver("echo C3X\necho C3Y\n", "echo C3X\necho C3Y\n"), "C3");
		// Shaped like a terminal's reply (OSC, DCS) with line breaks inside: readline would take Esc ] as Meta, then run.
		await asksOnce(app, commitOver("ec", "\x1b]0;x\necho O1X\necho O1Y\n\x07"), "O1");
		await asksOnce(app, commitOver("ec", "\x1bP\recho O2X\recho O2Y\r\x1b\\"), "O2");
		await tapKey(page, "Ctrl");
		await asksOnce(app, commitOver("x", "xecho C4X\necho C4Y\n"), "C4");
		const ctrl = keyBar(page).getByRole("button", { name: "Ctrl", exact: true });
		assert((await ctrl.getAttribute("aria-pressed")) === "false", "Ctrl is still on after the paste");
		// Paste, with Ctrl on: the text runs once.
		await tapKey(page, "Ctrl");
		await asksOnce(app, commitOver("x", "echo C5X\necho C5Y\n"), "C5", "Paste");
	});

	await step("an Android keyboard's keydown (229) just before it commits such text, and a hardware Enter in the middle of one: asked once, nothing sent around it", async () => {
		await tapTerminal(app);
		// xterm.js looks at its textarea after a 229 keydown: there it finds the committed text before its composition does.
		const android = marker => page => inputMethod(page, [key229("rawKeyDown"), composition("e"), commit(`echo ${marker}X\necho ${marker}Y\n`), key229("keyUp")], true);
		await asksOnce(app, android("K1"), "K1");
		await asksOnce(app, android("K2"), "K2", "Paste");
		// A word committed the same way is typed as it is.
		await inputMethod(page, [key229("rawKeyDown"), composition("e"), commit("echo"), key229("keyUp")], true);
		await until("the word typed", async () => /devsshd\$ echo$/.test(await app.terminal()));
		await page.keyboard.type(" plain-word");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^plain-word$/m);
		// Enter while the text is still being composed: xterm.js sends the composition at once.
		const enter = marker => async page => {
			await inputMethod(page, [composition(`echo ${marker}X\necho ${marker}Y`)]);
			await inputMethod(page, [enterKey("rawKeyDown"), enterKey("keyUp")]);
			await inputMethod(page, [commit(`echo ${marker}X\necho ${marker}Y`)]).catch(() => undefined);
		};
		await asksOnce(app, enter("K3"), "K3");
	});

	await step("with the on-screen keyboard up the terminal shrinks above it and the status bar steps aside", async () => {
		const before = await page.evaluate(() => window.shellSetuDebug.active().term.rows);
		await tapTerminal(app);
		const full = page.viewportSize();
		// Chromium's emulation has no keyboard: a shorter layout at the same width is what Android shows with one.
		await page.setViewportSize({ width: full.width, height: full.height - 150 });
		await until("data-keyboard", () => page.evaluate(() => document.documentElement.dataset.keyboard === "open"));
		const rows = await until("the terminal to refit", async () => {
			const now = await page.evaluate(() => window.shellSetuDebug.active().term.rows);
			return now < before && now;
		});
		assert(!(await page.locator(".statusbar").isVisible()), "the status bar still takes a row");
		const bar = await keyBar(page).boundingBox();
		assert(bar.y + bar.height <= full.height - 150 + 0.5, "the key bar is under the keyboard");
		await app.shot(`${slug}-4-keyboard`);
		await page.setViewportSize(full);
		await until("the status bar back", () => page.locator(".statusbar").isVisible());
		return `${before} rows, ${rows} with the keyboard`;
	});

	await step("a second tab from the drawer, then back with the tab strip", async () => {
		await openDrawer(app);
		await page.getByRole("button", { name: "Open files on dev", exact: true }).tap();
		await app.waitConnected();
		await page.locator(".pane:not([hidden]) .file-row").first().waitFor();
		await until("the drawer to close", async () => !(await page.locator("dialog.drawer[open]").count()));
		assert((await app.tabs()).join() === "terminal:dev,files:dev", `tabs: ${await app.tabs()}`);
		await noSidewaysScroll(page, "files");
		await app.shot(`${slug}-5-files`);
		await app.tab("terminal", "dev").tap();
		await until("the terminal in front", async () => (await page.locator(".tab[aria-selected=true]").getAttribute("data-kind")) === "terminal");
		await keyBar(page).waitFor();
	});

	await step("a dialog is a sheet across the screen", async () => {
		await openDrawer(app);
		await page.locator("dialog.drawer").getByRole("button", { name: "Settings", exact: true }).tap();
		const dialog = page.locator("dialog.settings");
		await dialog.waitFor();
		await until("the sheet in place", () => page.evaluate(() => document.querySelector("dialog.settings").getAnimations().length === 0));
		const box = await dialog.boundingBox();
		const { width, height } = page.viewportSize();
		assert(Math.abs(box.width - width) < 1 && box.x < 1, `the dialog is ${box.width} wide at ${box.x} on a ${width} screen`);
		assert(Math.abs(box.y + box.height - height) < 1.5, `the dialog ends at ${box.y + box.height}, the screen at ${height}`);
		await dialog.getByRole("radio", { name: "Off" }).first().waitFor();
		await noSidewaysScroll(page, "settings");
		await app.shot(`${slug}-6-settings`);
		await dialog.getByRole("button", { name: "Close settings" }).tap();
		await dialog.waitFor({ state: "detached" });
	});

	if (!failed) await app.expectClean();
	await app.close();
}

/**
 * An iOS keyboard: it leaves the layout as it is and only the visual viewport gets shorter (Chromium's emulation has
 * neither). `height` null takes it away again.
 */
async function iosKeyboard(page, height) {
	await page.evaluate(covered => {
		const visual = window.visualViewport;
		if (covered === null) delete visual.height;
		else Object.defineProperty(visual, "height", { configurable: true, get: () => window.innerHeight - covered });
		visual.dispatchEvent(new Event("resize"));
	}, height);
}

/** A tablet: the desktop layout, with the key bar (a touch screen) above an iOS keyboard. */
async function tablet(env, check, name) {
	const { dev } = env;
	const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
	const app = await App.open(env.browser, env.base, { device: devices[name] });
	const { page } = app;
	let failed = false;
	const step = async (text, run) => {
		if (!failed) failed = !(await check(`${name}: ${text}`, run));
	};

	await step("the desktop layout with the key bar", async () => {
		await page.locator("aside.sidebar").waitFor();
		assert((await page.locator(".app[data-layout=mobile], .topbar").count()) === 0, "the phone layout on a tablet");
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"), { tap: true });
		await tapButton(app.host("dev").locator(".host-main"));
		await app.answerHostKey();
		await app.waitConnected();
		await app.waitTerminal(/devsshd\$ $/);
		await keyBar(page).waitFor();
		await tapTerminal(app);
		await page.keyboard.type("echo tablet ");
		await tapKey(page, "Pipe");
		await page.keyboard.type(" wc -w");
		await page.keyboard.press("Enter");
		await app.waitTerminal(/^\s*1$/m);
		await noSidewaysScroll(page, "tablet");
		await app.shot(`${slug}-1-shell`);
		const { width, height } = page.viewportSize();
		return `${width}×${height}`;
	});

	await step("with the iOS keyboard up the key bar stays above it and the terminal shrinks", async () => {
		const before = await page.evaluate(() => window.shellSetuDebug.active().term.rows);
		const { height } = page.viewportSize();
		const covered = Math.round(height * 0.4);
		await iosKeyboard(page, covered);
		await until("data-keyboard", () => page.evaluate(() => document.documentElement.dataset.keyboard === "open"));
		const rows = await until("the terminal to refit", async () => {
			const now = await page.evaluate(() => window.shellSetuDebug.active().term.rows);
			return now < before && now;
		});
		const bar = await keyBar(page).boundingBox();
		assert(bar.y + bar.height <= height - covered + 0.5, `the key bar ends at ${bar.y + bar.height}, the keyboard starts at ${height - covered}`);
		await app.shot(`${slug}-2-keyboard`);
		await iosKeyboard(page, null);
		await until("the key bar back at the bottom", async () => {
			const box = await keyBar(page).boundingBox();
			return box.y + box.height > height - covered + 1;
		});
		return `${before} rows, ${rows} with the keyboard`;
	});

	if (!failed) await app.expectClean();
	await app.close();
}

module.exports = {
	async mobile(env, check) {
		for (const name of PHONES) await phone(env, check, name);
		for (const name of TABLETS) await tablet(env, check, name);

		await check("a narrow window with a mouse: the phone layout, no key bar, and the shortcuts work (not behind the drawer)", async () => {
			const { dev } = env;
			const app = await env.open({ viewport: { width: 680, height: 900 } });
			const { page } = app;
			await page.locator(".app[data-layout=mobile] .topbar").waitFor();
			await page.getByRole("button", { name: "Hosts and settings", exact: true }).click();
			await settled(page, "dialog.drawer");
			await page.locator("dialog.drawer .identity-import").click();
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.connect("dev");
			await app.waitTerminal(/devsshd\$ $/);
			assert((await page.locator(".keybar").count()) === 0, "a key bar without a touch screen");
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+K");
			await page.locator("dialog.palette").waitFor();
			await page.keyboard.press("Escape");
			await page.locator("dialog.palette").waitFor({ state: "detached" });
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+F");
			await page.locator(".findbar").waitFor();
			await page.keyboard.press("Escape");
			await page.locator(".findbar").waitFor({ state: "detached" });
			await app.run("echo mouse-$((2*21))");
			await app.waitTerminal(/^mouse-42$/m);
			await noSidewaysScroll(page, "mouse");
			await app.shot("mouse-680-1-shell");
			// Behind the open drawer the app's shortcuts wait, as behind a dialog.
			await page.getByRole("button", { name: "Hosts and settings", exact: true }).click();
			await settled(page, "dialog.drawer");
			await page.keyboard.press("Control+Shift+K");
			await page.waitForTimeout(300);
			assert((await page.locator("dialog.palette").count()) === 0, "the palette opened behind the drawer");
			await app.shot("mouse-680-2-drawer");
			await page.keyboard.press("Escape");
			await until("the drawer to close", async () => !(await page.locator("dialog.drawer[open]").count()));
			await app.expectClean();
			await app.close();
		});

		await check("on a desktop the key bar is off and the sidebar is in place; the setting turns the key bar on", async () => {
			const app = await env.connected();
			const { page } = app;
			assert(await page.locator("aside.sidebar").isVisible(), "no sidebar");
			assert((await page.locator(".topbar, .keybar").count()) === 0, "phone parts on the desktop");
			await page.getByRole("button", { name: "Settings", exact: true }).click();
			const dialog = page.locator("dialog.settings");
			await dialog.locator("label", { hasText: /^On$/ }).first().waitFor();
			await dialog.getByRole("radiogroup", { name: "Key bar" }).getByText("On", { exact: true }).click();
			await page.keyboard.press("Escape");
			await keyBar(page).waitFor();
			await app.focusTerminal();
			await page.keyboard.type("echo desk");
			await keyBar(page).getByRole("button", { name: "Tilde" }).click();
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^desk~$/m);
			// An input method on a desktop commits the same way.
			await app.focusTerminal();
			await asksOnce(app, commitOver("ec", "echo D2X\necho D2Y\n"), "D2");
			// Alt+click moves the shell's cursor (xterm.js sends a run of arrows): no paste question.
			await app.focusTerminal();
			await page.keyboard.type("echo ab_cd");
			// Measure where the cursor is only once the shell has echoed the line.
			await app.waitTerminal(/echo ab_cd$/);
			const cell = await page.evaluate(() => {
				const { term, element } = window.shellSetuDebug.active();
				const box = element.querySelector(".xterm-screen").getBoundingClientRect();
				const { cursorX, cursorY } = term.buffer.active;
				return { x: box.x + (cursorX - 3 + 0.5) * (box.width / term.cols), y: box.y + (cursorY + 0.5) * (box.height / term.rows) };
			});
			await page.keyboard.down("Alt");
			await page.mouse.click(cell.x, cell.y);
			await page.keyboard.up("Alt");
			await page.keyboard.type("X");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^abX_cd$/m);
			assert((await page.locator("dialog[open]", { hasText: /Paste/ }).count()) === 0, "Alt+click asked like a paste");
			await app.expectClean();
			await app.close();
		});
	},
};
