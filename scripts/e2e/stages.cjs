// The checks, in groups that each start from a fresh browser context. Every assertion is on what a person would
// see: text in the page, the terminal's buffer, toasts, the status bar.
"use strict";

const childProcess = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { assert, fingerprint, sha256File, sleep, until, writeRandomFile } = require("./lib.cjs");

const MiB = 1024 * 1024;

module.exports = {
	async load(env, check) {
		const app = await env.open();
		const { page } = app;
		await check("the app loads under the real Content-Security-Policy", async () => {
			const headers = app.response.headers();
			const csp = headers["content-security-policy"] || "";
			assert(csp.includes("script-src 'self' 'wasm-unsafe-eval'") && csp.includes("connect-src 'self'") && csp.includes("frame-ancestors 'none'"), `unexpected policy: ${csp}`);
			await page.locator(".sidebar h1").waitFor();
			assert((await page.locator(".host").count()) === 3, "the host list does not show the three targets");
			return csp.split(";")[1].trim();
		});
		await check("the SSH client (ssh.wasm) loads and reports its version", async () => {
			await page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });
			const version = await page.evaluate(() => globalThis.webssh.version);
			assert(typeof version === "string" && version !== "", "webssh.version is empty");
			return `client ${version}`;
		});
		await check("the download service worker registers and controls the page", async () => {
			const state = await page.evaluate(async () => (await navigator.serviceWorker.ready).active?.state);
			assert(state === "activated" || state === "activating", `service worker is ${state}`);
		});
		await check("no console errors and no policy violations on load", () => app.expectClean());
		await check("under another host name every route answers 421, except /health", async () => {
			// The server's PUBLIC_HOST is the address the suite opens, so these are the answers a DNS-rebinding page gets.
			const status = async (route, headers) => (await fetch(env.base + route, { headers })).status;
			const got = {};
			for (const route of ["/", "/stream-sw.js", "/ssh.wasm", "/api/v1/targets", "/api/v1/relay?target=dev", "/health"]) got[route] = await rawStatus(env.base, route, "evil.example");
			const wanted = { "/": 421, "/stream-sw.js": 421, "/ssh.wasm": 421, "/api/v1/targets": 421, "/api/v1/relay?target=dev": 421, "/health": 200 };
			assert(JSON.stringify(got) === JSON.stringify(wanted), `under Host evil.example: ${JSON.stringify(got)}`);
			assert((await status("/api/v1/relay?target=dev", { Origin: "https://evil.example" })) === 403, "the relay answered another site's origin");
			assert((await status("/api/v1/relay?target=dev")) === 200, "the relay's probe did not answer 200 for a known server");
			assert((await status("/api/v1/relay?target=nope")) === 404, "the relay's probe did not answer 404 for an unknown server");
		});
		await app.shot("01-loaded");
		await app.close();

		await check("cold load: what crosses the network before the SSH client is ready", async () => {
			const cold = await env.open({ url: null });
			const client = await cold.context.newCDPSession(cold.page);
			await client.send("Network.enable");
			const sizes = new Map();
			const encodings = new Map();
			client.on("Network.responseReceived", event => encodings.set(event.requestId, { url: event.response.url, encoding: event.response.headers["content-encoding"] || event.response.headers["Content-Encoding"] || "" }));
			client.on("Network.loadingFinished", event => sizes.set(event.requestId, event.encodedDataLength));
			const started = Date.now();
			await cold.page.goto(`${env.base}/?debug=1`);
			await cold.page.locator(".engine[data-status=ready]").waitFor({ timeout: 30000 });
			const ms = Date.now() - started;
			const layoutShift = await cold.page.evaluate(
				() =>
					new Promise(resolve => {
						let total = 0;
						new PerformanceObserver(list => {
							for (const entry of list.getEntries()) if (!entry.hadRecentInput) total += entry.value;
						}).observe({ type: "layout-shift", buffered: true });
						setTimeout(() => resolve(total), 600);
					}),
			);
			// A preload the page then fetches differently would be downloaded twice; Chromium warns after a few seconds.
			await sleep(3500);
			const unused = cold.warnings.filter(text => /preload/i.test(text));
			assert(unused.length === 0, `a preload hint was not used: ${unused[0]}`);
			let total = 0;
			let wasm = 0;
			let script = 0;
			for (const [id, bytes] of sizes) {
				total += bytes;
				const url = encodings.get(id)?.url ?? "";
				if (url.includes("ssh.wasm")) wasm = bytes;
				if (/\/assets\/index-[^/]+\.js$/.test(url)) script = bytes;
			}
			const wasmEncoding = [...encodings.values()].find(entry => entry.url.includes("ssh.wasm"))?.encoding;
			env.numbers["cold load"] = `${ms} ms to client ready; ${(total / 1024).toFixed(0)} KiB transferred in ${sizes.size} requests (ssh.wasm ${(wasm / 1024).toFixed(0)} KiB${wasmEncoding ? ` ${wasmEncoding}` : ""}, main script ${(script / 1024).toFixed(0)} KiB); layout shift ${layoutShift.toFixed(3)}`;
			await cold.close();
			assert(layoutShift < 0.05, `the page shifts while loading (cumulative layout shift ${layoutShift.toFixed(3)})`);
			return env.numbers["cold load"];
		});
	},

	async identity(env, check) {
		const app = await env.open();
		const { page } = app;
		const { dev } = env;
		await check("importing the key and certificate shows the real fingerprint, principal and expiry", async () => {
			const dialog = await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"), { use: false });
			await dialog.locator(".facts").waitFor();
			const facts = await dialog.locator(".facts").innerText();
			const publicKey = await page.evaluate(async key => (await globalThis.webssh.inspectIdentity({ privateKey: key })).publicKey, fs.readFileSync(dev.file("id_ed25519"), "utf8"));
			const keyFingerprint = fingerprint(publicKey);
			assert(facts.includes(keyFingerprint), `the dialog does not show ${keyFingerprint}: ${facts}`);
			assert(facts.includes(fingerprint(fs.readFileSync(dev.file("ca.pub"), "utf8"))), "the CA fingerprint is not shown");
			assert(/devsshd-user/.test(facts) && /root/.test(facts) && /Expires in (5[89]m|1h 00m)/.test(facts), `key id, principal or validity missing: ${facts}`);
			await app.shot("02-identity-dialog");
			await dialog.getByRole("button", { name: "Use identity" }).click();
			await dialog.waitFor({ state: "detached" });
			const card = await page.locator(".identity").innerText();
			assert(/devsshd-user/.test(card) && /ED25519/.test(card) && /root/.test(card) && /Expires in (59|58)m/.test(card), `identity card: ${card}`);
			assert(card.includes(keyFingerprint.slice(7, 13)), "the card does not show the start of the fingerprint");
			return keyFingerprint;
		});
		await check("a public key in the certificate slot is explained, not accepted", async () => {
			await page.getByRole("button", { name: "Replace identity" }).click();
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.locator("input[type=file]").nth(1).setInputFiles(dev.file("ca.pub"));
			await dialog.locator(".notice[data-tone=error]", { hasText: "is a public key" }).waitFor();
			await page.keyboard.press("Escape");
			await dialog.waitFor({ state: "detached" });
		});
		await app.shot("02-identity-card");
		await app.expectClean();
		await app.close();
	},

	async connect(env, check) {
		const app = await env.open();
		const { page } = app;
		const { dev } = env;
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
		await check("connecting shows the steps and asks about the host key with the fingerprint of host.pub", async () => {
			await app.host("dev").locator(".host-main").click();
			await page.locator(".connect-card .steps").waitFor();
			const dialog = page.locator("dialog", { hasText: "Trust dev?" });
			await dialog.waitFor();
			const text = await dialog.innerText();
			assert(text.includes(dev.hostFingerprint()), `the dialog does not show ${dev.hostFingerprint()}: ${text}`);
			const steps = await page.locator(".steps li").evaluateAll(items => items.map(item => `${item.textContent.trim()}:${item.dataset.status}`));
			assert(steps[0].endsWith(":done") && steps[1].endsWith(":done") && /Verifying host.*:current/.test(steps[2]) && steps[3].endsWith(":pending"), `steps: ${steps.join(", ")}`);
			await app.shot("03-host-key-question");
			return dev.hostFingerprint();
		});
		await check("accepting the key gives a shell; the status bar shows Connected, user@host, latency and size", async () => {
			await page.getByRole("button", { name: "Trust and connect" }).click();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await app.terminal()).includes("devsshd: a development SSH server"), "the server's banner is not in the terminal");
			const bar = await until("latency in the status bar", async () => {
				const text = await app.statusBar();
				return /\d+ ms/.test(text) ? text : null;
			});
			assert(/Connected/.test(bar) && /root@dev/.test(bar) && /\d+×\d+/.test(bar), `status bar: ${bar}`);
			assert(/Cert (59|58)m/.test(bar), `no certificate countdown in the status bar: ${bar}`);
			await app.shot("03-connected");
			return bar.replace(/\s+/g, " ");
		});
		await check("the status bar marks the session post-quantum: devsshd agreed on mlkem768x25519-sha256", async () => {
			const mark = page.locator(".statusbar .key-exchange");
			const text = (await mark.innerText()).trim();
			const title = (await mark.getAttribute("title")) ?? "";
			assert(text === "Post-quantum" && (await mark.getAttribute("data-post-quantum")) === "true", `key exchange mark: ${text}`);
			assert(/^Key exchange: mlkem768x25519-sha256 \(post-quantum/.test(title) && /Host key: ssh-ed25519/.test(title) && /Cipher/.test(title), `key exchange details: ${title}`);
			return title.split("\n")[0];
		});
		await check("the terminal has keyboard focus after connecting", async () => {
			assert(await page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")), "focus is not in the terminal");
		});
		await app.expectClean();
		await app.close();
	},

	async terminal(env, check) {
		const app = await env.connected();
		const { page } = app;
		await check("typed commands run: echo with arithmetic", async () => {
			await app.run("echo hello-$((6*7))");
			await app.waitTerminal(/^hello-42$/m);
		});
		await check("colours reach the terminal's cells", async () => {
			await app.run("printf '\\033[31mred\\033[0m \\033[1;32mgreen\\033[0m\\n'");
			await app.waitTerminal(/^red green$/m);
			const colours = await page.evaluate(() => {
				const buffer = window.shellSetuDebug.active().term.buffer.active;
				for (let i = buffer.length - 1; i >= 0; i--) {
					const line = buffer.getLine(i);
					if (line.translateToString(true) === "red green") return { red: line.getCell(0).getFgColor(), green: line.getCell(4).getFgColor(), bold: line.getCell(4).isBold() };
				}
				return null;
			});
			assert(colours && colours.red === 1 && colours.green === 2 && colours.bold, `cell colours: ${JSON.stringify(colours)}`);
		});
		const sizeInBar = async () => (await app.statusBar()).match(/(\d+)×(\d+)/).slice(1).map(Number);
		await check("stty size matches the status bar", async () => {
			const [cols, rows] = await sizeInBar();
			await app.run("stty size");
			await app.waitTerminal(new RegExp(`^${rows} ${cols}$`, "m"));
			return `${cols}×${rows}`;
		});
		await check("resizing the window resizes the remote terminal", async () => {
			const before = await sizeInBar();
			await page.setViewportSize({ width: 1100, height: 700 });
			const [cols, rows] = await until("a smaller size in the status bar", async () => {
				const now = await sizeInBar();
				return now[0] < before[0] && now[1] < before[1] ? now : null;
			});
			await app.run("clear; stty size");
			await app.waitTerminal(new RegExp(`^${rows} ${cols}$`, "m"));
			await page.setViewportSize({ width: 1440, height: 900 });
			await until("the old size back", async () => (await sizeInBar()).join() === before.join());
			return `${before.join("×")} → ${cols}×${rows} → ${before.join("×")}`;
		});
		await check("pasting goes through the terminal's paste path (bracketed in bash)", async () => {
			await app.focusTerminal();
			await page.evaluate(() => navigator.clipboard.writeText("echo pasted-$((40+2))"));
			await page.keyboard.press("Control+Shift+V");
			await app.waitTerminal(/devsshd\$ echo pasted-\$\(\(40\+2\)\)$/);
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^pasted-42$/m);
		});
		await check("the find bar finds text in the scrollback", async () => {
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+F");
			const find = page.locator(".findbar");
			await find.locator("input").fill("pasted-42");
			await find.locator(".find-count", { hasText: /^\d+ of \d+$/ }).waitFor();
			const count = await find.locator(".find-count").innerText();
			await find.locator("input").fill("no-such-text-anywhere");
			await find.locator(".find-count", { hasText: "No results" }).waitFor();
			await app.shot("04-find");
			await page.keyboard.press("Escape");
			await find.waitFor({ state: "detached" });
			assert(await page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")), "focus did not return to the terminal");
			return count;
		});
		await check("pasting several lines asks first, showing them; Paste runs them", async () => {
			await app.run("clear");
			await app.focusTerminal();
			await page.evaluate(() => navigator.clipboard.writeText("echo first-$((1+1))\necho second-$((2+2))\n"));
			await page.keyboard.press("Control+Shift+V");
			const dialog = page.locator("dialog", { hasText: "Paste 2 lines into root@dev?" });
			await dialog.waitFor();
			const preview = await dialog.locator(".confirm-preview").innerText();
			assert(preview === "echo first-$((1+1))⏎\necho second-$((2+2))⏎", `preview: ${JSON.stringify(preview)}`);
			assert(!/first-2/.test(await app.terminal()), "the text reached the shell before the answer");
			await app.shot("05-paste-confirm");
			await dialog.getByRole("button", { name: "Paste", exact: true }).click();
			// bash takes a paste as one block (bracketed paste) and waits for Enter.
			await app.waitTerminal(/echo second-\$\(\(2\+2\)\)/);
			assert(await page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")), "the terminal did not get the keyboard back");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^first-2$/m);
			await app.waitTerminal(/^second-4$/m);
		});
		await check("cancelling a paste sends nothing; Esc in a paste always asks", async () => {
			await app.run("clear");
			await app.waitTerminal(/^devsshd\$ $/);
			const question = page.locator("dialog", { hasText: /Paste \d+ lines? into root@dev\?/ });
			await page.evaluate(() => navigator.clipboard.writeText("echo never-$((3+3))\necho again\n"));
			await page.keyboard.press("Control+Shift+V");
			await question.getByRole("button", { name: "Cancel" }).click();
			await question.waitFor({ state: "detached" });
			// The browser's own paste event (what ⌘V and the browser's menu deliver) takes the same path.
			await page.evaluate(() => {
				const data = new DataTransfer();
				data.setData("text/plain", "echo never-$((3+3))\necho again\n");
				document.activeElement.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
			});
			await question.waitFor();
			await page.keyboard.press("Escape");
			await question.waitFor({ state: "detached" });

			// With the setting off several lines paste at once, but a paste that could leave bracketed paste still asks.
			await page.keyboard.press("Control+,");
			const settings = page.locator("dialog.settings");
			await settings.getByRole("switch", { name: "Confirm multi-line paste" }).uncheck();
			await page.keyboard.press("Escape");
			await settings.waitFor({ state: "detached" });
			await app.focusTerminal();
			await page.evaluate(() => navigator.clipboard.writeText("echo direct-$((4+4))\n"));
			await page.keyboard.press("Control+Shift+V");
			await app.waitTerminal(/echo direct-\$\(\(4\+4\)\)/);
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^direct-8$/m);
			await page.evaluate(() => navigator.clipboard.writeText("echo esc-$((5+5))\u001b[201~\necho escaped\n"));
			await page.keyboard.press("Control+Shift+V");
			await question.waitFor();
			const text = await question.innerText();
			assert(text.includes("control characters") && text.includes("echo esc-$((5+5))␛[201~⏎"), `the question: ${JSON.stringify(text)}`);
			await question.getByRole("button", { name: "Cancel" }).click();
			await question.waitFor({ state: "detached" });
			await sleep(300);
			const screen = await app.terminal();
			assert(!/never|esc-10|escaped/.test(screen), `a cancelled paste reached the shell: ${JSON.stringify(screen)}`);

			await page.keyboard.press("Control+,");
			await settings.getByRole("button", { name: "Reset to defaults" }).click();
			await page.keyboard.press("Escape");
			await settings.waitFor({ state: "detached" });
			await app.focusTerminal();
		});
		await check("a web link in the output opens in a new tab", async () => {
			await app.run("clear; echo see https://example.com/docs for more");
			await app.waitTerminal(/^see https:\/\/example\.com\/docs for more$/m);
			const position = await page.evaluate(() => {
				const session = window.shellSetuDebug.active();
				const buffer = session.term.buffer.active;
				let row = -1;
				for (let i = 0; i < buffer.length; i++) if (buffer.getLine(i).translateToString(true).startsWith("see https://")) row = i - buffer.viewportY;
				const screen = session.element.querySelector(".xterm-screen").getBoundingClientRect();
				return { x: screen.left + (screen.width / session.term.cols) * 10, y: screen.top + (screen.height / session.term.rows) * (row + 0.5) };
			});
			await page.mouse.move(position.x, position.y);
			await sleep(300);
			const opened = page.context().waitForEvent("page", { timeout: 5000 });
			await page.mouse.click(position.x, position.y);
			const popup = await opened;
			const url = popup.url();
			await popup.close();
			assert(url === "about:blank" || url.startsWith("https://example.com/docs"), `opened ${url}`);
		});
		await app.shot("04-terminal");
		await app.expectClean();
		await app.close();
	},

	async flood(env, check) {
		const app = await env.connected();
		const { page } = app;
		const flow = () => page.evaluate(() => ({ ...window.shellSetuDebug.active().flow, heap: performance.memory.usedJSHeapSize }));
		/** Runs while output floods in: the longest gap between two animation frames is how long the page froze. */
		const watchFrames = () =>
			page.evaluate(() => {
				const state = (window.__frames = { longest: 0, count: 0, running: true, started: performance.now() });
				let last = performance.now();
				const tick = now => {
					state.longest = Math.max(state.longest, now - last);
					state.count++;
					last = now;
					if (state.running) requestAnimationFrame(tick);
				};
				requestAnimationFrame(tick);
			});
		const stopFrames = () =>
			page.evaluate(() => {
				const state = window.__frames;
				state.running = false;
				return { longest: Math.round(state.longest), fps: Math.round((state.count * 1000) / (performance.now() - state.started)) };
			});

		await check("two million lines: flow control engages, the page keeps painting, the last line is right", async () => {
			const before = await flow();
			await watchFrames();
			const started = Date.now();
			await app.run("seq 1 2000000");
			await app.waitTerminal(/^2000000\ndevsshd\$ $/m, 120000);
			const seconds = (Date.now() - started) / 1000;
			const frames = await stopFrames();
			const after = await flow();
			const text = await app.terminal();
			assert(text.endsWith("1999999\n2000000\ndevsshd$ "), `the terminal ends with ${JSON.stringify(text.slice(-60))}`);
			assert(after.pauses > before.pauses && after.resumes > before.resumes, `flow control never paused (${after.pauses} pauses, ${after.resumes} resumes)`);
			assert(frames.longest < 1000, `the page froze for ${frames.longest} ms`);
			const grown = (after.heap - before.heap) / MiB;
			assert(grown < 150, `the JS heap grew ${grown.toFixed(0)} MiB`);
			env.numbers["flood: seq 1 2000000 (14.9 MB of output)"] = `${seconds.toFixed(1)} s, ${after.pauses - before.pauses} pauses, longest frame gap ${frames.longest} ms, ${frames.fps} fps, JS heap +${grown.toFixed(0)} MiB`;
			return env.numbers["flood: seq 1 2000000 (14.9 MB of output)"];
		});
		await check("Ctrl+C stops an endless flood promptly", async () => {
			await app.run("yes flood-line");
			await app.waitTerminal(/flood-line\nflood-line$/m);
			await sleep(1500);
			await watchFrames();
			const started = Date.now();
			await page.keyboard.press("Control+C");
			await app.waitTerminal(/\^C\ndevsshd\$ $/, 20000);
			const ms = Date.now() - started;
			const frames = await stopFrames();
			assert(ms < 5000, `the prompt came back after ${ms} ms`);
			env.numbers["flood: Ctrl+C to prompt during `yes`"] = `${ms} ms (longest frame gap ${frames.longest} ms)`;
			return env.numbers["flood: Ctrl+C to prompt during `yes`"];
		});
		await check("typing still works after the flood", async () => {
			await app.run("echo after-$((1+1))");
			await app.waitTerminal(/^after-2$/m);
		});
		await app.shot("05-after-flood");
		await app.expectClean();
		await app.close();
	},

	async tabs(env, check) {
		const app = await env.connected();
		const { page } = app;
		const tabs = () => page.locator(".tab .tab-label").allInnerTexts();
		await app.run("echo first-tab-marker");
		await check("a second tab to the same host and a tab to another host", async () => {
			await app.host("dev").locator(".host-main").click({ modifiers: ["Control"] });
			await until("two tabs", async () => (await tabs()).length === 2);
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("echo second-tab-marker");
			await app.host("other").locator(".host-main").click();
			assert(await app.answerHostKey(), "the other host's key was not asked about");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("ls");
			await app.waitTerminal(/^other\.txt$/m);
			assert((await tabs()).join() === "dev,dev (2),other", `tabs: ${await tabs()}`);
			assert(/root@other/.test(await app.statusBar()), "the status bar does not follow the active tab");
			await app.shot("06-three-tabs");
		});
		await check("switching tabs keeps each terminal's contents", async () => {
			await page.locator(".tab", { hasText: /^dev$/ }).click();
			await app.waitTerminal(/^first-tab-marker$/m);
			assert(!(await app.terminal()).includes("second-tab-marker"), "the first tab shows the second tab's output");
			assert(/root@dev/.test(await app.statusBar()), "the status bar does not follow the active tab");
			await page.locator(".tab", { hasText: "dev (2)" }).click();
			await app.waitTerminal(/^second-tab-marker$/m);
			await app.run("echo still-alive");
			await app.waitTerminal(/^still-alive$/m);
		});
		await check("closing a connected tab asks first", async () => {
			await page.getByRole("button", { name: "Close dev (2)" }).click();
			const dialog = page.locator("dialog", { hasText: "Close the session on dev?" });
			await dialog.waitFor();
			await app.shot("06-close-confirm");
			await dialog.getByRole("button", { name: "Cancel" }).click();
			assert((await tabs()).length === 3, "the tab closed although the question was cancelled");
			await page.getByRole("button", { name: "Close dev (2)" }).click();
			await dialog.getByRole("button", { name: "Close session" }).click();
			await until("two tabs left", async () => (await tabs()).join() === "dev,other");
		});
		await app.expectClean();
		await app.close();
	},

	async reconnect(env, check) {
		const app = await env.connected();
		const { page } = app;
		const { dev } = env;
		await app.run("echo before-the-drop");
		await app.waitTerminal(/^before-the-drop$/m);
		await check("killing the server shows connection lost, a countdown and rising attempts", async () => {
			await dev.stop("SIGKILL");
			const banner = page.locator(".banner");
			await banner.waitFor();
			await until("a countdown", async () => /Connection lost.*reconnecting in \d+s/s.test(await banner.innerText()));
			assert(/Reconnecting/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			await until("attempt 3", async () => /\(attempt 3\)/.test(await banner.innerText()), 20000);
			assert((await page.title()).startsWith("⚠ dev"), `the page title does not flag the lost connection: ${await page.title()}`);
			await app.shot("07-reconnecting");
			assert((await app.terminal()).includes("before-the-drop"), "the terminal lost its contents");
		});
		await check("when the server is back the session reconnects by itself and marks the seam", async () => {
			await dev.start();
			await app.waitConnected(30000);
			await app.waitTerminal(/— reconnected \d\d:\d\d:\d\d —/);
			await app.waitTerminal(/devsshd\$ $/);
			const text = await app.terminal();
			assert(text.indexOf("before-the-drop") < text.indexOf("— reconnected"), "the old output is not above the divider");
			assert((await page.locator(".banner").count()) === 0, "the banner is still shown");
			await app.run("echo back-$((2+2))");
			await app.waitTerminal(/^back-4$/m);
			await app.shot("07-reconnected");
		});
		await check("exit 3 ends the session with its status and does not reconnect", async () => {
			await app.run("exit 3");
			const banner = page.locator(".banner");
			await until("the exit status", async () => /Session ended.*exited with status 3/s.test(await banner.innerText().catch(() => "")));
			await sleep(2500);
			assert(/Session ended/.test(await app.statusBar()), `status bar after an exit: ${await app.statusBar()}`);
			await app.shot("07-exited");
		});
		await check("Connect again starts a new shell in the same tab", async () => {
			await page.getByRole("button", { name: "Connect again" }).click();
			await app.waitConnected();
			await app.run("echo again-$((3+3))");
			await app.waitTerminal(/^again-6$/m);
		});
		// The server refusing connections while it was down is expected noise in the console.
		await app.expectClean([/WebSocket connection to/]);
		await app.close();
	},

	async hostkey(env, check) {
		const app = await env.connected();
		const { page } = app;
		const { dev } = env;
		const old = dev.hostFingerprint();
		await page.getByRole("button", { name: "Disconnect" }).click();
		await dev.stop("SIGKILL");
		await dev.start({ newHostKey: true });
		const changed = dev.hostFingerprint();
		const dialog = page.locator("dialog", { hasText: "The host key for dev has changed" });
		try {
			await check("a changed host key stops the connection with a warning that shows both fingerprints", async () => {
				assert(old !== changed, "the server did not get a new host key");
				await page.getByRole("button", { name: "Connect again" }).click();
				await dialog.waitFor();
				const text = await dialog.innerText();
				assert(text.includes(old) && text.includes(changed), `the warning does not show both fingerprints: ${text}`);
				assert(await dialog.getByRole("button", { name: "Replace key and connect" }).isDisabled(), "the key can be replaced without ticking the box");
				await app.shot("08-host-key-changed");
			});
			await check("declining leaves the session not connected, saying the key was not trusted", async () => {
				await dialog.getByRole("button", { name: "Don't connect" }).click();
				await page.locator(".banner", { hasText: "Host key not trusted" }).waitFor();
				assert(!/Connected|Reconnecting/.test(await app.pill()), `status: ${await app.pill()}`);
				await app.shot("08-host-key-rejected");
			});
			await check("accepting after ticking the box replaces the key; the next connection does not ask", async () => {
				await page.getByRole("button", { name: "Connect again" }).click();
				await dialog.locator("input[type=checkbox]").check();
				await dialog.getByRole("button", { name: "Replace key and connect" }).click();
				await app.waitConnected();
				await page.getByRole("button", { name: "Reconnect", exact: true }).click();
				await until("a new shell without a question", async () => {
					assert((await dialog.count()) === 0 && (await page.locator("dialog", { hasText: "Trust dev?" }).count()) === 0, "the host key was asked about again");
					return (await app.pill()) === "Connected" && /devsshd\$ $/.test(await app.terminal());
				});
			});
		} finally {
			await app.close();
		}
	},

	async errors(env, check) {
		const { dev, work } = env;
		let app = await env.open();
		let { page } = app;
		await check("a key the server's CA did not sign: sign-in refused, in a sentence", async () => {
			await page.locator(".engine[data-status=ready]").waitFor({ timeout: 20000 });
			const stranger = path.join(work, "stranger_key");
			fs.writeFileSync(stranger, await page.evaluate(async () => (await globalThis.webssh.generateKey()).privateKey));
			const importing = await app.importIdentity(stranger, null, { use: false });
			await importing.locator(".notice", { hasText: "No certificate" }).waitFor();
			await importing.getByRole("button", { name: "Use identity" }).click();
			await app.host("dev").locator(".host-main").click();
			await app.answerHostKey().catch(() => undefined);
			const card = page.locator(".connect-card");
			await card.getByRole("heading", { name: "Sign-in refused" }).waitFor();
			assert((await card.innerText()).includes("The server refused your key or certificate."), `card: ${await card.innerText()}`);
			await app.shot("09-sign-in-refused");
			await card.getByRole("button", { name: "Close tab" }).click();
		});
		await check("an expired certificate is flagged on import and never reaches the server", async () => {
			const importing = await app.importIdentity(dev.file("id_ed25519"), dev.file("expired-cert.pub"), { use: false });
			await importing.locator(".notice[data-tone=error]", { hasText: "This certificate has expired" }).waitFor();
			await app.shot("09-expired-certificate");
			await importing.getByRole("button", { name: "Use identity" }).click();
			assert(/Expired/.test(await page.locator(".identity").innerText()), "the identity card does not say the certificate expired");
			await app.host("dev").locator(".host-main").click();
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.locator(".notice", { hasText: "Your certificate is no longer valid" }).waitFor();
			assert((await page.locator(".tab").count()) === 0, "a tab was opened with an expired certificate");
			await page.keyboard.press("Escape");
		});
		await check("a server that is down: the relay answers, the server does not", async () => {
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.host("down").locator(".host-main").click();
			const card = page.locator(".connect-card");
			await card.getByRole("heading", { name: "Server unreachable" }).waitFor();
			assert((await card.innerText()).includes("the server's SSH port did not answer"), `card: ${await card.innerText()}`);
			await app.shot("09-server-unreachable");
		});
		await app.close();

		await check("a server the relay does not know: said so, not blamed on the network", async () => {
			app = await env.open({ url: null });
			page = app.page;
			await page.route("**/api/v1/targets", async route => {
				const response = await route.fetch();
				const body = await response.json();
				body.targets.push({ name: "ghost", host: "10.9.9.9" });
				await route.fulfill({ response, json: body });
			});
			await page.goto(`${env.base}/?debug=1`);
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.host("ghost").locator(".host-main").click();
			const card = page.locator(".connect-card");
			await card.getByRole("heading", { name: "Server not available here" }).waitFor();
			assert((await card.innerText()).includes("is not on this relay's list of servers"), `card: ${await card.innerText()}`);
			await app.shot("09-unknown-server");
		});
		await app.close();

		await check("a relay at its session limit says it is busy", async () => {
			app = await env.open({ url: null });
			page = app.page;
			await page.goto(`${env.smallBase}/?debug=1`);
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await app.connect("dev");
			await app.host("dev").locator(".host-main").click({ modifiers: ["Control"] });
			const card = page.locator(".connect-card");
			await card.getByRole("heading", { name: "Relay is busy" }).waitFor();
			assert((await card.innerText()).includes("as many sessions as it allows"), `card: ${await card.innerText()}`);
			await app.shot("09-relay-busy");
		});
		await app.close();
	},

	async files(env, check) {
		const app = await env.open();
		const { page } = app;
		await app.importIdentity(env.dev.file("id_ed25519"), env.dev.file("id_ed25519-cert.pub"));
		const root = env.dev.root;
		const names = () => page.locator(".file-row .col-name > .truncate:not(.link-target)").allInnerTexts();
		const row = name => page.locator(".file-row", { has: page.locator(".col-name > .truncate:not(.link-target)", { hasText: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) }) });
		const foot = () => page.locator(".files-foot").innerText();
		const goTo = async typed => {
			await page.getByRole("button", { name: "Edit path" }).click();
			await page.getByRole("textbox", { name: "Path" }).fill(typed);
			await page.keyboard.press("Enter");
		};
		const crumbs = async () => (await page.locator(".crumb button").allInnerTexts()).join("/").replace(/^\/\//, "/");

		await check("the folder button of a host opens a Files tab: connect steps ending in “Opening files”, no terminal, no shell on the server", async () => {
			const button = page.getByRole("button", { name: "Open files on dev", exact: true });
			assert(await button.isVisible(), "the host row shows no way to its files without hovering");
			// The development server runs each shell as a child process, and serves SFTP itself.
			const serverProcesses = () => childProcess.spawnSync("pgrep", ["-P", String(env.dev.process.child.pid)], { encoding: "utf8" }).stdout.trim().split("\n").filter(Boolean).length;
			const before = serverProcesses();
			await button.click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Opening files on dev" }).waitFor();
			const steps = (await card.locator(".steps li").allInnerTexts()).map(text => text.split("\n")[0].trim());
			assert(steps.join() === "Reaching relay,Opening SSH,Verifying host,Signing in,Opening files", `steps: ${steps}`);
			assert(await app.answerHostKey(), "the host key was not asked about for a Files tab");
			await app.waitConnected();
			await row("hello.txt").waitFor();
			assert((await app.tabs()).join() === "files:dev", `tabs: ${await app.tabs()}`);
			assert((await page.locator(".tab").getAttribute("aria-label")) === "Files: dev", "the tab does not say what it is");
			assert((await page.locator(".terminal-host, .xterm").count()) === 0, "a terminal was made for a Files tab");
			const bar = await app.statusBar();
			assert(/Connected/.test(bar) && /root@dev/.test(bar) && /\d+ ms/.test(bar) && !/\d+×\d+/.test(bar), `status bar: ${bar}`);
			assert(serverProcesses() <= before, `the server started a process for a Files tab (${before} before, ${serverProcesses()} now)`);
			await until("the keyboard in the file list", () => page.evaluate(() => document.activeElement?.classList.contains("filelist-body")));
			await app.shot("10-files-tab");
		});
		await check("the Files tab lists the home directory: folders first, hidden files counted", async () => {
			await row("hello.txt").waitFor();
			assert((await names()).join() === "bin,empty,logs,notes,notes-link,hello-link,hello.txt", `listing: ${await names()}`);
			assert(/7 items · [12] hidden/.test(await foot()), `footer: ${await foot()}`);
			assert((await crumbs()) === root, `breadcrumb ${await crumbs()}, want ${root}`);
			const text = await row("hello.txt").innerText();
			assert(/20 B/.test(text) && /-rw-r--r--/.test(text), `hello.txt row: ${text}`);
			await app.shot("10-files");
		});
		await check("symlinks show where they point", async () => {
			assert(/→ hello\.txt/.test(await row("hello-link").innerText()), `hello-link row: ${await row("hello-link").innerText()}`);
		});
		await check("sorting by size and back by name", async () => {
			fs.writeFileSync(path.join(root, "aaa-large.txt"), "x".repeat(5000));
			await page.getByRole("button", { name: "Refresh", exact: true }).click();
			await row("aaa-large.txt").waitFor();
			await page.getByRole("columnheader", { name: "Size" }).click();
			await until("largest first", async () => (await names()).slice(-3).join() === "aaa-large.txt,hello.txt,hello-link");
			await page.getByRole("columnheader", { name: "Name" }).click();
			await until("by name", async () => (await names()).slice(-3).join() === "aaa-large.txt,hello-link,hello.txt");
			fs.rmSync(path.join(root, "aaa-large.txt"));
		});
		await check("the hidden-files toggle shows dotfiles", async () => {
			await page.getByRole("button", { name: "Show hidden files" }).click();
			await row(".profile").waitFor();
			await page.getByRole("button", { name: "Show hidden files" }).click();
			await row(".profile").waitFor({ state: "detached" });
		});
		await check("entering a folder, the breadcrumb, back and up", async () => {
			await row("notes").dblclick();
			await row("todo.md").waitFor();
			assert((await crumbs()) === `${root}/notes`, `breadcrumb: ${await crumbs()}`);
			await page.locator(".crumb button", { hasText: path.basename(root) }).click();
			await row("hello.txt").waitFor();
			await page.getByRole("button", { name: "Back", exact: true }).click();
			await row("todo.md").waitFor();
			await page.getByRole("button", { name: "Up one folder" }).click();
			await row("hello.txt").waitFor();
		});
		await check("a typed path with ~ goes there; a path that does not exist says so", async () => {
			await goTo("~/logs");
			await row("app.log").waitFor();
			await goTo("~/no-such-folder");
			await app.toast(/does not exist|no such file/i);
			await page.keyboard.press("Escape");
			await goTo("~");
			await row("hello.txt").waitFor();
		});
		await check("a folder of 5,000 files lists and scrolls smoothly", async () => {
			const big = path.join(root, "big");
			fs.mkdirSync(big);
			for (let i = 0; i < 5000; i++) fs.writeFileSync(path.join(big, `f-${String(i).padStart(4, "0")}.txt`), "");
			const started = Date.now();
			await goTo("~/big");
			await until("5,000 items", async () => /5,000 items/.test(await foot()));
			const listMs = Date.now() - started;
			const rendered = await page.locator(".file-row").count();
			assert(rendered < 120, `${rendered} rows are in the page: the list is not virtualised`);
			const frames = await page.evaluate(async () => {
				const body = document.querySelector(".filelist-body");
				let longest = 0;
				let last = performance.now();
				const end = body.scrollHeight - body.clientHeight;
				for (let top = 0; top < end; top += 900) {
					body.scrollTop = top;
					await new Promise(resolve => requestAnimationFrame(resolve));
					const now = performance.now();
					longest = Math.max(longest, now - last);
					last = now;
				}
				body.scrollTop = end;
				await new Promise(resolve => requestAnimationFrame(resolve));
				return Math.round(longest);
			});
			await row("f-4999.txt").waitFor();
			assert(frames < 200, `a scroll step took ${frames} ms`);
			await app.shot("10-files-5000");
			env.numbers["files: 5,000-entry folder"] = `listed in ${listMs} ms, ${rendered} rows rendered, slowest scroll frame ${frames} ms`;
			await goTo("~");
			await row("hello.txt").waitFor();
			fs.rmSync(big, { recursive: true });
			return env.numbers["files: 5,000-entry folder"];
		});
		await check("new folder", async () => {
			await page.getByRole("button", { name: "New folder" }).click();
			const dialog = page.locator("dialog", { hasText: "New folder" });
			await dialog.locator("input").fill("made-here");
			await dialog.getByRole("button", { name: "Create" }).click();
			await row("made-here").waitFor();
			assert(fs.statSync(path.join(root, "made-here")).isDirectory(), "the folder is not on the server");
		});
		await check("rename with F2", async () => {
			await row("made-here").click();
			await page.keyboard.press("F2");
			const dialog = page.locator("dialog", { hasText: "Rename" });
			await dialog.locator("input").fill("renamed-here");
			await dialog.getByRole("button", { name: "Rename" }).click();
			await row("renamed-here").waitFor();
			assert(fs.existsSync(path.join(root, "renamed-here")) && !fs.existsSync(path.join(root, "made-here")), "the rename did not happen on the server");
		});
		await check("deleting a folder with contents asks first and removes everything", async () => {
			fs.mkdirSync(path.join(root, "renamed-here/deep/deeper"), { recursive: true });
			fs.writeFileSync(path.join(root, "renamed-here/deep/deeper/file.txt"), "x");
			await row("renamed-here").click();
			await page.keyboard.press("Delete");
			const dialog = page.locator("dialog", { hasText: "Delete “renamed-here”?" });
			await dialog.waitFor();
			assert(/everything inside/.test(await dialog.innerText()), "the question does not say the contents go too");
			await app.shot("10-delete-confirm");
			await dialog.getByRole("button", { name: "Delete" }).click();
			await row("renamed-here").waitFor({ state: "detached" });
			assert(!fs.existsSync(path.join(root, "renamed-here")), "the folder is still on the server");
		});
		await check("copy path from the context menu", async () => {
			await row("hello.txt").click({ button: "right" });
			await page.getByRole("menuitem", { name: "Copy path" }).click();
			await app.toast("Path copied");
			const copied = await page.evaluate(() => navigator.clipboard.readText());
			assert(copied === `${root}/hello.txt`, `clipboard holds ${copied}`);
		});
		await check("a text file previews, can be edited, and the save reaches the server", async () => {
			await row("hello.txt").dblclick();
			const viewer = page.locator("dialog.viewer");
			await viewer.locator(".code", { hasText: "Hello from devsshd." }).waitFor();
			await app.shot("10-viewer-text");
			await viewer.getByRole("button", { name: "Edit" }).click();
			await viewer.locator("textarea").fill("Edited in the browser.\nSecond line.\n");
			await viewer.getByRole("button", { name: "Save" }).click();
			await app.toast("Saved hello.txt");
			assert(fs.readFileSync(path.join(root, "hello.txt"), "utf8") === "Edited in the browser.\nSecond line.\n", "the file on the server does not hold the edit");
			await viewer.getByRole("button", { name: "Close preview" }).click();
			await viewer.waitFor({ state: "detached" });
			await until("the new size in the list", async () => /36 B/.test(await row("hello.txt").innerText()));
		});
		await check("files the editor cannot save byte for byte open read-only and stay as they are", async () => {
			const latin1 = Buffer.concat([Buffer.from("x".repeat(9000) + "caf"), Buffer.from([0xe9]), Buffer.from(" au lait\n")]);
			const cases = {
				"crlf.txt": [Buffer.from("first\r\nsecond\r\n"), "Windows line endings", "second"],
				"latin1.txt": [latin1, "Not valid UTF-8", "caf\ufffd au lait"],
				"bom.json": [Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":1}\n')]), "Starts with a byte-order mark", '{"a":1}'],
				"large.log": [Buffer.from("line of a large log\n".repeat(60000)), "Too large to edit here", "line of a large log"],
			};
			for (const [name, [bytes]] of Object.entries(cases)) fs.writeFileSync(path.join(root, name), bytes);
			await page.getByRole("button", { name: "Refresh", exact: true }).click();
			const viewer = page.locator("dialog.viewer");
			for (const [name, [bytes, reason, shown]] of Object.entries(cases)) {
				await row(name).dblclick();
				await viewer.locator(".code", { hasText: shown }).waitFor();
				const notice = viewer.locator(".viewer-notice");
				assert((await notice.innerText()).includes(`${reason}.`), `${name}: the notice says “${await notice.innerText()}”`);
				assert((await viewer.getByRole("button", { name: "Edit", exact: true }).count()) === 0, `${name} can be edited`);
				assert((await viewer.locator("textarea").count()) === 0, `${name} opened in the editor`);
				// Ctrl+S has nothing to save.
				await page.keyboard.press("Control+s");
				if (name === "crlf.txt") {
					const downloading = page.waitForEvent("download");
					await notice.getByRole("button", { name: "Download to edit" }).click();
					const saved = path.join(env.work, "crlf.saved");
					await (await downloading).saveAs(saved);
					assert(fs.readFileSync(saved).equals(bytes), "the downloaded CRLF file differs from the server's");
					await app.shot("10-viewer-read-only");
				}
				await page.keyboard.press("Escape");
				await viewer.waitFor({ state: "detached" });
				assert(fs.readFileSync(path.join(root, name)).equals(bytes), `${name} changed on the server`);
			}
			for (const name of Object.keys(cases)) fs.rmSync(path.join(root, name));
		});
		await check("a UTF-8 file is saved byte for byte: only the edit changes", async () => {
			const before = "# naïve café ☕ 日本語\n\tindented with a tab\n\n\nno newline at the end";
			fs.writeFileSync(path.join(root, "exact.conf"), before);
			await page.getByRole("button", { name: "Refresh", exact: true }).click();
			await row("exact.conf").dblclick();
			const viewer = page.locator("dialog.viewer");
			await viewer.locator(".code", { hasText: "naïve café" }).waitFor();
			assert((await viewer.locator(".viewer-notice").count()) === 0, "a plain UTF-8 file shows a notice");
			await viewer.getByRole("button", { name: "Edit", exact: true }).click();
			const editor = viewer.locator("textarea");
			assert((await editor.inputValue()) === before, "the editor does not hold the file's text");
			// Unchanged, there is nothing to save; typing at the end adds exactly those characters.
			assert(await viewer.getByRole("button", { name: "Save" }).isDisabled(), "Save is offered for an unedited file");
			await editor.press("Control+End");
			await page.keyboard.type(" ✓");
			await page.keyboard.press("Control+s");
			await app.toast("Saved exact.conf");
			const after = fs.readFileSync(path.join(root, "exact.conf"));
			assert(after.equals(Buffer.from(before + " ✓")), `the server holds ${JSON.stringify(after.toString())}`);
			await viewer.getByRole("button", { name: "Close preview" }).click();
			await viewer.waitFor({ state: "detached" });
			fs.rmSync(path.join(root, "exact.conf"));
		});
		await check("images preview (SVG and PNG)", async () => {
			fs.writeFileSync(path.join(root, "drawing.svg"), '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="80"><rect width="120" height="80" fill="#3b82f6"/><circle cx="60" cy="40" r="24" fill="#fff"/></svg>');
			fs.writeFileSync(path.join(root, "pixel.png"), png(48, 32));
			await page.getByRole("button", { name: "Refresh", exact: true }).click();
			for (const [name, width] of [["drawing.svg", 120], ["pixel.png", 48]]) {
				await row(name).dblclick();
				const viewer = page.locator("dialog.viewer");
				const image = viewer.locator("img");
				await image.waitFor();
				const natural = await until("the image to decode", () => image.evaluate(element => element.complete && element.naturalWidth));
				assert(natural === width, `${name} decoded ${natural} px wide, want ${width}`);
				if (name === "drawing.svg") await app.shot("10-viewer-image");
				await page.keyboard.press("Escape");
				await viewer.waitFor({ state: "detached" });
			}
		});
		await check("a file that cannot be previewed offers its download", async () => {
			fs.writeFileSync(path.join(root, "data.bin"), Buffer.from([0, 1, 2, 3, 0, 255]));
			await page.getByRole("button", { name: "Refresh", exact: true }).click();
			await row("data.bin").dblclick();
			const viewer = page.locator("dialog.viewer");
			await viewer.getByText("No preview").waitFor();
			const downloading = page.waitForEvent("download");
			await viewer.locator(".viewer-center").getByRole("button", { name: "Download" }).click();
			const download = await downloading;
			const saved = path.join(env.work, "data.bin.saved");
			await download.saveAs(saved);
			assert(fs.readFileSync(saved).equals(Buffer.from([0, 1, 2, 3, 0, 255])), "the downloaded bytes differ");
			await page.keyboard.press("Escape");
			await viewer.waitFor({ state: "detached" });
		});
		await app.expectClean();
		await app.close();
	},

	async transfers(env, check) {
		const app = await env.filesTab();
		const { page } = app;
		const { work } = env;
		const root = env.dev.root;
		const local = path.join(work, "local");
		fs.mkdirSync(local, { recursive: true });
		const row = name => page.locator(".file-row", { has: page.locator(".col-name > .truncate:not(.link-target)", { hasText: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) }) });
		const transfer = name => page.locator(".transfer", { has: page.locator(".transfer-name", { hasText: name }) });
		const status = name => page.evaluate(wanted => window.shellSetuDebug.transfers().findLast(item => item.name === wanted)?.status, name);
		const finished = (name, wanted = "done", timeout = 120000) => until(`${name} to be ${wanted}`, async () => (await status(name)) === wanted, timeout);
		const make = (name, bytes) => {
			const file = path.join(local, name);
			return { file, hash: writeRandomFile(file, bytes) };
		};
		const BIG = 50 * MiB;
		// A transfer the test acts on while it runs (cancels it, closes its tab, switches away and back) is held on the
		// server from the moment the test sees it far enough along: the hold file is written inside the very probe that
		// sees it, and from then on the server reads no new SFTP request. A request already being served is still
		// answered, so the transfer may move on by those few (a fraction of a MiB, against tens of MiB still to go), but
		// it cannot end while the steps that need it under way run, however fast this machine moves bytes. Without the
		// hold, a fast transfer could end first, and the step then found no Cancel button, or no badge to click.
		const holdFile = env.dev.file("sftp-hold");
		const holdWhen = (what, test, timeout) =>
			until(
				what,
				async () => {
					if (!(await test())) return false;
					fs.writeFileSync(holdFile, "");
					return true;
				},
				timeout,
				10,
			);
		/** Runs step while the transfer is held (holdWhen), and lets it go on afterwards, whatever happens. */
		const whileHeld = async step => {
			try {
				return await step();
			} finally {
				fs.rmSync(holdFile, { force: true });
			}
		};
		/** The last transfer has moved more than bytes. */
		const lastPast = bytes => () => page.evaluate(least => (window.shellSetuDebug.transfers().at(-1)?.transferred ?? 0) > least, bytes);

		await row("hello.txt").waitFor();
		const picker = page.locator(".files-actions input[type=file]:not([webkitdirectory])");

		await check("uploading several files with the Upload button", async () => {
			const files = [make("one.txt", 1500), make("two.bin", 300000), make("three.dat", 70000)];
			await picker.setInputFiles(files.map(f => f.file));
			for (const name of ["one.txt", "two.bin", "three.dat"]) await finished(name);
			for (const name of ["one.txt", "two.bin", "three.dat"]) await row(name).waitFor();
			for (const f of files) assert((await sha256File(path.join(root, path.basename(f.file)))) === f.hash, `${path.basename(f.file)} differs on the server`);
		});
		await check("uploading by dropping files on the panel", async () => {
			const data = await page.evaluateHandle(() => {
				const transfer = new DataTransfer();
				transfer.items.add(new File(["dropped one\n"], "dropped-1.txt", { type: "text/plain" }));
				transfer.items.add(new File([new Uint8Array(200000).fill(7)], "dropped-2.bin"));
				return transfer;
			});
			await page.dispatchEvent(".files", "dragenter", { dataTransfer: data });
			await page.locator(".files-drop", { hasText: "Drop to upload" }).waitFor();
			await app.shot("11-drop-to-upload");
			await page.dispatchEvent(".files", "dragover", { dataTransfer: data });
			await page.dispatchEvent(".files", "drop", { dataTransfer: data });
			await finished("dropped-1.txt");
			await finished("dropped-2.bin");
			assert(fs.readFileSync(path.join(root, "dropped-1.txt"), "utf8") === "dropped one\n", "dropped-1.txt differs on the server");
			assert(fs.statSync(path.join(root, "dropped-2.bin")).size === 200000, "dropped-2.bin has the wrong size on the server");
		});
		const big = make("big-50.bin", BIG);
		await check("uploading 50 MiB shows progress, speed and time left; SHA-256 matches on the server", async () => {
			const started = Date.now();
			await picker.setInputFiles(big.file);
			const line = transfer("big-50.bin").locator(".transfer-sub");
			const seen = await until("progress with speed and time left", async () => {
				const text = await line.innerText().catch(() => "");
				return /of 50\.0 MB · [\d.]+ [KM]B\/s · \d+s left/.test(text) ? text : null;
			}, 30000, 20);
			await app.shot("11-upload-progress");
			await finished("big-50.bin");
			const seconds = (Date.now() - started) / 1000;
			assert(/Uploaded · 50\.0 MB/.test(await line.innerText()), `the row says ${await line.innerText()}`);
			assert((await sha256File(path.join(root, "big-50.bin"))) === big.hash, "SHA-256 differs on the server");
			env.numbers["upload 50 MiB"] = `${seconds.toFixed(1)} s (${(50 / seconds).toFixed(1)} MiB/s), SHA-256 matches`;
			return `${env.numbers["upload 50 MiB"]}; seen: ${seen}`;
		});
		await check("downloading 50 MiB through the service worker to disk; SHA-256 matches", async () => {
			await row("big-50.bin").click();
			const downloading = page.waitForEvent("download");
			const started = Date.now();
			await page.getByRole("button", { name: "Download selected" }).click();
			const download = await downloading;
			assert(download.suggestedFilename() === "big-50.bin", `the browser was offered ${download.suggestedFilename()}`);
			const saved = path.join(work, "big-50.downloaded");
			await download.saveAs(saved);
			const seconds = (Date.now() - started) / 1000;
			await finished("big-50.bin");
			assert(fs.statSync(saved).size === BIG, `saved ${fs.statSync(saved).size} bytes`);
			assert((await sha256File(saved)) === big.hash, "SHA-256 of the downloaded file differs");
			fs.rmSync(saved);
			env.numbers["download 50 MiB"] = `${seconds.toFixed(1)} s (${(50 / seconds).toFixed(1)} MiB/s), SHA-256 matches`;
			return env.numbers["download 50 MiB"];
		});
		await check("cancelling a download mid-way", async () => {
			await row("big-50.bin").click();
			const downloading = page.waitForEvent("download");
			await page.getByRole("button", { name: "Download selected" }).click();
			const download = await downloading;
			await holdWhen("some of it to arrive", lastPast(2 * MiB), 30000);
			await whileHeld(() => page.getByRole("button", { name: "Cancel big-50.bin" }).click());
			await finished("big-50.bin", "cancelled");
			assert((await download.failure()) !== null, "the browser's download finished although it was cancelled");
		});
		await check("cancelling an upload mid-way; the partial file can be removed", async () => {
			const second = make("cancel-me.bin", BIG);
			await picker.setInputFiles(second.file);
			await holdWhen("some of it to be sent", lastPast(2 * MiB), 30000);
			await whileHeld(() => page.getByRole("button", { name: "Cancel cancel-me.bin" }).click());
			await finished("cancel-me.bin", "cancelled");
			const partial = path.join(root, "cancel-me.bin");
			assert(fs.existsSync(partial) && fs.statSync(partial).size < BIG, "expected a partial file on the server");
			await transfer("cancel-me.bin").getByRole("button", { name: "Delete the partial file" }).click();
			await until("the partial file to be deleted", () => !fs.existsSync(partial));
			await row("cancel-me.bin").waitFor({ state: "detached" });
			fs.rmSync(second.file);
		});
		await check("a cancelled upload's row cannot delete the file a later upload completed", async () => {
			const again = make("again.bin", BIG);
			const remote = path.join(root, "again.bin");
			const rows = transfer("again.bin");
			const partialButtons = () => rows.getByRole("button", { name: "Delete the partial file" }).count();
			await picker.setInputFiles(again.file);
			await holdWhen("some of it to be sent", lastPast(2 * MiB), 30000);
			await whileHeld(() => page.getByRole("button", { name: "Cancel again.bin" }).click());
			await finished("again.bin", "cancelled");
			assert((await partialButtons()) === 1, "the cancelled upload does not offer to delete its partial file");
			const left = fs.statSync(remote).size;
			const counted = await page.evaluate(() => window.shellSetuDebug.transfers().findLast(item => item.name === "again.bin").transferred);
			assert(left > 0 && left <= counted && counted < BIG, `the server holds ${left} bytes, the row counted ${counted}`);

			// The same file again, as a new transfer: it replaces the partial file and completes.
			await row("again.bin").waitFor();
			await picker.setInputFiles(again.file);
			await page.locator("dialog").getByRole("button", { name: "Replace" }).click();
			await until("the second upload to finish", () => page.evaluate(() => window.shellSetuDebug.transfers().filter(item => item.name === "again.bin").map(item => item.status).join() === "cancelled,done"), 120000);
			assert((await partialButtons()) === 0, "the first row still offers to delete “the partial file”, which is now the complete one");
			assert((await sha256File(remote)) === again.hash, "the completed upload is not intact");

			// A partial file that changed on the server by other means is recognised when asked to delete it.
			await picker.setInputFiles(again.file);
			await page.locator("dialog").getByRole("button", { name: "Replace" }).click();
			await holdWhen("some of the third to be sent", lastPast(2 * MiB), 30000);
			await whileHeld(() => page.getByRole("button", { name: "Cancel again.bin" }).click());
			await finished("again.bin", "cancelled");
			fs.writeFileSync(remote, Buffer.alloc(BIG + 5, 7));
			await rows.getByRole("button", { name: "Delete the partial file" }).click();
			await app.toast("That file has changed since the upload was cancelled; not deleted.");
			assert(fs.statSync(remote).size === BIG + 5, "the changed file was deleted or altered");
			assert((await partialButtons()) === 0, "the row still offers to delete the file");
			fs.rmSync(remote);
			fs.rmSync(again.file);
			await page.getByRole("button", { name: "Refresh", exact: true }).click();
		});
		await check("three transfers run at once and survive switching tabs", async () => {
			const files = [make("par-1.bin", 24 * MiB), make("par-2.bin", 24 * MiB), make("par-3.bin", 24 * MiB), make("par-4.bin", 2 * MiB)];
			await picker.setInputFiles(files.map(f => f.file));
			await holdWhen("three active transfers", () => page.evaluate(() => window.shellSetuDebug.transfers().filter(item => item.status === "active").length === 3), 20000);
			const busy = app.tab("files", "dev");
			// Held while the test looks at them, goes to another tab and comes back by the status bar: all three still run.
			await whileHeld(async () => {
				assert((await status("par-4.bin")) === "queued", "the fourth transfer did not wait its turn");
				assert(/3 transfers|4 transfers/.test(await app.statusBar()), `the status bar does not count the transfers: ${await app.statusBar()}`);
				await app.shot("11-three-transfers");
				// Away to another host's terminal while they run: the Files tab says it is busy, and the status bar leads back.
				await app.host("other").locator(".host-main").click();
				await app.answerHostKey();
				await app.waitConnected();
				await app.run("echo meanwhile");
				await app.waitTerminal(/^meanwhile$/m);
				assert((await busy.locator(".tab-transfers").count()) === 1 && /transferring/.test(await busy.getAttribute("aria-label")), "the Files tab in the background does not show its transfers");
				await page.locator(".statusbar").getByRole("button", { name: /transfers?$/ }).click();
				await until("the Files tab in front again", async () => (await busy.getAttribute("aria-selected")) === "true");
			});
			for (const f of files) await finished(path.basename(f.file));
			for (const f of files) assert((await sha256File(path.join(root, path.basename(f.file)))) === f.hash, `${path.basename(f.file)} differs on the server`);
			await row("par-4.bin").waitFor();
			await until("the tab to stop saying it transfers", async () => (await busy.locator(".tab-transfers").count()) === 0);
			assert((await app.pill()) === "Connected", "the Files tab's connection did not survive the transfers");
		});
		await check("closing a Files tab asks first, and says what stops", async () => {
			const again = make("closing.bin", BIG);
			await picker.setInputFiles(again.file);
			await holdWhen("some of it to be sent", lastPast(MiB), 30000);
			const question = page.locator("dialog", { hasText: "Close the files on dev?" });
			// Held from the question until it is cancelled: the transfer is in progress for all of it.
			await whileHeld(async () => {
				await page.getByRole("button", { name: "Close files dev" }).click();
				await question.waitFor();
				assert(/The transfer in progress is stopped/.test(await question.innerText()), `the question reads: ${await question.innerText()}`);
				await question.getByRole("button", { name: "Cancel" }).click();
				assert((await app.tabs()).join() === "files:dev,terminal:other", `tabs: ${await app.tabs()}`);
				await page.getByRole("button", { name: "Cancel closing.bin" }).click();
			});
			await finished("closing.bin", "cancelled");
			await page.getByRole("button", { name: "Close files dev" }).click();
			assert(/Nothing on the server changes/.test(await question.innerText()), `the question reads: ${await question.innerText()}`);
			await question.getByRole("button", { name: "Close files" }).click();
			await until("only the terminal tab left", async () => (await app.tabs()).join() === "terminal:other");
			await app.waitTerminal(/^meanwhile$/m);
			fs.rmSync(again.file);
		});
		await app.expectClean();
		await app.close();
		fs.rmSync(local, { recursive: true });
		for (const name of fs.readdirSync(root)) if (/\.(bin|dat)$/.test(name) || /^(one|dropped)/.test(name)) fs.rmSync(path.join(root, name));
	},

	async features(env, check) {
		const app = await env.connected();
		const { page } = app;
		const term = expression => page.evaluate(`(() => { const session = window.shellSetuDebug.active(); return ${expression}; })()`);
		const inTerminal = () => page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea"));
		const stored = key => page.evaluate(k => JSON.parse(localStorage.getItem(k)), key);
		/** Where a cell of the active terminal is on screen. */
		const cell = (column, lineText) =>
			page.evaluate(
				([column, lineText]) => {
					const session = window.shellSetuDebug.active();
					const buffer = session.term.buffer.active;
					let row = -1;
					for (let i = 0; i < buffer.length; i++) if (buffer.getLine(i).translateToString(true) === lineText) row = i - buffer.viewportY;
					const screen = session.element.querySelector(".xterm-screen").getBoundingClientRect();
					return { x: screen.left + (screen.width / session.term.cols) * column, y: screen.top + (screen.height / session.term.rows) * (row + 0.5) };
				},
				[column, lineText],
			);
		const dragAcross = async (lineText, from, to) => {
			const start = await cell(from, lineText);
			const end = await cell(to, lineText);
			await page.mouse.move(start.x, start.y);
			await page.mouse.down();
			await page.mouse.move((start.x + end.x) / 2, end.y, { steps: 4 });
			await page.mouse.move(end.x, end.y, { steps: 4 });
			await page.mouse.up();
		};

		await check("Ctrl+K reaches the shell (kill-line) and does not open the palette", async () => {
			await app.focusTerminal();
			await page.keyboard.type("echo kill-line-ok GARBAGE");
			for (let i = 0; i < 8; i++) await page.keyboard.press("ArrowLeft");
			await page.keyboard.press("Control+K");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^kill-line-ok$/m);
			assert((await page.locator("dialog.palette").count()) === 0, "Ctrl+K opened the palette");
		});
		await check("Ctrl+Shift+K opens the palette; Esc closes it and the terminal has the keyboard again", async () => {
			await page.keyboard.press("Control+Shift+K");
			const palette = page.locator("dialog.palette");
			await palette.waitFor();
			const text = await palette.innerText();
			assert(/open tabs/i.test(text) && /hosts/i.test(text) && /actions/i.test(text) && /Duplicate this session/.test(text), `palette: ${text.slice(0, 200)}`);
			assert(/Open files on dev/.test(text) && /Open files for this host/.test(text), `the palette does not offer the host's files: ${text.slice(0, 400)}`);
			await app.shot("12-palette");
			await page.keyboard.press("Escape");
			await palette.waitFor({ state: "detached" });
			assert(await inTerminal(), "focus did not return to the terminal");
			assert((await page.locator(".palette-hint").innerText()).replace(/\s+/g, " ") === "Ctrl Shift K", `the sidebar hint shows ${await page.locator(".palette-hint").innerText()}`);
		});
		await check("settings: text size from the dialog and from the keyboard, remembered", async () => {
			const before = (await app.statusBar()).match(/(\d+)×(\d+)/).slice(1).map(Number);
			await page.keyboard.press("Control+,");
			const dialog = page.locator("dialog.settings");
			await dialog.waitFor();
			await app.shot("12-settings");
			await dialog.getByRole("button", { name: "Larger text" }).click();
			await dialog.getByRole("button", { name: "Larger text" }).click();
			await until("15 px in the terminal", async () => (await term("session.term.options.fontSize")) === 15);
			await page.keyboard.press("Escape");
			await dialog.waitFor({ state: "detached" });
			assert(await inTerminal(), "focus did not return to the terminal after Settings");
			const bigger = await until("fewer columns", async () => {
				const now = (await app.statusBar()).match(/(\d+)×(\d+)/).slice(1).map(Number);
				return now[0] < before[0] ? now : null;
			});
			await app.run("clear; stty size");
			await app.waitTerminal(new RegExp(`^${bigger[1]} ${bigger[0]}$`, "m"));
			await page.keyboard.press("Control+-");
			await until("14 px", async () => (await term("session.term.options.fontSize")) === 14);
			await page.keyboard.press("Control+=");
			await page.keyboard.press("Control+=");
			await until("16 px", async () => (await term("session.term.options.fontSize")) === 16);
			assert((await stored("shellsetu.settings.v1")).fontSize === 16, "the size was not stored");
			await page.keyboard.press("Control+0");
			await until("13 px again", async () => (await term("session.term.options.fontSize")) === 13);
			await until("the old size back", async () => (await app.statusBar()).includes(`${before[0]}×${before[1]}`));
			return `${before.join("×")} at 13 px, ${bigger.join("×")} at 15 px`;
		});
		await check("settings: cursor, scrollback and theme apply to the open terminal", async () => {
			await page.getByRole("button", { name: "Settings" }).click();
			const dialog = page.locator("dialog.settings");
			await dialog.locator(".segmented label", { hasText: /^Block$/ }).click();
			await dialog.getByRole("switch", { name: "Blinking cursor" }).uncheck();
			await dialog.getByLabel("Scrollback lines").selectOption("50000");
			await dialog.locator(".segmented label", { hasText: /^Light$/ }).click();
			// Under the DOM renderer the page blinks the cursor itself (ssh/cursorBlink.ts); under WebGL, xterm.js does.
			const options = await term("({ cursor: session.term.options.cursorStyle, blink: session.term.options.cursorBlink || session.blink.setting, scrollback: session.term.options.scrollback, background: session.term.options.theme.background })");
			assert(options.cursor === "block" && options.blink === false && options.scrollback === 50000 && options.background === "#ffffff", `terminal options: ${JSON.stringify(options)}`);
			assert((await page.evaluate(() => document.documentElement.dataset.theme)) === "light", "the page is not in the light theme");
			await dialog.getByRole("button", { name: "Done" }).click();
			await app.run("clear; printf '\\033[31mred\\033[0m \\033[32mgreen\\033[0m \\033[34mblue\\033[0m light theme\\n'; ls -la");
			await app.waitTerminal(/light theme/);
			await app.shot("12-light-theme");
			await page.keyboard.press("Control+,");
			await dialog.getByRole("button", { name: "Reset to defaults" }).click();
			assert((await page.evaluate(() => document.documentElement.dataset.theme)) === "dark", "Reset did not bring the dark theme back");
			assert((await term("session.term.options.cursorStyle")) === "bar", "Reset did not bring the bar cursor back");
			assert((await term("session.term.options.cursorBlink || session.blink.setting")) === true, "Reset did not bring the blinking cursor back");
			await page.keyboard.press("Escape");
		});
		await check("Ctrl+Shift+C copies the selection", async () => {
			await app.run("clear; echo copy-me-12345");
			await app.waitTerminal(/^copy-me-12345$/m);
			await page.evaluate(() => navigator.clipboard.writeText("stale"));
			await dragAcross("copy-me-12345", 0, 13);
			assert((await term("session.term.getSelection()")) === "copy-me-12345", `selected ${JSON.stringify(await term("session.term.getSelection()"))}`);
			assert((await page.evaluate(() => navigator.clipboard.readText())) === "stale", "selecting copied although copy-on-select is off");
			await page.keyboard.press("Control+Shift+C");
			await until("the clipboard to hold the selection", async () => (await page.evaluate(() => navigator.clipboard.readText())) === "copy-me-12345");
		});
		await check("copy on select and right-click paste, when switched on", async () => {
			await page.keyboard.press("Control+,");
			const dialog = page.locator("dialog.settings");
			await dialog.getByRole("switch", { name: "Copy on select" }).check();
			await dialog.locator(".segmented label", { hasText: /^Paste$/ }).click();
			await page.keyboard.press("Escape");
			await app.run("clear; echo select-me-777");
			await app.waitTerminal(/^select-me-777$/m);
			await dragAcross("select-me-777", 0, 13);
			await until("the clipboard to hold the selection", async () => (await page.evaluate(() => navigator.clipboard.readText())) === "select-me-777");
			await page.evaluate(() => navigator.clipboard.writeText("echo right-click-$((5+5))"));
			const spot = await cell(30, "select-me-777");
			await page.mouse.click(spot.x, spot.y + 60, { button: "right" });
			await app.waitTerminal(/devsshd\$ echo right-click-\$\(\(5\+5\)\)$/);
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^right-click-10$/m);
			await page.keyboard.press("Control+,");
			await dialog.getByRole("button", { name: "Reset to defaults" }).click();
			await page.keyboard.press("Escape");
		});
		await check("the bell flashes the terminal instead of sounding", async () => {
			await page.evaluate(() => {
				window.__bell = 0;
				new MutationObserver(() => {
					if (document.querySelector(".term-area[data-bell]")) window.__bell++;
				}).observe(document.querySelector(".workspace"), { attributes: true, subtree: true, attributeFilter: ["data-bell"] });
			});
			await app.run("printf '\\a'");
			await until("the flash", () => page.evaluate(() => window.__bell > 0));
			await until("the flash to end", async () => (await page.locator(".term-area[data-bell]").count()) === 0);
		});
		await check("the shortcuts sheet lists every shortcut and opens from the ? button and the keyboard", async () => {
			await page.getByRole("button", { name: "Keyboard shortcuts" }).click();
			const sheet = page.locator("dialog.shortcuts-sheet");
			await sheet.waitFor();
			const text = (await sheet.innerText()).replace(/\s+/g, " ");
			for (const wanted of ["Command palette", "Ctrl Shift K", "Copy the selection", "Ctrl Shift C", "Paste", "Find in the terminal", "Larger terminal text", "Next tab", "Open the files of the current tab's host", "Settings", "Rename", "F2"]) {
				assert(text.includes(wanted), `the sheet does not mention “${wanted}”`);
			}
			await app.shot("12-shortcuts");
			await page.keyboard.press("Escape");
			await sheet.waitFor({ state: "detached" });
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+/");
			await sheet.waitFor();
			await page.keyboard.press("Escape");
			await sheet.waitFor({ state: "detached" });
			assert(await inTerminal(), "focus did not return to the terminal");
		});
		await check("snippets: add, run, paste without Enter, export and import, remembered", async () => {
			await page.getByRole("button", { name: "Snippets" }).click();
			const dialog = page.locator("dialog.snippets");
			await dialog.getByText("No snippets yet").waitFor();
			assert(/never put passwords or tokens/.test(await dialog.innerText()), "the dialog does not warn about secrets");
			await dialog.getByRole("button", { name: "New snippet" }).click();
			await dialog.getByLabel("Name").fill("Sum");
			await dialog.getByLabel("Command (one line)").fill("echo snippet-$((20+3))");
			await dialog.getByRole("button", { name: "Add snippet" }).click();
			await dialog.getByRole("button", { name: "New snippet" }).click();
			await dialog.getByLabel("Name").fill("Where");
			await dialog.getByLabel("Command (one line)").fill("pwd");
			await dialog.getByRole("button", { name: "Add snippet" }).click();
			await app.shot("12-snippets");
			await dialog.getByRole("button", { name: "Run Sum" }).click();
			await dialog.waitFor({ state: "detached" });
			await app.waitTerminal(/^snippet-23$/m);
			assert(await inTerminal(), "the terminal does not have the keyboard after running a snippet");
			await page.getByRole("button", { name: "Snippets" }).click();
			await dialog.getByRole("button", { name: "Paste Where" }).click();
			await app.waitTerminal(/devsshd\$ pwd$/);
			await page.keyboard.type(" -P");
			await page.keyboard.press("Enter");
			await app.waitTerminal(new RegExp(`^${env.dev.root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "m"));

			await page.getByRole("button", { name: "Snippets" }).click();
			await dialog.getByRole("button", { name: "Import / export" }).click();
			const exported = JSON.parse(await dialog.locator("textarea").inputValue());
			assert(JSON.stringify(exported) === JSON.stringify([{ name: "Sum", command: "echo snippet-$((20+3))" }, { name: "Where", command: "pwd" }]), `export: ${JSON.stringify(exported)}`);
			await dialog.locator("textarea").fill("not json");
			await dialog.getByRole("button", { name: "Import", exact: true }).click();
			await dialog.getByText("That is not JSON").waitFor();
			await dialog.locator("textarea").fill(JSON.stringify([...exported, { name: "Uptime", command: "uptime" }, { name: "two lines", command: "a\nb" }]));
			await dialog.getByRole("button", { name: "Import", exact: true }).click();
			await app.toast("Imported 1 snippet, skipped 3");
			await dialog.getByRole("button", { name: "Run Uptime" }).waitFor();
			await page.keyboard.press("Escape");
			assert((await stored("shellsetu.snippets.v1")).length === 3, "the snippets were not stored");

			await page.keyboard.press("Control+Shift+K");
			await page.locator("dialog.palette input:focus").waitFor();
			await page.keyboard.type("uptime");
			await page.locator(".palette-item", { hasText: "Uptime" }).waitFor();
			await page.keyboard.press("Enter");
			await app.waitTerminal(/load average/);
		});
		await check("duplicate session opens the same host and user in a new tab", async () => {
			await page.getByRole("button", { name: "Duplicate session" }).click();
			await until("a second tab", async () => (await page.locator(".tab .tab-label").allInnerTexts()).join() === "dev,dev (2)");
			await app.waitConnected();
			assert(/root@dev/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			assert((await page.title()) === "dev (2) — ShellSetu", `page title: ${await page.title()}`);
		});
		await check("output in a background tab marks the tab and the page title until it is looked at", async () => {
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("sleep 1.5; echo late-output");
			await page.locator(".tab", { hasText: /^dev$/ }).click();
			assert((await page.locator(".tab-unread").count()) === 0, "a tab is marked unread before anything arrived");
			const second = page.locator(".tab", { hasText: "dev (2)" });
			await second.locator(".tab-unread").waitFor();
			assert((await page.title()) === "● dev — ShellSetu", `page title: ${await page.title()}`);
			await app.shot("12-unread-tab");
			await second.click();
			await second.locator(".tab-unread").waitFor({ state: "detached" });
			assert((await page.title()) === "dev (2) — ShellSetu", `page title: ${await page.title()}`);
			await app.waitTerminal(/^late-output$/m);
		});
		await check("Alt+Shift+arrows move between tabs", async () => {
			await app.focusTerminal();
			await page.keyboard.press("Alt+Shift+ArrowLeft");
			await until("the first tab in front", async () => (await page.locator(".tab[aria-selected=true]").innerText()).trim() === "dev");
			await page.keyboard.press("Alt+Shift+ArrowRight");
			await until("the second tab in front", async () => (await page.locator(".tab[aria-selected=true]").innerText()).trim() === "dev (2)");
		});
		await check("save scrollback downloads the terminal's text", async () => {
			await app.run("echo scrollback-marker-$((7*6))");
			await app.waitTerminal(/^scrollback-marker-42$/m);
			await page.keyboard.press("Control+Shift+K");
			await page.locator("dialog.palette input:focus").waitFor();
			await page.keyboard.type("save scrollback");
			const downloading = page.waitForEvent("download");
			await page.keyboard.press("Enter");
			const download = await downloading;
			assert(/^dev-\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.txt$/.test(download.suggestedFilename()), `file name: ${download.suggestedFilename()}`);
			const saved = path.join(env.work, "scrollback.txt");
			await download.saveAs(saved);
			const text = fs.readFileSync(saved, "utf8");
			assert(text.includes("late-output\n") && text.includes("scrollback-marker-42\n"), `the file holds: ${text.slice(-200)}`);
		});
		await check("About shows the page's and the client's version and how keys are handled", async () => {
			await page.locator(".sidebar-foot .engine").click();
			const about = page.locator("dialog.about");
			await about.waitFor();
			const client = await page.evaluate(() => globalThis.webssh.version);
			assert((await about.locator("[data-version=client]").innerText()).trim() === client, "the client version shown is not webssh.version");
			assert((await about.locator("[data-version=page]").innerText()).trim().length > 0, "no page version");
			const text = await about.innerText();
			assert(/stay in this tab's memory/.test(text) && /never sent to this service/.test(text), "the paragraph on key handling is missing");
			await app.shot("12-about");
			await page.keyboard.press("Escape");
			await about.waitFor({ state: "detached" });
			return `page ${(await page.evaluate(() => document.querySelector("[data-version]") === null)) ? "" : ""}client ${client}`;
		});
		await app.expectClean();
		await app.close();
	},

	async files2(env, check) {
		const app = await env.filesTab();
		const { page } = app;
		const { work } = env;
		const root = env.dev.root;
		const exact = name => new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`);
		const row = name => page.locator(".file-row", { has: page.locator(".col-name > .truncate:not(.link-target)", { hasText: exact(name) }) });
		const refresh = () => page.getByRole("button", { name: "Refresh", exact: true }).click();
		const done = name => until(`${name} to finish`, () => page.evaluate(wanted => window.shellSetuDebug.transfers().findLast(item => item.name === wanted)?.status === "done", name), 60000);
		await row("hello.txt").waitFor();

		await check("the footer shows the selected file's owner (uid and gid)", async () => {
			await row("hello.txt").click();
			const foot = await page.locator(".files-foot").innerText();
			const stat = fs.statSync(path.join(root, "hello.txt"));
			assert(foot.includes(`uid ${stat.uid}`) && foot.includes(`gid ${stat.gid}`) && /-rw-r--r--/.test(foot), `footer: ${foot}`);
		});
		await check("permissions: checkboxes and octal follow each other, and chmod reaches the server", async () => {
			fs.writeFileSync(path.join(root, "script.sh"), "#!/bin/sh\necho hi\n", { mode: 0o644 });
			fs.chmodSync(path.join(root, "script.sh"), 0o644);
			await refresh();
			await row("script.sh").click({ button: "right" });
			await page.getByRole("menuitem", { name: "Permissions…" }).click();
			const dialog = page.locator("dialog.permissions");
			await dialog.waitFor();
			const octal = dialog.getByLabel("Octal");
			assert((await octal.inputValue()) === "644", `octal starts at ${await octal.inputValue()}`);
			await dialog.getByRole("checkbox", { name: "Owner execute" }).check();
			await dialog.getByRole("checkbox", { name: "Others read" }).uncheck();
			assert((await octal.inputValue()) === "740", `after two checkboxes the octal field shows ${await octal.inputValue()}`);
			await octal.fill("755");
			assert(await dialog.getByRole("checkbox", { name: "Others execute" }).isChecked(), "typing 755 did not tick others-execute");
			assert((await dialog.locator("output").innerText()) === "rwxr-xr-x", `symbolic form: ${await dialog.locator("output").innerText()}`);
			await octal.fill("9x");
			assert(await dialog.getByRole("button", { name: "Apply" }).isDisabled(), "an invalid mode can be applied");
			await octal.fill("750");
			await app.shot("13-permissions");
			await dialog.getByRole("button", { name: "Apply" }).click();
			await app.toast("Permissions of script.sh set to 750");
			assert((fs.statSync(path.join(root, "script.sh")).mode & 0o777) === 0o750, `mode on the server: ${(fs.statSync(path.join(root, "script.sh")).mode & 0o777).toString(8)}`);
			await until("the new mode in the list", async () => /-rwxr-x---/.test(await row("script.sh").innerText()));
		});
		await check("renaming onto an existing name asks before replacing", async () => {
			fs.writeFileSync(path.join(root, "draft.txt"), "the draft\n");
			fs.writeFileSync(path.join(root, "final.txt"), "the old final\n");
			await refresh();
			await row("draft.txt").click();
			await page.keyboard.press("F2");
			const prompt = page.locator("dialog", { hasText: "Rename “draft.txt”" });
			await prompt.locator("input").fill("final.txt");
			await prompt.getByRole("button", { name: "Rename" }).click();
			const question = page.locator("dialog", { hasText: "Replace “final.txt”?" });
			await question.waitFor();
			await question.getByRole("button", { name: "Cancel" }).click();
			assert(fs.readFileSync(path.join(root, "final.txt"), "utf8") === "the old final\n" && fs.existsSync(path.join(root, "draft.txt")), "cancelling changed something");
			await row("draft.txt").click();
			await page.keyboard.press("F2");
			await prompt.locator("input").fill("final.txt");
			await prompt.getByRole("button", { name: "Rename" }).click();
			await question.getByRole("button", { name: "Replace" }).click();
			await row("draft.txt").waitFor({ state: "detached" });
			assert(fs.readFileSync(path.join(root, "final.txt"), "utf8") === "the draft\n" && !fs.existsSync(path.join(root, "draft.txt")), "the rename did not replace the file");
			// A folder in the way is never replaced.
			await row("final.txt").click();
			await page.keyboard.press("F2");
			const again = page.locator("dialog", { hasText: "Rename “final.txt”" });
			await again.locator("input").fill("notes");
			await again.getByRole("button", { name: "Rename" }).click();
			await again.getByText("A folder named “notes” already exists here.").waitFor();
			await page.keyboard.press("Escape");
		});
		const tree = path.join(work, "site");
		const treeFiles = { "index.html": "<h1>site</h1>\n", "css/main.css": "body{}\n", "css/themes/dark.css": "html{}\n", "js/app.js": "run()\n" };
		await check("uploading a folder with the folder picker recreates its tree", async () => {
			for (const [name, content] of Object.entries(treeFiles)) {
				fs.mkdirSync(path.dirname(path.join(tree, name)), { recursive: true });
				fs.writeFileSync(path.join(tree, name), content);
			}
			await page.locator(".files-actions input[webkitdirectory]").setInputFiles(tree);
			await done("dark.css");
			await done("app.js");
			for (const [name, content] of Object.entries(treeFiles)) {
				const remote = path.join(root, "site", name);
				assert(fs.existsSync(remote) && fs.readFileSync(remote, "utf8") === content, `site/${name} is missing or differs on the server`);
			}
			await row("site").waitFor();
		});
		await check("dropping a folder uploads it too, merging into one that exists after asking", async () => {
			// A drop that carries a folder: the browser hands the page entries to walk, modelled here the way
			// Chromium provides them (readEntries in batches, ending with an empty one).
			await page.evaluate(() => {
				const file = (name, text) => ({ isFile: true, isDirectory: false, name, file: resolve => resolve(new File([text], name)) });
				const folder = (name, children) => ({
					isFile: false,
					isDirectory: true,
					name,
					createReader() {
						let handed = false;
						return { readEntries: resolve => resolve(handed ? [] : ((handed = true), children)) };
					},
				});
				const dropped = folder("site", [file("index.html", "<h1>dropped</h1>\n"), folder("img", [file("readme.txt", "images go here\n")])]);
				const loose = new File(["loose file\n"], "loose.txt");
				const event = new Event("drop", { bubbles: true, cancelable: true });
				Object.defineProperty(event, "dataTransfer", {
					value: {
						types: ["Files"],
						items: [
							{ kind: "file", webkitGetAsEntry: () => dropped, getAsFile: () => null },
							{ kind: "file", webkitGetAsEntry: () => ({ isFile: true, isDirectory: false, name: "loose.txt" }), getAsFile: () => loose },
						],
					},
				});
				document.querySelector(".files").dispatchEvent(event);
			});
			const question = page.locator("dialog", { hasText: "Replace “site”?" });
			await question.waitFor();
			assert(/everything else is kept/.test(await question.innerText()), `the question reads: ${await question.innerText()}`);
			await question.getByRole("button", { name: "Replace" }).click();
			await done("readme.txt");
			await done("loose.txt");
			await done("index.html");
			assert(fs.readFileSync(path.join(root, "site/index.html"), "utf8") === "<h1>dropped</h1>\n", "site/index.html was not replaced");
			assert(fs.readFileSync(path.join(root, "site/img/readme.txt"), "utf8") === "images go here\n", "site/img/readme.txt is missing");
			assert(fs.readFileSync(path.join(root, "site/css/main.css"), "utf8") === "body{}\n", "a file that was not part of the drop is gone");
			assert(fs.readFileSync(path.join(root, "loose.txt"), "utf8") === "loose file\n", "loose.txt is missing");
		});
		await check("several selected files download one after the other", async () => {
			const wanted = { "multi-1.txt": "first\n", "multi-2.txt": "second\n", "multi-3.txt": "third\n" };
			for (const [name, content] of Object.entries(wanted)) fs.writeFileSync(path.join(root, name), content);
			await refresh();
			const downloads = [];
			const collect = download => downloads.push(download);
			page.on("download", collect);
			await page.evaluate(() => {
				window.__mostDownloads = 0;
				window.__watch = setInterval(() => {
					const active = window.shellSetuDebug.transfers().filter(item => item.kind === "download" && item.status === "active").length;
					window.__mostDownloads = Math.max(window.__mostDownloads, active);
				}, 1);
			});
			await row("multi-1.txt").click();
			await row("multi-3.txt").click({ modifiers: ["Shift"] });
			assert(/3 selected/.test(await page.locator(".files-foot").innerText()), `footer: ${await page.locator(".files-foot").innerText()}`);
			await page.getByRole("button", { name: "Download selected" }).click();
			await until("three downloads", () => downloads.length === 3, 30000);
			page.off("download", collect);
			for (const download of downloads) {
				const saved = path.join(work, `saved-${download.suggestedFilename()}`);
				await download.saveAs(saved);
				assert(fs.readFileSync(saved, "utf8") === wanted[download.suggestedFilename()], `${download.suggestedFilename()} differs`);
			}
			const most = await page.evaluate(() => (clearInterval(window.__watch), window.__mostDownloads));
			assert(most === 1, `${most} downloads ran at the same time`);
			assert(downloads.map(d => d.suggestedFilename()).join() === "multi-1.txt,multi-2.txt,multi-3.txt", `order: ${downloads.map(d => d.suggestedFilename())}`);
		});
		await check("“Open terminal here” opens a terminal tab on the host, in that folder, quoting awkward names", async () => {
			const awkward = "it's a $HOME folder";
			fs.mkdirSync(path.join(root, awkward));
			await refresh();
			await row(awkward).click({ button: "right" });
			await page.getByRole("menuitem", { name: "Open terminal here" }).click();
			await until("a terminal tab beside the Files tab", async () => (await app.tabs()).join() === "files:dev,terminal:dev");
			assert((await app.tab("terminal", "dev").getAttribute("aria-selected")) === "true", "the new terminal tab is not in front");
			await app.waitConnected();
			await until("the keyboard in the terminal", () => page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")));
			await app.waitTerminal(/cd -- '.*it'\\''s a \$HOME folder'/);
			await app.run("pwd");
			await app.waitTerminal(new RegExp(`^${`${root}/${awkward}`.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "m"));
			// The button above the list does the same for the folder shown.
			await app.tab("files", "dev").click();
			await row("notes").dblclick();
			await row("todo.md").waitFor();
			await page.locator(".files-actions").getByRole("button", { name: "Open terminal here" }).click();
			await until("a second terminal tab", async () => (await app.tabs()).join() === "files:dev,terminal:dev,terminal:dev (2)");
			await app.waitConnected();
			await app.waitTerminal(/cd -- /);
			await app.run("pwd");
			await app.waitTerminal(new RegExp(`^${`${root}/notes`.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "m"));
			await page.getByRole("button", { name: "Close dev (2)" }).click();
			await page.getByRole("button", { name: "Close session" }).click();
			await app.tab("files", "dev").click();
			await page.getByRole("button", { name: "Up one folder" }).click();
			await row("hello.txt").waitFor();
			fs.rmSync(path.join(root, awkward), { recursive: true });
		});
		await check("“Open terminal here” opens nothing and types nothing for a folder whose name holds control characters", async () => {
			// Typed as keystrokes, Ctrl-U (\x15) would discard "cd -- 'x" and the newline would run the rest as root.
			const hostile = "x\x15touch pwned-marker\n";
			fs.mkdirSync(path.join(root, hostile));
			fs.writeFileSync(path.join(root, hostile, "inside.txt"), "x\n");
			await refresh();
			const hostileRow = page.locator(".file-row", { hasText: "touch pwned-marker" });
			await hostileRow.click({ button: "right" });
			await page.getByRole("menuitem", { name: "Open terminal here" }).click();
			const refusal = page.locator(".toast", { hasText: "This folder's name contains control characters; cd to it by hand." });
			await refusal.first().waitFor();
			// Inside the folder, the entry of the empty-space menu and the button (the current path) are refused the same way.
			await hostileRow.dblclick();
			await row("inside.txt").waitFor();
			await page.locator("[aria-label^='Files in']").click({ button: "right", position: { x: 60, y: 200 } });
			await page.getByRole("menuitem", { name: "Open terminal here" }).click();
			await until("the second refusal", async () => (await refusal.count()) === 2);
			await page.locator(".files-actions").getByRole("button", { name: "Open terminal here" }).click();
			await until("the third refusal", async () => (await refusal.count()) === 3);
			await sleep(500);
			assert((await app.tabs()).join() === "files:dev,terminal:dev", `a tab was opened for it: ${await app.tabs()}`);
			assert(!fs.existsSync(path.join(root, "pwned-marker")), "the folder's name ran a command in the shell");
			await page.getByRole("button", { name: "Up one folder" }).click();
			await row("hello.txt").waitFor();
			// The terminal that is open on this host was not typed into either.
			await app.tab("terminal", "dev").click();
			const screen = await app.terminal();
			assert(!/pwned/.test(screen), `something was typed into the terminal: ${JSON.stringify(screen.slice(-200))}`);
			await app.run("echo untouched-$((3*3))");
			await app.waitTerminal(/^untouched-9$/m);
			fs.rmSync(path.join(root, hostile), { recursive: true });
			fs.rmSync(path.join(root, "pwned-marker"), { force: true });
		});
		await app.expectClean();
		await app.close();
		for (const name of ["site", "loose.txt", "multi-1.txt", "multi-2.txt", "multi-3.txt", "script.sh", "final.txt"]) fs.rmSync(path.join(root, name), { recursive: true, force: true });
	},

	async places(env, check) {
		const app = await env.filesTab();
		const { page } = app;
		const { dev } = env;
		const root = dev.root;
		const pane = page.locator(".pane:not([hidden])");
		const exact = name => new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`);
		const row = name => page.locator(".file-row", { has: page.locator(".col-name > .truncate:not(.link-target)", { hasText: exact(name) }) });
		const crumbs = async () => (await page.locator(".crumb button").allInnerTexts()).join("/").replace(/^\/\//, "/");
		const places = pane.locator(".places");
		const place = name => places.locator(".place", { has: page.locator(".place-name", { hasText: exact(name) }) });
		const shown = () => places.locator(".place-name").allInnerTexts();
		const marked = () => places.locator(".place[aria-current=true] .place-name").allInnerTexts();
		const isMarked = name => until(`“${name}” marked as the current place`, async () => (await marked()).join() === name);
		const focused = () => page.evaluate(() => (document.activeElement?.classList.contains("place") ? document.activeElement.querySelector(".place-name").textContent : (document.activeElement?.getAttribute("aria-label") ?? "")));
		const toggle = pane.getByRole("button", { name: "Places", exact: true });
		// What the server has directly under "/": the development server serves the machine's own file system.
		const isDirectory = name => {
			try {
				return fs.statSync(path.join("/", name)).isDirectory();
			} catch {
				return false;
			}
		};
		const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
		const topLevel = hidden =>
			fs
				.readdirSync("/")
				.filter(name => isDirectory(name) && (hidden || !name.startsWith(".")))
				.sort(collator.compare);
		// Two folders on the way down from "/" to somewhere inside a top-level folder.
		const top = topLevel(false).find(name => name === "etc") ?? topLevel(false)[0];
		const inside = fs.readdirSync(path.join("/", top), { withFileTypes: true }).find(entry => entry.isDirectory() && !entry.name.startsWith("."))?.name;
		await row("hello.txt").waitFor();

		await check("beside the list: Home with its path, “/”, and the server's top-level folders by name; Home is the current one", async () => {
			const want = ["Home", "/", ...topLevel(false)];
			await until(`the places to be ${want}`, async () => (await shown()).join() === want.join());
			assert(want.length > 4, `this machine has too few folders under / to tell: ${want}`);
			assert((await place("Home").locator(".place-hint").innerText()) === root, `Home's hint: ${await place("Home").locator(".place-hint").innerText()}`);
			await isMarked("Home");
			assert((await places.locator("ul > li > button.place").count()) === want.length, "the places are not a list of buttons");
			// A link to a folder (/bin on most systems) is a place; a file under "/" is not.
			const files = fs.readdirSync("/").filter(name => !isDirectory(name));
			assert(files.every(name => !want.includes(name)), `a file is among the places: ${files}`);
			const box = await places.boundingBox();
			const list = await pane.locator(".filelist").boundingBox();
			assert(box.width >= 180 && box.width <= 200, `the places are ${box.width} px wide`);
			assert(Math.abs(box.x + box.width - list.x) < 1.5 && list.width > 600, `the list (${list.width} px) does not start where the places end`);
			assert(!(await toggle.isVisible()), "the button for narrow panels shows beside the places");
			// The list was not held up or disturbed: it shows the home folder and has the keyboard.
			assert((await crumbs()) === root, `breadcrumb: ${await crumbs()}`);
			await until("the keyboard in the file list", () => page.evaluate(() => document.activeElement?.classList.contains("filelist-body")));
			await app.shot("16-places-home");
			return `${want.length} places, ${Math.round(box.width)} px wide`;
		});
		await check("hidden top-level folders follow the hidden-files toggle", async () => {
			await page.getByRole("button", { name: "Show hidden files" }).click();
			await row(".profile").waitFor();
			const all = ["Home", "/", ...topLevel(true)];
			await until(`the places to be ${all}`, async () => (await shown()).join() === all.join());
			await page.getByRole("button", { name: "Show hidden files" }).click();
			await row(".profile").waitFor({ state: "detached" });
			const some = ["Home", "/", ...topLevel(false)];
			await until(`the places to be ${some}`, async () => (await shown()).join() === some.join());
			return `${all.length - some.length} hidden under /`;
		});
		await check("clicking a place goes there and marks it, also from deeper inside; Back returns, and Home is marked again", async () => {
			await place(top).click();
			await until(`the list in /${top}`, async () => (await crumbs()) === `/${top}`);
			await isMarked(top);
			await until("the keyboard in the file list", () => page.evaluate(() => document.activeElement?.classList.contains("filelist-body")));
			if (inside) {
				await row(inside).dblclick();
				await until(`the list in /${top}/${inside}`, async () => (await crumbs()) === `/${top}/${inside}`);
				await isMarked(top);
				await app.shot("16-places-inside");
				await page.getByRole("button", { name: "Back", exact: true }).click();
				await until(`the list in /${top} again`, async () => (await crumbs()) === `/${top}`);
			}
			await page.getByRole("button", { name: "Back", exact: true }).click();
			await row("hello.txt").waitFor();
			await isMarked("Home");
			// Inside the home folder it is still Home, although a top-level folder contains that too.
			await row("notes").dblclick();
			await row("todo.md").waitFor();
			await isMarked("Home");
			await place("/").click();
			await until("the list in /", async () => (await crumbs()) === "/");
			await isMarked("/");
			await place("Home").click();
			await row("hello.txt").waitFor();
			await isMarked("Home");
			await page.getByRole("button", { name: "Back", exact: true }).click();
			await until("the list in / again", async () => (await crumbs()) === "/");
			await page.getByRole("button", { name: "Forward", exact: true }).click();
			await row("hello.txt").waitFor();
		});
		await check("by keyboard: one Tab stop, arrows move within, Enter opens and the keyboard stays", async () => {
			await pane.getByRole("button", { name: "Open terminal here" }).focus();
			await page.keyboard.press("Tab");
			assert((await focused()) === "Home", `Tab went to ${await focused()}`);
			assert(await page.evaluate(() => document.activeElement.matches(":focus-visible") && getComputedStyle(document.activeElement).outlineStyle !== "none"), "the focused place shows no focus ring");
			await page.keyboard.press("ArrowDown");
			assert((await focused()) === "/", `ArrowDown went to ${await focused()}`);
			await page.keyboard.press("End");
			assert((await focused()) === topLevel(false).at(-1), `End went to ${await focused()}`);
			await page.keyboard.press("Home");
			await page.keyboard.press("ArrowUp");
			assert((await focused()) === "Home", `Home and ArrowUp went to ${await focused()}`);
			await page.keyboard.press("ArrowDown");
			await page.keyboard.press("ArrowDown");
			const second = topLevel(false)[0];
			assert((await focused()) === second, `two down is ${await focused()}, want ${second}`);
			await page.keyboard.press("Enter");
			await until(`the list in /${second}`, async () => (await crumbs()) === `/${second}`);
			await isMarked(second);
			assert((await focused()) === second, `after Enter the keyboard is on ${await focused()}`);
			// One Tab stop: the next Tab is in the list, and Shift+Tab comes back to the current place.
			await page.keyboard.press("Tab");
			await until("the next Tab stop to be past the places", async () => !(await page.evaluate(() => document.activeElement?.classList.contains("place"))));
			await place("Home").click();
			await row("hello.txt").waitFor();
		});
		await check("the server going away and coming back: the places wait, then are there again and work", async () => {
			await dev.stop();
			const banner = pane.locator(".banner", { hasText: "Connection lost" });
			await banner.waitFor({ timeout: 45000 });
			assert(await place("/").isDisabled(), "a place can be clicked without a connection");
			assert((await shown()).length > 4, `the places went away with the connection: ${await shown()}`);
			await dev.start();
			await banner.getByRole("button", { name: "Reconnect now" }).click().catch(() => undefined);
			await app.waitConnected(60000);
			await banner.waitFor({ state: "detached" });
			await row("hello.txt").waitFor();
			const want = ["Home", "/", ...topLevel(false)];
			await until(`the places to be ${want}`, async () => (await shown()).join() === want.join() && !(await place(top).isDisabled()));
			await isMarked("Home");
			await place(top).click();
			await until(`the list in /${top}`, async () => (await crumbs()) === `/${top}`);
			await isMarked(top);
			await pane.getByRole("button", { name: "Refresh", exact: true }).click();
			await until(`the places still ${want}`, async () => (await shown()).join() === want.join());
			app.problems.length = 0;
		});
		await check("in a narrow tab the list keeps the width: the places come up from a button, go there, and go away", async () => {
			await page.setViewportSize({ width: 1024, height: 700 });
			await until("the places to be out of the way", async () => !(await places.isVisible()) && (await toggle.isVisible()));
			const list = await pane.locator(".filelist").boundingBox();
			const whole = await pane.boundingBox();
			assert(Math.abs(list.width - whole.width) < 1, `the list is ${list.width} px of ${whole.width}`);
			assert((await toggle.getAttribute("aria-expanded")) === "false", "the button says the places are up");
			await toggle.click();
			await places.waitFor();
			assert((await toggle.getAttribute("aria-expanded")) === "true", "the button does not say the places are up");
			await until("the keyboard on the current place", async () => (await focused()) === top);
			const over = await places.boundingBox();
			const still = await pane.locator(".filelist").boundingBox();
			assert(still.width === list.width && over.x + over.width < whole.x + whole.width && over.y + over.height <= whole.y + whole.height, "the places squeeze the list or leave the tab");
			await sleep(200);
			await app.shot("16-places-narrow");
			await page.keyboard.press("Escape");
			await places.waitFor({ state: "hidden" });
			assert((await focused()) === "Places", `after Esc the keyboard is on ${await focused()}`);
			await page.keyboard.press("Enter");
			await places.waitFor();
			await place("Home").click();
			await row("hello.txt").waitFor();
			await places.waitFor({ state: "hidden" });
			await until("the keyboard in the file list", () => page.evaluate(() => document.activeElement?.classList.contains("filelist-body")));
			// A click elsewhere puts them away too.
			await toggle.click();
			await places.waitFor();
			await pane.locator(".files-foot").click();
			await places.waitFor({ state: "hidden" });
			await page.setViewportSize({ width: 720, height: 560 });
			await toggle.click();
			await places.waitFor();
			const small = await page.evaluate(() => ({ scrollWidth: document.documentElement.scrollWidth, scrollHeight: document.documentElement.scrollHeight, width: innerWidth, height: innerHeight }));
			assert(small.scrollWidth <= small.width && small.scrollHeight <= small.height, `720×560: the page scrolls: ${small.scrollWidth}×${small.scrollHeight}`);
			const low = await places.boundingBox();
			const tab = await pane.boundingBox();
			assert(low.y + low.height <= tab.y + tab.height, "720×560: the places run out of the tab");
			await sleep(200);
			await app.shot("16-places-720");
			await page.keyboard.press("Escape");
			await page.setViewportSize({ width: 1440, height: 900 });
			await until("the places beside the list again", async () => (await places.isVisible()) && !(await toggle.isVisible()));
			await isMarked("Home");
		});
		await app.expectClean();
		await app.close();
	},

	async filestabs(env, check) {
		const { dev } = env;
		const app = await env.connected();
		const { page } = app;
		const row = name => page.locator(".pane:not([hidden]) .file-row", { has: page.locator(".col-name > .truncate:not(.link-target)", { hasText: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) }) });
		const inFront = async () => (await app.tabs())[await page.locator(".tab").evaluateAll(tabs => tabs.findIndex(tab => tab.getAttribute("aria-selected") === "true"))];
		let dialogs = 0;
		page.on("dialog", dialog => {
			dialogs++;
			void dialog.accept();
		});
		await app.run("echo terminal-marker");

		await check("a terminal and a Files tab on the same host, side by side in the tab strip", async () => {
			await app.openFiles("dev", { trust: false });
			assert((await app.tabs()).join() === "terminal:dev,files:dev", `tabs: ${await app.tabs()}`);
			assert((await page.locator("dialog", { hasText: "Trust dev?" }).count()) === 0, "a host that is already trusted was asked about again");
			await row("hello.txt").waitFor();
			assert((await page.locator(".tab[data-kind=files] .tab-kind svg").count()) === 1 && (await page.locator(".tab[data-kind=terminal] .tab-kind svg").count()) === 1, "a tab does not show what kind it is");
			assert(/root@dev/.test(await app.statusBar()) && (await page.locator(".statusbar").getByRole("button", { name: "Snippets" }).count()) === 0, "the status bar offers a Files tab what only a terminal can do");
			await app.shot("15-terminal-and-files");
			// The terminal is untouched by its neighbour, and its own connection.
			await app.tab("terminal", "dev").click();
			await app.waitTerminal(/^terminal-marker$/m);
			await app.run("echo both-alive");
			await app.waitTerminal(/^both-alive$/m);
			const live = await page.evaluate(() => window.shellSetuDebug.sessions().map(session => `${session.kind}:${session.state.status}`));
			assert(live.join() === "terminal:connected,files:connected", `sessions: ${live}`);
		});
		await check("from the terminal, the status bar and the shortcut go to the host's Files tab; a second click opens no second one", async () => {
			await page.locator(".statusbar").getByRole("button", { name: "Open files for this host" }).click();
			await until("the Files tab in front", async () => (await inFront()) === "files:dev");
			await app.tab("terminal", "dev").click();
			await app.focusTerminal();
			await page.keyboard.press("Control+Shift+E");
			await until("the Files tab in front", async () => (await inFront()) === "files:dev");
			assert((await app.tabs()).join() === "terminal:dev,files:dev", `tabs: ${await app.tabs()}`);
			// Typed into the shell, Ctrl+Shift+E would have been Ctrl-E; nothing reached it.
			await app.tab("terminal", "dev").click();
			await app.run("echo after-shortcut");
			await app.waitTerminal(/^after-shortcut$/m);
		});
		await check("several Files tabs: Ctrl-click the folder button, another host, and the palette lists them by kind", async () => {
			await page.getByRole("button", { name: "Open files on dev", exact: true }).click({ modifiers: ["Control"] });
			await until("a second Files tab on dev", async () => (await app.tabs()).join() === "terminal:dev,files:dev,files:dev (2)");
			await app.waitConnected();
			await row("hello.txt").waitFor();
			await app.openFiles("other");
			await row("other.txt").waitFor();
			assert((await app.tabs()).join() === "terminal:dev,files:dev,files:dev (2),files:other", `tabs: ${await app.tabs()}`);
			await page.keyboard.press("Control+Shift+K");
			const palette = page.locator("dialog.palette");
			await palette.locator("input:focus").waitFor();
			const titles = await palette.locator(".palette-title").allInnerTexts();
			for (const wanted of ["Terminal: dev", "Files: dev", "Files: dev (2)", "Files: other", "Open files on dev", "Open files on down", "Open terminal here"]) assert(titles.includes(wanted), `the palette does not offer “${wanted}”: ${titles.join(" | ")}`);
			await app.shot("15-palette");
			await page.keyboard.press("Escape");
			await palette.waitFor({ state: "detached" });
			// Dragging a tab moves it, whatever its kind.
			await app.tab("files", "other").dragTo(app.tab("terminal", "dev"));
			await until("the dragged tab in first place", async () => (await app.tabs())[0] === "files:other");
			await app.tab("files", "other").dragTo(app.tab("files", "dev (2)"));
			await until("the order back", async () => (await app.tabs()).join() === "terminal:dev,files:dev,files:dev (2),files:other");
		});
		await check("uploading and downloading in a Files tab while the host's terminal runs", async () => {
			await app.tab("files", "dev").click();
			await page.locator(".pane:not([hidden]) .files-actions input[type=file]:not([webkitdirectory])").setInputFiles({ name: "from-a-files-tab.txt", mimeType: "text/plain", buffer: Buffer.from("sent from a Files tab\n") });
			await row("from-a-files-tab.txt").waitFor();
			assert(fs.readFileSync(path.join(dev.root, "from-a-files-tab.txt"), "utf8") === "sent from a Files tab\n", "the upload differs on the server");
			await row("from-a-files-tab.txt").click();
			const downloading = page.waitForEvent("download");
			await page.locator(".pane:not([hidden])").getByRole("button", { name: "Download selected" }).click();
			const saved = path.join(env.work, "from-a-files-tab.saved");
			await (await downloading).saveAs(saved);
			assert(fs.readFileSync(saved, "utf8") === "sent from a Files tab\n", "the download differs");
			// The second Files tab on the host is another connection, and sees the file after a refresh.
			await app.tab("files", "dev (2)").click();
			await page.locator(".pane:not([hidden])").getByRole("button", { name: "Refresh", exact: true }).click();
			await row("from-a-files-tab.txt").waitFor();
			await app.tab("terminal", "dev").click();
			await app.run("cat from-a-files-tab.txt");
			await app.waitTerminal(/^sent from a Files tab$/m);
			fs.rmSync(path.join(dev.root, "from-a-files-tab.txt"));
		});
		await check("the server going away: a Files tab says so, reconnects by itself and lists again where it was", async () => {
			await app.tab("files", "dev").click();
			await row("notes").dblclick();
			await row("todo.md").waitFor();
			await dev.stop();
			const banner = page.locator(".pane:not([hidden]) .banner", { hasText: "Connection lost" });
			await banner.waitFor({ timeout: 45000 });
			await page.locator(".pane:not([hidden]) .files-message", { hasText: "Not connected" }).waitFor();
			assert(await page.locator(".pane:not([hidden])").getByRole("button", { name: "Upload", exact: true }).isDisabled(), "uploads are offered without a connection");
			await app.shot("15-files-reconnecting");
			await dev.start();
			await banner.getByRole("button", { name: "Reconnect now" }).click().catch(() => undefined);
			await app.waitConnected(60000);
			await banner.waitFor({ state: "detached" });
			await row("todo.md").waitFor();
			fs.writeFileSync(path.join(dev.root, "notes/after-reconnect.txt"), "x");
			await page.locator(".pane:not([hidden])").getByRole("button", { name: "Refresh", exact: true }).click();
			await row("after-reconnect.txt").waitFor();
			fs.rmSync(path.join(dev.root, "notes/after-reconnect.txt"));
			app.problems.length = 0;
		});
		await check("after a reload every tab is back as what it was, and one click reconnects terminals and files alike", async () => {
			await app.tab("files", "dev (2)").click();
			await page.reload();
			assert(dialogs === 1, `${dialogs} leave-page questions were shown`);
			await page.locator(".identity-import").waitFor();
			await until("four tabs", async () => (await app.tabs()).join() === "terminal:dev,files:dev,files:dev (2),files:other");
			assert((await inFront()) === "files:dev (2)", `in front: ${await inFront()}`);
			const stored = await page.evaluate(() => JSON.parse(localStorage.getItem("shellsetu.tabs.v1")));
			assert(JSON.stringify(stored.tabs.map(tab => tab.kind ?? "terminal")) === JSON.stringify(["terminal", "files", "files", "files"]) && stored.active === 2, `stored: ${JSON.stringify(stored)}`);
			const card = page.locator(".pane:not([hidden]) .connect-card");
			assert(/root@dev/.test(await card.innerText()) && /open before the page was reloaded/.test(await card.innerText()), `placeholder: ${await card.innerText()}`);
			assert((await page.locator(".file-row").count()) === 0, "files are listed without a connection");
			await app.shot("15-restored-files-tab");
			await card.getByRole("button", { name: "Import identity and reconnect 4 tabs" }).click();
			const dialog = page.locator("dialog.identity-dialog");
			const inputs = dialog.locator("input[type=file]");
			await inputs.nth(0).setInputFiles(dev.file("id_ed25519"));
			await inputs.nth(1).setInputFiles(dev.file("id_ed25519-cert.pub"));
			await dialog.getByRole("button", { name: "Use and reconnect" }).click();
			await app.waitConnected();
			await row("hello.txt").waitFor();
			await app.tab("files", "other").click();
			await app.waitConnected();
			await row("other.txt").waitFor();
			await app.tab("terminal", "dev").click();
			await app.waitConnected();
			await app.run("echo restored-$((2*2))");
			await app.waitTerminal(/^restored-4$/m);
			await app.expectClean();
		});
		await check("with every tab closed the first screen offers both: a shell, or a host's files through the palette", async () => {
			for (const [label, confirm] of [["Close files other", "Close files"], ["Close files dev (2)", "Close files"], ["Close files dev", "Close files"], ["Close dev", "Close session"]]) {
				await page.getByRole("button", { name: label, exact: true }).click();
				await page.locator("dialog").getByRole("button", { name: confirm }).click();
			}
			const empty = page.locator(".empty");
			await empty.waitFor();
			assert(/folder button beside it to browse its files/.test(await empty.innerText()), `the first screen reads: ${await empty.innerText()}`);
			await empty.getByRole("button", { name: "Open files" }).click();
			const palette = page.locator("dialog.palette");
			await palette.locator("input:focus").waitFor();
			const offered = await palette.locator(".palette-title").allInnerTexts();
			assert(offered.join() === "Open files on dev,Open files on down,Open files on other", `the palette offers ${offered.join(" | ")}`);
			// Typing goes on where the field left off.
			await page.keyboard.type("oth");
			await until("one entry left", async () => (await palette.locator(".palette-title").allInnerTexts()).join() === "Open files on other");
			await page.keyboard.press("Enter");
			await app.waitConnected();
			await row("other.txt").waitFor();
			assert((await app.tabs()).join() === "files:other", `tabs: ${await app.tabs()}`);
			// With no tab in front the shortcut asks which host, the same way.
			await page.getByRole("button", { name: "Close files other" }).click();
			await page.locator("dialog").getByRole("button", { name: "Close files" }).click();
			await empty.waitFor();
			await page.keyboard.press("Control+Shift+E");
			await palette.locator("input:focus").waitFor();
			assert((await palette.locator("input").inputValue()) === "Open files on ", `the palette opened with “${await palette.locator("input").inputValue()}”`);
			await page.keyboard.press("Escape");
		});
		await check("without an identity the folder button asks for one first, then opens the files", async () => {
			await page.getByRole("button", { name: "Remove identity" }).click();
			await page.locator("dialog").getByRole("button", { name: /Remove/ }).click().catch(() => undefined);
			await page.locator(".identity-import").waitFor();
			await page.getByRole("button", { name: "Open files on dev", exact: true }).click();
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.locator(".notice", { hasText: "Import your key to open the files on dev" }).waitFor();
			const inputs = dialog.locator("input[type=file]");
			await inputs.nth(0).setInputFiles(dev.file("id_ed25519"));
			await inputs.nth(1).setInputFiles(dev.file("id_ed25519-cert.pub"));
			await dialog.getByRole("button", { name: "Use and connect" }).click();
			await app.waitConnected();
			await row("hello.txt").waitFor();
			assert((await app.tabs()).join() === "files:dev", `tabs: ${await app.tabs()}`);
		});
		await app.expectClean();
		await app.close();
	},

	async keyboard(env, check) {
		const { dev } = env;
		const app = await env.open({ viewport: { width: 1024, height: 700 } });
		const { page } = app;
		const focused = () => page.evaluate(() => document.activeElement?.getAttribute("aria-label") || document.activeElement?.className || document.activeElement?.tagName);
		await page.locator(".host").first().waitFor();

		await check("Tab order starts in the sidebar: palette, host filter, hosts", async () => {
			const order = [];
			for (let i = 0; i < 5; i++) {
				await page.keyboard.press("Tab");
				order.push(await focused());
			}
			assert(order.join(" > ").startsWith("Open command palette > Filter hosts > Refresh host list > host-main"), `order: ${order.join(" > ")}`);
			return order.join(" > ");
		});
		await check("connecting without an identity opens the import dialog; Esc closes it and focus goes back", async () => {
			await page.getByLabel("Filter hosts").focus();
			await page.keyboard.type("dev");
			await page.keyboard.press("Enter");
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.locator(".notice", { hasText: "Import your key to connect to dev" }).waitFor();
			await app.shot("12-1024-identity-dialog");
			await page.keyboard.press("Escape");
			await dialog.waitFor({ state: "detached" });
			assert((await focused()) === "Filter hosts", `focus went to ${await focused()}`);
		});
		await check("with an identity, the whole way to a shell needs only the keyboard", async () => {
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await page.getByLabel("Filter hosts").focus();
			await page.keyboard.press("Enter");
			const question = page.locator("dialog", { hasText: "Trust dev?" });
			await question.waitFor();
			assert(await page.evaluate(() => document.activeElement?.textContent.trim() === "Trust and connect"), "the host key question does not start on its answer");
			await page.keyboard.press("Enter");
			await app.waitConnected();
			await until("focus in the terminal", () => page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")));
			await page.keyboard.type("echo keyboard-only-$((8*8))");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^keyboard-only-64$/m);
		});
		await check("palette by keyboard: open the host's files, walk the list, preview a file, Esc back, and back to the shell", async () => {
			await page.keyboard.press("Control+Shift+K");
			await page.locator("dialog.palette input:focus").waitFor();
			await page.keyboard.type("open files dev");
			const first = page.locator(".palette-item[aria-selected=true]");
			assert((await first.locator(".palette-title").innerText()) === "Open files on dev", `the palette offers ${await first.innerText()}`);
			await page.keyboard.press("Enter");
			await page.locator(".file-row").first().waitFor();
			assert((await app.tabs()).join() === "terminal:dev,files:dev", `tabs: ${await app.tabs()}`);
			// The Files tab hands the keyboard to its list as soon as there is one.
			await until("focus in the file list", async () => (await focused()) === "Files in " + dev.root);
			await page.keyboard.type("hello.t");
			await until("the cursor on hello.txt", async () => /hello\.txt/.test(await page.locator(".file-row[data-cursor]").innerText().catch(() => "")));
			await page.keyboard.press("Enter");
			const viewer = page.locator("dialog.viewer");
			await viewer.waitFor();
			await app.shot("12-1024-viewer");
			await page.keyboard.press("Escape");
			await viewer.waitFor({ state: "detached" });
			assert((await focused()) === "Files in " + dev.root, `focus went to ${await focused()}`);
			// The tab strip is one Tab stop; the previous-tab shortcut goes straight back to the shell.
			await page.keyboard.press("Alt+Shift+ArrowLeft");
			await until("the keyboard back in the terminal", () => page.evaluate(() => document.activeElement?.classList.contains("xterm-helper-textarea")));
			await page.keyboard.type("echo back-in-the-shell");
			await page.keyboard.press("Enter");
			await app.waitTerminal(/^back-in-the-shell$/m);
			await page.keyboard.press("Alt+Shift+ArrowRight");
			await until("focus in the file list again", async () => (await focused()) === "Files in " + dev.root);
		});
		await check("at 1024×700 and at 720×560 nothing overflows: the file browser fills the tab, the terminal keeps its columns", async () => {
			const measure = () =>
				page.evaluate(() => {
					const box = selector => document.querySelector(selector)?.getBoundingClientRect();
					const actions = document.querySelector(".pane:not([hidden]) .files-actions");
					return {
						scrollWidth: document.documentElement.scrollWidth,
						scrollHeight: document.documentElement.scrollHeight,
						width: innerWidth,
						height: innerHeight,
						pane: box(".pane:not([hidden])"),
						files: box(".pane:not([hidden]) .files"),
						list: box(".pane:not([hidden]) .filelist-body"),
						status: box(".statusbar"),
						actionsOverflow: actions.scrollWidth - actions.clientWidth,
					};
				});
			const fits = (layout, where) => {
				assert(layout.scrollWidth <= layout.width && layout.scrollHeight <= layout.height, `${where}: the page scrolls: ${layout.scrollWidth}×${layout.scrollHeight} in ${layout.width}×${layout.height}`);
				assert(Math.abs(layout.files.width - layout.pane.width) < 1 && Math.abs(layout.files.height - layout.pane.height) < 1, `${where}: the file browser does not fill its tab`);
				assert(layout.status.bottom <= layout.height + 0.5 && layout.list.height > 150, `${where}: list ${layout.list.height} px high`);
				assert(layout.actionsOverflow <= 0, `${where}: the buttons above the list overflow by ${layout.actionsOverflow} px`);
			};
			const wide = await measure();
			fits(wide, "1024×700");
			await app.shot("12-1024-layout");
			await page.setViewportSize({ width: 720, height: 560 });
			const narrow = await until("the narrow layout", async () => {
				const layout = await measure();
				return layout.width === 720 && layout;
			});
			fits(narrow, "720×560");
			await app.shot("12-720-layout");
			await page.setViewportSize({ width: 1024, height: 700 });
			await page.keyboard.press("Alt+Shift+ArrowLeft");
			const cols = await until("the terminal fitted again", async () => {
				const fitted = await page.evaluate(() => window.shellSetuDebug.active().term?.cols ?? 0);
				return fitted >= 80 && fitted;
			});
			return `file list ${Math.round(wide.list.height)} px high at 1024×700, ${Math.round(narrow.list.height)} px at 720×560; terminal ${cols} columns`;
		});
		await check("every button has an accessible name", async () => {
			const unnamed = await page.evaluate(() =>
				[...document.querySelectorAll("button, [role=button], input:not([type=hidden]):not([hidden]), select, textarea")]
					.filter(element => !element.closest("[hidden]") && !element.classList.contains("xterm-helper-textarea"))
					.filter(element => !(element.getAttribute("aria-label") || element.getAttribute("title") || element.textContent.trim() || element.labels?.length || element.getAttribute("placeholder")))
					.map(element => element.outerHTML.slice(0, 120)),
			);
			assert(unnamed.length === 0, `no name: ${unnamed.join(" | ")}`);
		});
		await app.expectClean();
		await app.close();
	},

	async reload(env, check) {
		const { dev, other } = env;
		const app = await env.open();
		const { page } = app;
		// The certificate `other` issued: the same key, valid for the user "deploy".
		await app.importIdentity(dev.file("id_ed25519"), other.file("id_ed25519-cert.pub"));
		let dialogs = 0;
		page.on("dialog", dialog => {
			dialogs++;
			void dialog.accept();
		});

		await check("“Connect as” another user; the user is used and shown", async () => {
			await app.host("other").hover();
			await page.getByRole("button", { name: "Connection options for other" }).click();
			const popover = page.locator(".connect-as");
			// The user field by its id: the popover also holds the choice of a login now.
			assert((await popover.locator("#connect-as-user").inputValue()) === "root", "the user does not start as root");
			await popover.locator("#connect-as-user").fill("deploy");
			await popover.getByRole("button", { name: "Connect" }).click();
			await app.answerHostKey();
			await app.waitConnected();
			assert(/deploy@other/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			await app.host("dev").locator(".host-main").click();
			await page.getByRole("button", { name: "Trust and connect" }).click();
			await page.locator(".connect-card").getByRole("heading", { name: "Sign-in refused" }).waitFor();
			// The certificate is for "deploy": fix the user on the card and retry.
			await page.locator(".connect-user input:not(.port-input)").fill("deploy");
			await page.getByRole("button", { name: "Retry" }).click();
			await app.waitConnected();
			assert(/deploy@dev/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			await app.run("echo before-reload");
			await app.waitTerminal(/^before-reload$/m);
		});
		await check("reloading with live shells asks first", async () => {
			await page.reload();
			assert(dialogs === 1, `${dialogs} leave-page questions were shown`);
		});
		await check("after the reload the identity is gone and the page says so; the tabs are back as placeholders", async () => {
			await page.locator(".identity-import").waitFor();
			await until("two tabs", async () => (await page.locator(".tab .tab-label").allInnerTexts()).join() === "other,dev");
			assert((await page.locator(".tab[aria-selected=true]").innerText()).trim() === "dev", "the tab that was in front is not in front");
			const card = page.locator(".pane:not([hidden]) .connect-card");
			const text = await card.innerText();
			assert(/deploy@dev/.test(text) && /open before the page was reloaded/.test(text) && /kept in memory only, so import your identity/.test(text), `placeholder: ${text}`);
			assert(/Disconnected|Not connected/.test(await app.pill()), `status: ${await app.pill()}`);
			await app.shot("13-restored-tabs");
			await app.expectClean();
		});
		await check("the per-host user was remembered", async () => {
			await app.host("other").hover();
			await page.getByRole("button", { name: "Connection options for other" }).click();
			assert((await page.locator(".connect-as #connect-as-user").inputValue()) === "deploy", `the popover offers ${await page.locator(".connect-as #connect-as-user").inputValue()}`);
			await page.keyboard.press("Escape");
		});
		await check("one click reconnects every restored tab once the identity is imported; known hosts are not asked about again", async () => {
			await page.locator(".pane:not([hidden]) .connect-card").getByRole("button", { name: "Import identity and reconnect 2 tabs" }).click();
			const dialog = page.locator("dialog.identity-dialog");
			await dialog.locator(".notice", { hasText: "to reconnect the tabs that were open" }).waitFor();
			const inputs = dialog.locator("input[type=file]");
			await inputs.nth(0).setInputFiles(dev.file("id_ed25519"));
			await inputs.nth(1).setInputFiles(other.file("id_ed25519-cert.pub"));
			await dialog.getByRole("button", { name: "Use and reconnect" }).click();
			await app.waitConnected();
			assert((await page.locator("dialog", { hasText: /Trust (dev|other)\?/ }).count()) === 0, "a known host was asked about again");
			await app.run("echo after-reload-$((1+2))");
			await app.waitTerminal(/^after-reload-3$/m);
			await page.locator(".tab", { hasText: "other" }).click();
			await app.waitConnected();
			assert(/deploy@other/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			await app.shot("13-reconnected-after-reload");
		});
		await check("a second reload with the tabs closed restores nothing", async () => {
			for (const label of ["Close other", "Close dev"]) {
				await page.getByRole("button", { name: label }).click();
				await page.getByRole("button", { name: "Close session" }).click();
			}
			await page.locator(".empty").waitFor();
			await page.reload();
			await page.locator(".host").first().waitFor();
			await page.locator(".empty").waitFor();
			assert((await page.locator(".tab").count()) === 0, "closed tabs came back");
			assert(/Import your SSH key and certificate/.test(await page.locator(".empty").innerText()), "the empty state does not say what to do first");
		});
		await app.expectClean();
		await app.close();
	},

	// A link from another site that names a server: /?open=<names or addresses>&kind=terminal|files.
	async openlink(env, check) {
		const { dev } = env;
		const address = app => new URL(app.page.url()).searchParams;

		// The link also carries what a hostile one might try: a user, a command, keystrokes. None of it is read.
		const app = await env.open({ url: `/?debug=1&open=no-such-name,%20DEV%20&user=deploy&cmd=echo%20pwned&startWith=${encodeURIComponent("echo pwned\n")}` });
		const { page } = app;
		page.on("dialog", dialog => void dialog.accept());
		await check("a link opens a terminal on the server it names, through the usual identity and host key questions, and leaves the address", async () => {
			// Without an identity the import dialog comes first, as for a click on the host.
			await page.locator("dialog.identity-dialog").waitFor();
			assert(!address(app).has("open") && !address(app).has("kind") && address(app).has("debug"), `address: ${page.url()}`);
			assert((await page.locator(".tab").count()) === 0, "a tab opened before there was an identity");
			await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			assert(await app.answerHostKey(), "the host key was not asked about");
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			assert((await app.tabs()).join() === "terminal:dev", `tabs: ${await app.tabs()}`);
			assert(/root@dev/.test(await app.statusBar()), `status bar: ${await app.statusBar()}`);
			await sleep(500);
			assert(!/pwned/.test(await app.terminal()), `the link typed into the shell: ${await app.terminal()}`);
			await app.shot("15-link-terminal");
			return page.url().replace(app.base, "");
		});
		await check("a link to a server whose tab is open, or coming back after a reload, brings that tab to the front and opens no second one", async () => {
			await app.openFiles("dev", { trust: false });
			assert((await app.tabs()).join() === "terminal:dev,files:dev", `tabs: ${await app.tabs()}`);
			// Following the link loads the page anew: both tabs come back as placeholders, the Files tab in front.
			await page.goto(`${app.base}/?debug=1&open=127.0.0.1`);
			await until("the terminal tab in front", async () => (await app.tabs()).join() === "terminal:dev,files:dev" && (await page.locator(".tab[aria-selected=true]").getAttribute("data-kind")) === "terminal");
			await sleep(400);
			assert((await page.locator(".tab").count()) === 2, `${await page.locator(".tab").count()} tabs after the link`);
			assert((await page.locator("dialog[open]").count()) === 0, "focusing an open tab asked for something");
			assert(!address(app).has("open"), `address: ${page.url()}`);
			await page.reload();
			await until("the same two tabs after a reload", async () => (await app.tabs()).join() === "terminal:dev,files:dev");
			await sleep(400);
			assert((await page.locator(".tab").count()) === 2, "a reload acted on the link again");
		});
		await app.expectClean();
		await app.close();

		const files = await env.open({ url: "/?open=dev&kind=files&debug=1" });
		await check("a link with kind=files opens the server's files in a Files tab", async () => {
			await files.page.locator("dialog.identity-dialog").waitFor();
			await files.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
			await files.answerHostKey();
			await files.waitConnected();
			await files.page.locator(".pane:not([hidden]) .file-row").first().waitFor();
			assert((await files.tabs()).join() === "files:dev", `tabs: ${await files.tabs()}`);
			const listed = await files.page.locator(".pane:not([hidden]) .file-row .col-name").allInnerTexts();
			assert(listed.some(name => /^notes$/.test(name.trim())), `the Files tab lists ${listed.join(", ")}`);
			assert(!address(files).has("open") && !address(files).has("kind"), `address: ${files.page.url()}`);
			await files.shot("15-link-files");
		});
		await files.expectClean();
		await files.close();

		const markup = "<img src=x onerror=alert(1)>";
		const unknown = await env.open({ url: `/?debug=1&open=${encodeURIComponent(markup)},203.0.113.9,evil.example%3A22&kind=files` });
		await check("a link to a server that is not in the list opens nothing and says what it asked for, as text", async () => {
			const toast = unknown.page.locator(".toast", { hasText: "not among the servers you can reach from this device" });
			await toast.waitFor();
			const text = await toast.innerText();
			assert(text.includes(markup) && text.includes("203.0.113.9") && /Nothing was opened/.test(text), `message: ${text}`);
			assert((await unknown.page.locator(".toast img, .toast script").count()) === 0, "the link's text became markup");
			await unknown.page.locator(".host").first().waitFor();
			await sleep(600);
			assert((await unknown.page.locator(".tab").count()) === 0, "something was opened");
			assert((await unknown.page.locator("dialog[open]").count()) === 0, "the message blocks the page");
			assert(!address(unknown).has("open") && !address(unknown).has("kind"), `address: ${unknown.page.url()}`);
			const sockets = await unknown.page.evaluate(() => performance.getEntriesByType("resource").filter(entry => /relay|203\.0\.113|evil/.test(entry.name)).length);
			assert(sockets === 0, "the page asked the relay for something");
			await unknown.shot("15-link-unknown");
			return text.replace(/\s+/g, " ").trim();
		});
		await unknown.expectClean();
		await unknown.close();
	},
};

/** A solid-colour PNG, built here so the repository holds no image files. */
/** The status of GET `route` on `base` when the request names another host. */
function rawStatus(base, route, host) {
	return new Promise((resolve, reject) => {
		http.get(base + route, { headers: { Host: host } }, response => {
			response.resume();
			resolve(response.statusCode);
		}).on("error", reject);
	});
}

function png(width, height) {
	const zlib = require("node:zlib");
	const chunk = (type, data) => {
		const body = Buffer.concat([Buffer.from(type), data]);
		const out = Buffer.alloc(body.length + 8);
		out.writeUInt32BE(data.length, 0);
		body.copy(out, 4);
		out.writeUInt32BE(zlib.crc32(body), body.length + 4);
		return out;
	};
	const header = Buffer.alloc(13);
	header.writeUInt32BE(width, 0);
	header.writeUInt32BE(height, 4);
	header.set([8, 2, 0, 0, 0], 8);
	const line = Buffer.concat([Buffer.from([0]), Buffer.alloc(width * 3, 0x66)]);
	const pixels = Buffer.concat(Array.from({ length: height }, () => line));
	return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", header), chunk("IDAT", zlib.deflateSync(pixels)), chunk("IEND", Buffer.alloc(0))]);
}
