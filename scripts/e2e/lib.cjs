// Helpers for the end-to-end suite (run.cjs): the processes under test, a browser page on the app, and the handful of
// things every stage does (import the identity, connect, open a Files tab, read the terminal).
"use strict";

const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");

const repo = path.resolve(__dirname, "../..");
const bin = process.env.E2E_BIN || path.join(repo, "bin");

function assert(condition, message) {
	if (!condition) throw new Error(message);
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * The first line of an error, and for a Playwright action that timed out the last lines of its call log: why it kept
 * waiting (another element took the pointer, the element was not visible, not stable, outside the viewport...).
 */
function failureReason(error) {
	// The call log is dimmed with ANSI codes, and repeats its routine steps on every retry.
	// eslint-disable-next-line no-control-regex
	const [first, ...rest] = String((error && error.message) || error).replace(/\x1b\[[0-9;]*m/g, "").split("\n");
	const routine = /^(waiting|retrying|attempting|scrolling|done scrolling|element is visible, enabled and stable)/;
	const steps = rest.map(line => line.trim().replace(/^(\d+ × )?- /, "").replace(/^\d+ × /, "")).filter(line => line && line !== "Call log:");
	const telling = steps.filter(line => !routine.test(line));
	const log = [...new Set(telling.length ? telling : steps)].slice(-3);
	return log.length ? `${first} [${log.join("; ")}]` : first;
}

/** Polls `probe` until it returns something truthy; the error names what never happened. */
async function until(what, probe, timeout = 15000, every = 50) {
	const deadline = Date.now() + timeout;
	let last;
	for (;;) {
		try {
			last = await probe();
			if (last) return last;
		} catch (error) {
			last = error;
		}
		if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}${last instanceof Error ? `: ${last.message.split("\n")[0]}` : ""}`);
		await sleep(every);
	}
}

/** A TCP port nothing listens on right now. */
function freePort() {
	return new Promise((resolve, reject) => {
		const server = net.createServer();
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const { port } = server.address();
			server.close(() => resolve(port));
		});
	});
}

/** Starts a program; `ready` resolves with the first match of `pattern` in its stdout. */
function start(command, args, pattern) {
	const child = spawn(command, args, { stdio: ["ignore", "pipe", "inherit"] });
	let exited = false;
	const done = new Promise(resolve =>
		child.on("exit", () => {
			exited = true;
			resolve();
		}),
	);
	const ready = new Promise((resolve, reject) => {
		let buffered = "";
		child.stdout.on("data", data => {
			buffered += data;
			const match = buffered.match(pattern);
			if (match) resolve(match);
		});
		child.on("exit", code => reject(new Error(`${path.basename(command)} exited with ${code}`)));
		setTimeout(() => reject(new Error(`${path.basename(command)} did not start`)), 15000);
	});
	const stop = async (signal = "SIGTERM") => {
		if (exited) return;
		child.kill(signal);
		await done;
	};
	return { child, ready, stop };
}

/**
 * One development SSH server on a fixed port, restartable as the same server (same keys, same files) or with a new
 * host key.
 */
class DevSSHD {
	constructor({ port, credentials, root, user = "root", extra = [] }) {
		Object.assign(this, { port, credentials, root, user, extra, process: null });
	}
	async start({ newHostKey = false } = {}) {
		const args = ["-port", String(this.port), "-dir", this.credentials, "-root", this.root, "-user", this.user, "-keep", ...this.extra];
		if (newHostKey) args.push("-new-host-key");
		// The port may still be closing after a kill.
		await until(`devsshd on port ${this.port}`, async () => {
			const attempt = start(path.join(bin, "devsshd"), args, /port (\d+)\n/);
			try {
				await attempt.ready;
				this.process = attempt;
				return true;
			} catch {
				return false;
			}
		});
	}
	async stop(signal = "SIGKILL") {
		await this.process?.stop(signal);
		this.process = null;
	}
	file(name) {
		return path.join(this.credentials, name);
	}
	hostFingerprint() {
		return fingerprint(fs.readFileSync(this.file("host.pub"), "utf8"));
	}
}

/** The SHA256:... fingerprint of an authorized_keys line, as OpenSSH prints it. */
function fingerprint(publicKeyLine) {
	const blob = Buffer.from(publicKeyLine.trim().split(/\s+/)[1], "base64");
	return "SHA256:" + crypto.createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
}

function sha256File(file) {
	return new Promise((resolve, reject) => {
		const hash = crypto.createHash("sha256");
		fs.createReadStream(file)
			.on("data", chunk => hash.update(chunk))
			.on("end", () => resolve(hash.digest("hex")))
			.on("error", reject);
	});
}

/** Writes `bytes` of reproducible pseudo-random data to `file` and returns its SHA-256. */
function writeRandomFile(file, bytes) {
	const hash = crypto.createHash("sha256");
	const fd = fs.openSync(file, "w");
	let state = (0x9e3779b9 ^ bytes) >>> 0;
	let left = bytes;
	while (left > 0) {
		const chunk = Buffer.allocUnsafe(Math.min(left, 1 << 20));
		for (let i = 0; i + 4 <= chunk.length; i += 4) {
			state ^= state << 13;
			state >>>= 0;
			state ^= state >>> 17;
			state ^= state << 5;
			state >>>= 0;
			chunk.writeUInt32LE(state, i);
		}
		for (let i = chunk.length & ~3; i < chunk.length; i++) chunk[i] = i & 0xff;
		hash.update(chunk);
		fs.writeSync(fd, chunk);
		left -= chunk.length;
	}
	fs.closeSync(fd);
	return hash.digest("hex");
}

/** A page on the app, with what went wrong on it collected. */
class App {
	constructor(page, base) {
		this.page = page;
		this.base = base;
		/** Console errors, uncaught exceptions and Content-Security-Policy violations. */
		this.problems = [];
		/** Console warnings: not failures by themselves, but a check may look for one (an unused preload, say). */
		this.warnings = [];
		page.on("console", message => {
			if (message.type() === "error") this.problems.push(`console: ${message.text()}`);
			if (message.type() === "warning") this.warnings.push(message.text());
		});
		page.on("pageerror", error => this.problems.push(`uncaught: ${error.message}`));
	}

	/** `device`: one of Playwright's device descriptors (a phone: its viewport, scale, touch and user agent). */
	static async open(browser, base, { viewport = { width: 1440, height: 900 }, url = "/?debug=1", device = null } = {}) {
		const shape = device ? Object.fromEntries(Object.entries(device).filter(([key]) => key !== "defaultBrowserType")) : { viewport, deviceScaleFactor: 2 };
		const context = await browser.newContext({ ...shape, acceptDownloads: true, permissions: ["clipboard-read", "clipboard-write"] });
		// Reported by the browser itself, so nothing the page does can hide a violation.
		await context.addInitScript(() => {
			window.__cspViolations = [];
			document.addEventListener("securitypolicyviolation", event => window.__cspViolations.push(`${event.violatedDirective} ${event.blockedURI}`));
		});
		const page = await context.newPage();
		const app = new App(page, base);
		app.context = context;
		App.latest = app;
		if (url !== null) app.response = await page.goto(base + url);
		return app;
	}

	async close() {
		await this.context.close();
	}

	async cspViolations() {
		return this.page.evaluate(() => window.__cspViolations);
	}

	/** Fails if the page logged an error or broke its script policy since the last call. */
	async expectClean(allowed = []) {
		const problems = [...this.problems, ...(await this.cspViolations()).map(v => `CSP: ${v}`)].filter(problem => !allowed.some(pattern => pattern.test(problem)));
		this.problems.length = 0;
		await this.page.evaluate(() => (window.__cspViolations.length = 0));
		assert(problems.length === 0, `the page reported: ${problems.join(" | ")}`);
	}

	/** What the page looked like when something failed: a screenshot and the visible text of whatever is on top. */
	async diagnose(name) {
		try {
			await this.shot(`FAILED-${name}`);
			return await this.page.evaluate(() => {
				const top = document.querySelector("dialog[open]") ?? document.querySelector(".connect-card") ?? document.querySelector(".banner") ?? document.querySelector(".statusbar");
				return (top?.innerText ?? "").replace(/\s+/g, " ").slice(0, 300);
			});
		} catch {
			return "";
		}
	}

	async shot(name) {
		const dir = process.env.E2E_SHOTS;
		if (!dir) return;
		fs.mkdirSync(dir, { recursive: true });
		await this.page.screenshot({ path: path.join(dir, `${name}.png`) });
	}

	/** Imports a key and certificate through the real dialog. `tap`: press its button with a finger (a touch screen). */
	async importIdentity(keyFile, certificateFile, { use = true, tap = false } = {}) {
		const { page } = this;
		if (!(await page.locator("dialog.identity-dialog").count())) await page.locator(".identity-import, button[aria-label='Replace identity']").first().click();
		const dialog = page.locator("dialog.identity-dialog");
		await dialog.waitFor();
		const inputs = dialog.locator("input[type=file]");
		await inputs.nth(0).setInputFiles(keyFile);
		if (certificateFile) await inputs.nth(1).setInputFiles(certificateFile);
		if (!use) return dialog;
		await dialog.locator(".facts").waitFor();
		const button = dialog.getByRole("button", { name: /^Use (identity|and connect)$/ });
		if (tap) {
			await button.scrollIntoViewIfNeeded();
			await button.tap();
		} else await button.click();
		await dialog.waitFor({ state: "detached" });
		return dialog;
	}

	host(name) {
		return this.page.locator(".host", { has: this.page.locator(".host-name", { hasText: new RegExp(`^${name}$`) }) });
	}

	/** Clicks a host and waits for its shell, trusting a host key that is asked about. */
	async connect(name, { trust = true } = {}) {
		const { page } = this;
		await this.host(name).locator(".host-main").click();
		if (trust) await this.answerHostKey();
		await this.waitConnected();
	}

	/** Opens a Files tab with the host's folder button and waits for its first listing. */
	async openFiles(name, { trust = true } = {}) {
		await this.page.getByRole("button", { name: `Open files on ${name}`, exact: true }).click();
		if (trust) await this.answerHostKey();
		await this.waitConnected();
		await this.page.locator(".pane:not([hidden]) .file-row").first().waitFor();
	}

	/** The tabs as "kind:label", in order: "terminal:dev", "files:dev". */
	tabs() {
		return this.page.locator(".tab").evaluateAll(tabs => tabs.map(tab => `${tab.dataset.kind}:${tab.querySelector(".tab-label").textContent}`));
	}

	/** A tab by kind and label. */
	tab(kind, label) {
		return this.page.locator(`.tab[data-kind=${kind}]`, { has: this.page.locator(".tab-label", { hasText: new RegExp(`^${label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) }) });
	}

	/** Answers the first-connection host key question if it comes up; returns whether it did. */
	async answerHostKey() {
		const { page } = this;
		const asked = await until("a host key question or a shell", async () => {
			if (await page.getByRole("button", { name: "Trust and connect" }).count()) return "asked";
			if ((await this.pill()) === "Connected") return "connected";
			return null;
		});
		if (asked === "asked") await page.getByRole("button", { name: "Trust and connect" }).click();
		return asked === "asked";
	}

	pill() {
		return this.page
			.locator(".statusbar .pill")
			.innerText({ timeout: 1000 })
			.then(
				text => text.trim(),
				() => "",
			);
	}

	async waitConnected(timeout = 15000) {
		await until("the status bar to say Connected", async () => (await this.pill()) === "Connected", timeout);
	}

	/** The active terminal's whole buffer as text, one line per row, trailing blanks removed. */
	terminal() {
		return this.page.evaluate(() => {
			const session = window.shellSetuDebug.active();
			if (!session) return "";
			const buffer = session.term.buffer.active;
			const lines = [];
			for (let i = 0; i < buffer.length; i++) {
				const line = buffer.getLine(i);
				const text = line.translateToString(true);
				// A wrapped line continues the one above it.
				if (line.isWrapped && lines.length) lines[lines.length - 1] += text;
				else lines.push(text);
			}
			while (lines.length && lines[lines.length - 1] === "") lines.pop();
			return lines.join("\n");
		});
	}

	async waitTerminal(pattern, timeout = 15000) {
		return until(`the terminal to show ${pattern}`, async () => pattern.test(await this.terminal()), timeout);
	}

	async focusTerminal() {
		await this.page.evaluate(() => window.shellSetuDebug.active()?.focus());
	}

	/** Types a command with real key events and presses Enter. */
	async run(command) {
		await this.focusTerminal();
		await this.page.keyboard.type(command);
		await this.page.keyboard.press("Enter");
	}

	async toast(pattern, timeout = 8000) {
		await this.page.locator(".toast", { hasText: pattern }).first().waitFor({ timeout });
	}

	statusBar() {
		return this.page.locator(".statusbar").innerText();
	}
}

/**
 * Starts watching the active terminal for typing latency: for every printable key (spaces aside, which leave no
 * mark in the rows' text), from its keydown to the moment its echo is in the rendered rows, and to the task after
 * that frame (the frame is painted by then). Also counts layout reads (getBoundingClientRect) meanwhile.
 */
function watchTyping(page, text) {
	return page.evaluate(target => {
		const rows = document.querySelector(".pane:not([hidden]) .xterm-rows");
		const watch = { target: target.replace(/\s+/g, ""), seen: 0, downs: [], drawn: [], painted: [], reads: 0 };
		const read = Element.prototype.getBoundingClientRect;
		Element.prototype.getBoundingClientRect = function (...args) {
			watch.reads++;
			return read.apply(this, args);
		};
		const onKey = event => {
			if (event.key.length === 1 && event.key !== " ") watch.downs.push(event.timeStamp);
		};
		window.addEventListener("keydown", onKey, true);
		const channel = new MessageChannel();
		channel.port1.onmessage = event => watch.painted.push([event.data, performance.now()]);
		/** How many of the typed characters the rows end with now. */
		const shown = () => {
			const visible = rows.textContent.replace(/\s+/g, "");
			let count = watch.target.length;
			while (count > watch.seen && !visible.endsWith(watch.target.slice(0, count))) count--;
			return count;
		};
		const observer = new MutationObserver(() => {
			const count = shown();
			if (count === watch.seen) return;
			const now = performance.now();
			for (; watch.seen < count; watch.seen++) watch.drawn.push(now);
			channel.port2.postMessage(count);
		});
		observer.observe(rows, { childList: true, subtree: true, characterData: true });
		window.__typing = {
			watch,
			stop() {
				observer.disconnect();
				window.removeEventListener("keydown", onKey, true);
				Element.prototype.getBoundingClientRect = read;
				channel.port1.close();
				return watch;
			},
		};
	}, text);
}

/** Types `text` at a person's pace and returns the latency of each key: [keydown → echo drawn, → painted]. */
async function typingLatency(page, text) {
	await watchTyping(page, text);
	await page.keyboard.type(text, { delay: 60 });
	await until("every echo", () => page.evaluate(length => window.__typing.watch.seen >= length, text.replace(/\s+/g, "").length));
	await sleep(100);
	const watch = await page.evaluate(() => window.__typing.stop());
	const paintedAt = index => watch.painted.find(([count]) => count > index)?.[1] ?? Number.NaN;
	const keys = watch.downs.map((down, index) => ({ drawn: watch.drawn[index] - down, painted: paintedAt(index) - down }));
	return { keys, reads: watch.reads };
}

/** The median and the 95th percentile of `values`. */
function spread(values) {
	const sorted = [...values].sort((a, b) => a - b);
	const at = q => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
	return { median: at(0.5), p95: at(0.95) };
}

/** The sidebar's Keychain button, whose name is what it says: "Keychain" and its state ("Keychain Locked"). */
const KEYCHAIN_BUTTON = /^Keychain\b/;

module.exports = { App, DevSSHD, KEYCHAIN_BUTTON, assert, bin, failureReason, fingerprint, freePort, repo, sha256File, sleep, spread, start, typingLatency, until, writeRandomFile };
