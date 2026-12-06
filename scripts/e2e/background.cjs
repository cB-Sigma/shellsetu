// Background tabs: a session in a tab that is hidden, has its timers held back and is frozen, then brought back. A
// browser Playwright drives keeps every page focused and visible (DevTools focus emulation), so this group starts
// Chromium itself (new headless, with remote debugging) and lets Playwright go while the tab is in the background:
// there it is driven over plain CDP, and the tab is really hidden (a new tab in front of it), really throttled
// (Chromium's intensive throttling after a 10 s grace, not five minutes) and really frozen
// (Page.setWebLifecycleState). Its SSH server and relay are its own, since the server is stopped and killed.
"use strict";

const { chromium } = require("playwright");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { App, DevSSHD, assert, bin, freePort, repo, sleep, start, until } = require("./lib.cjs");

/** How often the relay pings the browser (internal/http/relay.go pingEvery). */
const RELAY_PING_MS = 25_000;
/** What the address of the app's page has, and the other tab's has not. */
const APP_PAGE = "debug=1";

/** Chromium with remote debugging and nothing that keeps a background tab awake, and its HTTP endpoints. */
async function launchChromium(work) {
	const port = await freePort();
	const args = [
		"--headless=new",
		`--remote-debugging-port=${port}`,
		`--user-data-dir=${fs.mkdtempSync(path.join(work, "chromium-"))}`,
		"--no-first-run",
		"--no-default-browser-check",
		"--password-store=basic",
		"--enable-features=IntensiveWakeUpThrottling:grace_period_seconds/10",
		"about:blank",
	];
	// The sandbox needs privileges a container often lacks; Playwright's own launch leaves it out there as well.
	if (process.getuid?.() === 0) args.unshift("--no-sandbox");
	// A process group of its own, so the whole browser can be stopped and continued (a computer that sleeps).
	const child = spawn(chromium.executablePath(), args, { stdio: "ignore", detached: true });
	const endpoint = `http://127.0.0.1:${port}`;
	const http = route => fetch(endpoint + route, { method: "PUT" }).then(response => response.json());
	await until("Chromium's debugging port", () => http("/json/version").catch(() => null));
	return {
		endpoint,
		pid: child.pid,
		pages: async () => (await http("/json")).filter(target => target.type === "page"),
		newTab: () => http("/json/new?about:blank"),
		activate: id => fetch(`${endpoint}/json/activate/${id}`),
		close: id => fetch(`${endpoint}/json/close/${id}`),
		stop: () => process.kill(-child.pid, "SIGKILL"),
	};
}

/** A plain CDP connection to one page: nothing on it emulates focus. */
async function attach(target) {
	const socket = new WebSocket(target.webSocketDebuggerUrl);
	await new Promise((resolve, reject) => {
		socket.onopen = resolve;
		socket.onerror = reject;
	});
	let id = 0;
	const pending = new Map();
	socket.onmessage = message => {
		const data = JSON.parse(message.data);
		// Only answers to our own numbered commands: events carry no id, and nothing else picks the callback.
		if (!Number.isInteger(data.id)) return;
		const settle = pending.get(data.id);
		if (typeof settle !== "function") return;
		pending.delete(data.id);
		settle(data);
	};
	const send = (method, params = {}) =>
		new Promise((resolve, reject) => {
			pending.set(++id, data => (data.error ? reject(new Error(`${method}: ${data.error.message}`)) : resolve(data.result)));
			socket.send(JSON.stringify({ id, method, params }));
		});
	const evaluate = async expression => {
		const result = await send("Runtime.evaluate", { expression, returnByValue: true });
		if (result.exceptionDetails) throw new Error(result.exceptionDetails.text);
		return result.result.value;
	};
	return { send, evaluate, close: () => socket.close() };
}

/** Runs `use` with Playwright on the app's page (which brings DevTools' focus emulation with it), then lets go. */
async function withPlaywright(browser, use) {
	const connected = await chromium.connectOverCDP(browser.endpoint);
	const context = connected.contexts()[0];
	const page = context.pages().find(candidate => candidate.url().includes(APP_PAGE)) ?? context.pages()[0];
	const app = new App(page, "");
	app.context = context;
	App.latest = app;
	try {
		return await use(app);
	} finally {
		await connected.close();
	}
}

/** What the active session went through from here on, one line per change of status. */
function recordStates() {
	window.__states = [];
	const session = window.shellSetuDebug.active();
	const lineOf = ({ status, error }) => `${status}:${error?.code ?? ""}`;
	let last = lineOf(session.state);
	session.store.subscribe(() => {
		const line = lineOf(session.state);
		if (line !== last) window.__states.push((last = line) + (session.state.reconnect?.background ? " (in the background)" : ""));
	});
}

module.exports = {
	async background(env, check) {
		const work = fs.mkdtempSync(path.join(os.tmpdir(), "shellsetu-background-"));
		const server = new DevSSHD({ port: await freePort(), credentials: path.join(work, "bg"), root: path.join(work, "bg-root") });
		fs.mkdirSync(server.root, { recursive: true });
		await server.start();
		const relay = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", `bg=127.0.0.1:${server.port}`], /listening (\S+)\n/);
		const base = `http://${(await relay.ready)[1]}`;
		const browser = await launchChromium(work);
		let tab = null;
		let front = null;
		const pid = () => server.process.child.pid;

		/** Puts a new tab in front of the app's (which is then hidden), and drives the app's over plain CDP. */
		const hide = async () => {
			const target = (await browser.pages()).find(candidate => candidate.url.includes(APP_PAGE));
			tab = await attach(target);
			tab.id = target.id;
			front = await browser.newTab();
			await until("the tab to be hidden", async () => (await tab.evaluate("document.visibilityState")) === "hidden");
		};
		const show = async () => {
			await browser.activate(tab.id);
			await browser.close(front.id);
			await until("the tab to be shown", async () => (await tab.evaluate("document.visibilityState")) === "visible");
			tab.close();
			tab = null;
		};
		let opened = 0;

		/** The server stops answering, and a keepalive goes out. */
		const sendKeepalive = async () => {
			process.kill(pid(), "SIGSTOP");
			const target = tab ?? (await attach((await browser.pages()).find(candidate => candidate.url.includes(APP_PAGE))));
			await target.evaluate("void window.shellSetuDebug.active().connection.ping().catch(() => undefined)");
			if (target !== tab) target.close();
		};

		/** Back with Playwright: nothing happened to the session (anything pending had its 30 s), and it types. */
		const sameSession = how =>
			withPlaywright(browser, async app => {
				await sleep(32_000);
				const seen = await app.page.evaluate(() => window.__states.join(" > "));
				assert(seen === "", `after the ${how} the session did not stay up: ${seen}`);
				await app.waitConnected();
				const word = `${how}-${Date.now() % 1000}`;
				await app.run(`echo ${word}`);
				await app.waitTerminal(new RegExp(`^${word}$`, "m"));
				const text = await app.terminal();
				assert(text.includes("kept-42") && !text.includes("— reconnected"), "the terminal is not the same session");
			});

		/** Lost while hidden: the attempt waits for the page, and nothing is tried meanwhile. */
		const waitsToBeShown = async () => {
			const reconnect = async () => JSON.parse(await tab.evaluate("JSON.stringify(window.shellSetuDebug.active().state.reconnect)"));
			await until("the reconnect to wait for the page", async () => {
				const waiting = await reconnect();
				return waiting?.at === null && waiting.background;
			}, 30_000);
			await sleep(10_000);
			const waiting = await reconnect();
			assert(waiting?.attempt === 1 && waiting.at === null, `attempts went on in the background: ${JSON.stringify(waiting)}`);
		};

		/** Shown again: the tab reconnects by itself, marks the seam, and types. */
		const reconnectedWithNote = pattern =>
			withPlaywright(browser, async app => {
				await app.waitConnected(20_000);
				await app.waitTerminal(/— reconnected \d\d:\d\d:\d\d —/);
				const seen = await app.page.evaluate(() => window.__states.join(" > "));
				assert(pattern.test(seen) && seen.endsWith("connected:"), `states: ${seen}`);
				await app.waitTerminal(/devsshd\$ $/);
				await app.run("echo again-$((3+4))");
				await app.waitTerminal(/^again-7$/m);
				await app.page.evaluate(recordStates);
			});

		try {
			await withPlaywright(browser, async app => {
				await app.page.goto(`${base}/?debug=1`);
				await app.importIdentity(server.file("id_ed25519"), server.file("id_ed25519-cert.pub"));
				await app.connect("bg");
				// The relay starts pinging the browser when the session opens, a moment before it says Connected.
				opened = Date.now();
				await app.waitTerminal(/devsshd\$ $/);
				await app.run("echo kept-$((6*7))");
				await app.waitTerminal(/^kept-42$/m);
				await app.page.evaluate(recordStates);
			});

			await check("background: a computer that sleeps with a keepalive in flight, answered once it wakes, keeps its session", async () => {
				// The whole browser stops (as when a laptop sleeps) for longer than the 30 s a keepalive has, with one in
				// flight and the server answering only a second after the browser runs again, as a network coming back
				// does. The client's timer, long overdue, fires first: that used to end the session (keepalive_timeout).
				// The sleep starts just after one of the relay's pings and ends within its 20 s for the next, so the
				// relay itself has no reason to drop the browser.
				await until("just after a relay ping", () => (Date.now() - opened) % RELAY_PING_MS < 2000, RELAY_PING_MS + 1000, 100);
				await sendKeepalive();
				await sleep(500);
				process.kill(-browser.pid, "SIGSTOP");
				await sleep(38_000);
				process.kill(-browser.pid, "SIGCONT");
				await sleep(1000);
				process.kill(pid(), "SIGCONT");
				await sleep(3000);
				await sameSession("sleep");
			});

			await check("background: hidden for over a minute and a half with its server silent, the session is the same and typing works", async () => {
				// Hidden, with timers held back to once a second and then once a minute, while the server says nothing
				// for three times a keepalive's 30 s. While a tab is hidden no keepalive times out.
				await hide();
				await sendKeepalive();
				await sleep(95_000);
				process.kill(pid(), "SIGCONT");
				await sleep(3000);
				await show();
				await sameSession("hidden");
			});

			await check("background: a frozen tab's connection is not retried while hidden, and reconnects by itself, with a note, when shown", async () => {
				// Chromium closes a frozen page's WebSockets (the page sees code 1006 when it resumes): no keepalive can
				// carry a session through a freeze, so the tab reconnects, but not while nobody is looking.
				await hide();
				await tab.send("Page.setWebLifecycleState", { state: "frozen" });
				await sleep(15_000);
				await tab.send("Page.setWebLifecycleState", { state: "active" });
				await waitsToBeShown();
				await show();
				await reconnectedWithNote(/reconnecting:connection_lost \(in the background\)/);
			});

			await check("background: a connection that died while hidden (the server restarted) reconnects by itself when shown", async () => {
				await hide();
				await server.stop("SIGKILL");
				await server.start();
				await waitsToBeShown();
				await show();
				await reconnectedWithNote(/reconnecting:connection_lost \(in the background\)/);
			});
		} finally {
			browser.stop();
			try {
				process.kill(pid(), "SIGCONT");
			} catch {
				// not running
			}
			await relay.stop();
			await server.stop("SIGTERM");
			fs.rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
		}
	},
};
