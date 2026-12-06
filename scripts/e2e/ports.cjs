// Servers on other ports than 22, against a relay of their own (scripts/e2e/server -ssh-targets ...): listed servers
// read from SSH_TARGETS as production reads it (name=host:port) and dialled by the production dialer on their ports,
// and connections of a person's own typed with a port. The development SSH server listens on a free port; a plain
// HTTP server on another stands for every service that is not SSH, which the relay must refuse whatever the port.
// As elsewhere, the assertions are on what a person would see, and on what the HTTP server was sent.
"use strict";

const { App, assert, until } = require("./lib.cjs");

/** The title of the card of a tab whose port answers as something else than SSH. */
const NOT_SSH = "Not an SSH server";

/** The "…" button of a host, which opens "Connect as…". */
const HOST_MORE = ".host-more";

/** Where the host list shows a server's address. */
const ADDRESS_CELL = ".host-addr";

/** The host keys the page remembers, by the name they are kept under. */
function knownHostNames(page) {
	return page.evaluate(() => Object.keys(JSON.parse(localStorage.getItem("shellsetu.knownHosts.v1") || "{}")));
}

/** The person's own connections as the sidebar lists them: "name address". */
function personalRows(app) {
	return app.page.locator(".personal-hosts .host").evaluateAll((rows, cell) => rows.map(row => `${row.querySelector(".host-name").textContent} ${row.querySelector(cell).textContent}`), ADDRESS_CELL);
}

/** Closes every tab, saying yes when a live one asks first. */
async function closeTabs(app) {
	const { page } = app;
	while (await page.locator(".tab").count()) {
		const before = await page.locator(".tab").count();
		await page.locator(".tab[aria-selected=true] .tab-close").click();
		const sure = page.getByRole("button", { name: /^Close (session|files)$/ });
		await until("the tab to close", async () => {
			if (await sure.count()) await sure.click();
			return (await page.locator(".tab").count()) === before - 1;
		});
	}
}

/** Fills "New connection" with an address and a port and presses Connect. */
async function newConnection(app, address, port) {
	await app.page.getByRole("button", { name: "New connection", exact: true }).first().click();
	const dialog = app.page.locator("dialog.new-connection");
	await dialog.waitFor();
	await dialog.getByLabel("Address").fill(address);
	await dialog.getByLabel("Port").fill(port);
	await dialog.getByRole("button", { name: "Connect", exact: true }).click();
	await dialog.waitFor({ state: "detached" });
}

/** Waits for the card of a tab that did not connect, and returns its text. */
async function failedCard(page, heading) {
	const card = page.locator(".connect-card");
	await card.getByRole("heading", { name: heading }).waitFor({ timeout: 20000 });
	return (await card.innerText()).replace(/\s+/g, " ");
}

/** What the HTTP server was sent since `from`, as text. */
function sentToHTTP(env, from) {
	return Buffer.concat(env.ports.http.received.slice(from)).toString("latin1");
}

/** Opens the relay's WebSocket for target as a program would (no Origin), sends `first`, and resolves with the close. */
function rawSession(base, target, first) {
	return new Promise((resolve, reject) => {
		const socket = new WebSocket(`${base.replace(/^http/, "ws")}/api/v1/relay?target=${encodeURIComponent(target)}`);
		socket.binaryType = "arraybuffer";
		const received = [];
		socket.onopen = () => socket.send(new TextEncoder().encode(first));
		socket.onmessage = event => received.push(Buffer.from(event.data).toString("latin1"));
		socket.onclose = event => resolve({ code: event.code, reason: event.reason, received: received.join("") });
		socket.onerror = () => undefined;
		setTimeout(() => reject(new Error("the relay did not close the session within 20 s")), 20000);
	});
}

module.exports = {
	async ports(env, check) {
		const { dev } = env;
		const { base, devPort, httpPort } = env.ports;
		const app = await App.open(env.browser, base);
		const { page } = app;
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));

		await check("SSH_TARGETS with a port: the host list shows host:port", async () => {
			await app.host("alt").waitFor();
			const shown = { alt: await app.host("alt").locator(ADDRESS_CELL).innerText(), web: await app.host("web").locator(ADDRESS_CELL).innerText() };
			assert(shown.alt === `127.0.0.1:${devPort}` && shown.web === `192.0.2.20:${httpPort}`, `shown: ${JSON.stringify(shown)}`);
			const listed = await (await fetch(`${base}/api/v1/targets`)).json();
			assert(listed.targets.some(target => target.id === "alt" && target.port === devPort), `the relay's list: ${JSON.stringify(listed)}`);
		});

		await check("a listed server on another port: a shell, dialled by the production dialer, its host key kept under [name]:port", async () => {
			await app.connect("alt");
			await app.waitTerminal(/devsshd\$ $/);
			const names = await knownHostNames(page);
			assert(names.includes(`[alt]:${devPort}`) && !names.includes("alt"), `host keys kept under: ${names}`);
			await closeTabs(app);
		});

		await check("a listed port that answers as something else than SSH is refused, and is sent nothing but the client's first line", async () => {
			const from = env.ports.http.received.length;
			await app.host("web").locator(".host-main").click();
			const card = await failedCard(page, NOT_SSH);
			assert(/does not answer as an SSH server/.test(card), `card: ${card}`);
			const sent = sentToHTTP(env, from);
			assert(/^SSH-2\.0-[ -~]+\r\n$/.test(sent), `the HTTP server was sent: ${JSON.stringify(sent)}`);
			await app.shot("30-not-ssh-server");
			await closeTabs(app);
		});

		await check("the relay closes such a session with 4007 and passes on none of the server's bytes", async () => {
			const closed = await rawSession(base, "web", "SSH-2.0-e2e\r\n");
			assert(closed.code === 4007 && /SSH server/.test(closed.reason) && closed.received === "", `closed: ${JSON.stringify(closed)}`);
			const client = await rawSession(base, "alt", "GET / HTTP/1.1\r\n\r\n");
			assert(client.code === 4008 && client.received === "", `a client that is not SSH: ${JSON.stringify(client)}`);
		});

		await check("a listed server on a port of your choosing, from the card of a tab that did not connect: a shell there, shown and remembered with its port", async () => {
			await app.host("web").locator(".host-main").click();
			await failedCard(page, NOT_SSH);
			const card = page.locator(".connect-card");
			await card.getByLabel("Port").fill(String(devPort));
			await card.getByRole("button", { name: "Retry" }).click();
			await app.answerHostKey();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			const tabs = await app.tabs();
			assert(tabs.join() === `terminal:web:${devPort}`, `tabs: ${tabs}`);
			const bar = await app.statusBar();
			assert(bar.includes(`root@web:${devPort}`), `status bar: ${bar}`);
			const shown = await app.host("web").locator(ADDRESS_CELL).innerText();
			assert(shown === `192.0.2.20:${devPort}`, `the host list shows ${shown}`);
			const names = await knownHostNames(page);
			assert(names.includes(`[web]:${devPort}`), `host keys kept under: ${names}`);
			await app.shot("31-listed-on-chosen-port");
			await closeTabs(app);
			// A plain click opens it on the port remembered for it, its host key already trusted there.
			await app.connect("web", { trust: false });
			await app.waitTerminal(/devsshd\$ $/);
			await closeTabs(app);
		});

		await check("Connect as… shows the port: back to the server's own, and a port typed there opens it", async () => {
			const menu = page.locator("dialog.connect-as");
			await app.host("web").locator(HOST_MORE).click();
			const port = menu.getByLabel("Port");
			assert((await port.inputValue()) === String(devPort), `the field holds ${await port.inputValue()}`);
			await menu.getByRole("button", { name: "Default port" }).click();
			assert((await port.inputValue()) === "", `after Default port the field holds ${await port.inputValue()}`);
			await until("the host list to show the listed port again", async () => (await app.host("web").locator(ADDRESS_CELL).innerText()) === `192.0.2.20:${httpPort}`);
			await port.fill(String(devPort));
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			const tabs = await app.tabs();
			assert(tabs.join() === `terminal:web:${devPort}`, `tabs: ${tabs}`);
			await closeTabs(app);
		});

		await check("the relay refuses a chosen port that is not one, that is another listed server's, or on its own machine", async () => {
			const refused = await fetch(`${base}/api/v1/relay?target=web&port=022`);
			assert(refused.status === 400 && (await refused.json()).code === "port_invalid", `port=022: ${refused.status}`);
			const listed = await fetch(`${base}/api/v1/relay?target=web&port=2202`);
			const answer = await listed.json();
			assert(listed.status === 409 && answer.code === "listed_target" && answer.target === "beside", `web on beside's port: ${listed.status} ${JSON.stringify(answer)}`);
			const own = await fetch(`${base}/api/v1/relay?target=alt&port=22`);
			assert(own.status === 403 && (await own.json()).code === "port_not_allowed", `alt (loopback) on port 22: ${own.status}`);
		});

		await check("a port that is another listed server says so on the card, naming it", async () => {
			const menu = page.locator("dialog.connect-as");
			await app.host("web").locator(HOST_MORE).click();
			await menu.getByLabel("Port").fill("2202");
			await menu.getByRole("button", { name: "Connect", exact: true }).click();
			const card = page.locator(".pane:not([hidden]) .connect-card");
			await card.getByRole("heading", { name: "Another server on this port" }).waitFor();
			const text = (await card.innerText()).replace(/\s+/g, " ");
			assert(/This port of this host is “beside”, another server in your list/.test(text), `card: ${text}`);
			await closeTabs(app);
			await app.host("web").locator(HOST_MORE).click();
			await menu.getByRole("button", { name: "Default port" }).click();
			await page.keyboard.press("Escape");
			await until("the host list to show the listed port again", async () => (await app.host("web").locator(ADDRESS_CELL).innerText()) === `192.0.2.20:${httpPort}`);
		});

		await check("a connection of your own on another port: address and port in the form, a shell there, listed with its port", async () => {
			await newConnection(app, "192.0.2.10", "2222");
			await app.answerHostKey();
			await app.waitConnected();
			await app.waitTerminal(/devsshd\$ $/);
			const rows = await personalRows(app);
			assert(rows.join() === "192.0.2.10:2222 192.0.2.10:2222", `listed: ${rows}`);
			const names = await knownHostNames(page);
			assert(names.includes("addr:192.0.2.10:2222"), `host keys kept under: ${names}`);
			await closeTabs(app);
		});

		await check("a connection of your own to a port that is not SSH is refused, saying so", async () => {
			const from = env.ports.http.received.length;
			await newConnection(app, "192.0.2.11", "8080");
			const card = await failedCard(page, NOT_SSH);
			assert(/check the port number/.test(card), `card: ${card}`);
			assert(/^SSH-2\.0-[ -~]+\r\n$/.test(sentToHTTP(env, from)), `the HTTP server was sent: ${JSON.stringify(sentToHTTP(env, from))}`);
			await closeTabs(app);
		});
		// The relay's 409 for a port that is another listed server's is asked by the page's probe, and logged by the browser.
		await check("no console errors on the way", () => app.expectClean([/WebSocket/, /status of 409/]));
		await app.close();
	},
};
