// The mesh access check: a relay with sign-in and a fake access service that also asks a fake NetBird about every decision
// (scripts/e2e/server -signed-in -netbird). The browser's address (127.0.0.1) is the signed-in person's NetBird
// device; dev and other are server peers it may reach; down sits at the device's own address, so it is no server.
// the access service offers all three; what the page sees is what NetBird leaves of that. As elsewhere, every assertion is on
// what a person would see.
// Then the same with discovery: a relay with no access service, whose servers are found in NetBird (-discovery).
"use strict";

const { App, assert, sleep, until } = require("./lib.cjs");

/** POST or GET on one of the fakes' control endpoints. */
async function control(base, route, method = "POST") {
	const response = await fetch(base + route, { method });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.json();
}

module.exports = {
	async mesh(env, check) {
		const { mesh } = env;
		const app = await App.open(env.browser, mesh.base, { url: null });
		const { page } = app;
		await page.goto(`${mesh.base}/?debug=1`);
		await page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
		await page.locator(".account-text").waitFor({ timeout: 15000 });
		await page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });

		await check("mesh: the host list holds only the servers NetBird lets this device reach", async () => {
			await app.host("dev").waitFor();
			const names = await page.locator(".host-name").allInnerTexts();
			assert(JSON.stringify(names) === JSON.stringify(["dev", "other"]), `hosts: ${names.join(", ")}`);
			const calls = await control(mesh.netbird, "/_admin/calls", "GET");
			assert(calls.peers >= 1 && calls["accessible-peers"] >= 1, `NetBird was not asked: ${JSON.stringify(calls)}`);
		});

		await check("mesh: a server NetBird allows opens a shell, after NetBird was asked about its ticket and session", async () => {
			const before = (await control(mesh.netbird, "/_admin/calls", "GET"))["accessible-peers"];
			await app.connect("dev");
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("echo mesh-$((6*7))");
			await app.waitTerminal(/^mesh-42$/m);
			const after = (await control(mesh.netbird, "/_admin/calls", "GET"))["accessible-peers"];
			// The ticket and the session's opening share the device's reach (mesh.CheckReuse, 5 s): one question.
			assert(after >= before + 1, `accessible-peers asked ${after - before} times for one session`);
		});

		await check("mesh: NetBird takes the reach away, and the running session ends with Access ended, without reconnecting", async () => {
			await control(mesh.netbird, "/_admin/revoke?from=nb-browser&to=nb-dev");
			const banner = page.locator(".banner:visible", { hasText: "Access ended" });
			await banner.waitFor({ timeout: 10000 });
			await sleep(1500);
			assert((await app.pill()) !== "Connected", "the page came back by itself");
			await app.shot("16-mesh-access-ended");
			app.problems.length = 0;
		});

		await check("mesh: connecting again is refused as a server nobody lists, in words", async () => {
			await sleep(5500); // past mesh.CheckReuse: a new session asks for the reach anew
			await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
			const banner = page.locator(".banner:visible", { hasText: "Access refused" });
			await banner.waitFor({ timeout: 10000 });
			// The host list no longer shows it, so the ticket is refused as for an ID nobody lists (docs/GUIDE.md, "Mesh access
			// check (NetBird)"): nothing tells a server the person may not see from one that does not exist.
			assert(/not one of the servers this service opens sessions to/.test(await banner.innerText()), `banner: ${await banner.innerText()}`);
			app.problems.length = 0;
		});

		await check("mesh: the reach given back, the same tab connects again", async () => {
			await control(mesh.netbird, "/_admin/revoke?from=nb-browser&to=nb-dev&restore=1");
			await sleep(5500); // past mesh.CheckReuse
			await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
			await app.waitConnected();
			await app.run("echo back-$((1+1))");
			await app.waitTerminal(/^back-2$/m);
		});

		await check("mesh: while NetBird cannot be asked, a running session ends after the silence limit", async () => {
			await control(mesh.netbird, "/_admin/status?code=503");
			try {
				const listed = await page.evaluate(async () => (await fetch("/api/v1/targets")).status);
				assert(listed === 401, `the host list without a token: ${listed}`);
				// MESH_SILENCE_LIMIT is 10 seconds in the suite's server: then the session is closed with 4005.
				const banner = page.locator(".banner:visible", { hasText: "Session could not be confirmed" });
				await banner.waitFor({ timeout: 20000 });
				const text = await banner.innerText();
				await until("the status bar to leave Connected", async () => (await app.pill()) !== "Connected", 5000);
				await app.shot("16-mesh-silent");
				return text.split("\n")[0];
			} finally {
				await control(mesh.netbird, "/_admin/status?code=0");
				app.problems.length = 0;
			}
		});
		await app.close();

		// Discovery: a relay whose servers are found in NetBird instead of the access service (scripts/e2e/server -discovery).
		const found = await App.open(env.browser, mesh.discovery.base, { url: null });
		await found.page.goto(`${mesh.discovery.base}/?debug=1`);
		await found.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
		await found.page.locator(".account-text").waitFor({ timeout: 15000 });
		await found.page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });

		await check("mesh discovery: the host list holds the servers found in NetBird, less the one its check refuses", async () => {
			await found.host("dev").waitFor();
			const names = await found.page.locator(".host-name").allInnerTexts();
			assert(JSON.stringify(names) === JSON.stringify(["dev", "other"]), `hosts: ${names.join(", ")}`);
		});

		await check("mesh discovery: a server found in NetBird opens a shell", async () => {
			await found.connect("dev");
			await found.waitTerminal(/devsshd\$ $/);
			await found.run("echo found-$((6*7))");
			await found.waitTerminal(/^found-42$/m);
		});

		await check("mesh discovery: a server taken out of the target group is refused at its next ticket", async () => {
			await control(mesh.discovery.netbird, "/_admin/groups?peer=nb-other&groups=e2e-servers");
			await sleep(5500); // past mesh.CheckReuse: the ticket reads the list anew
			await found.host("other").locator(".host-main").click();
			const card = found.page.locator(".connect-card:visible");
			await card.getByRole("heading", { name: "Server not available here" }).waitFor({ timeout: 10000 });
			assert((await found.pill()) !== "Connected", "a session opened to a server no longer found");
			found.problems.length = 0;
		});
		await found.close();
	},
};
