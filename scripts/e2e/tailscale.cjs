// The mesh access check with Tailscale: a relay with sign-in and a fake access service that also asks a fake tailscaled's
// LocalAPI about every decision (scripts/e2e/server -signed-in -tailscale). The browser's address (127.0.0.1) is the
// signed-in person's node; dev is granted to it by its address and other by its tag; down sits at the browser's own
// address, which no grant names. the access service offers all three; what the page sees is what the grant leaves of that. As
// elsewhere, every assertion is on what a person would see.
// Then the same with discovery: a relay with no access service, whose servers are found in the tailnet (-discovery).
"use strict";

const { App, assert, sleep, until } = require("./lib.cjs");

/** POST or GET on the fake tailscaled's controls. */
async function control(base, route, method = "POST") {
	const response = await fetch(base + route, { method });
	assert(response.ok, `${method} ${route} answered ${response.status}`);
	return response.json();
}

module.exports = {
	async tailscale(env, check) {
		const { tailnet } = env;
		const app = await App.open(env.browser, tailnet.base, { url: null });
		const { page } = app;
		await page.goto(`${tailnet.base}/?debug=1`);
		await page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
		await page.locator(".account-text").waitFor({ timeout: 15000 });
		await page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });

		await check("tailscale: the host list holds only the servers the grant names", async () => {
			await app.host("dev").waitFor();
			const names = await page.locator(".host-name").allInnerTexts();
			assert(JSON.stringify(names) === JSON.stringify(["dev", "other"]), `hosts: ${names.join(", ")}`);
			const calls = await control(tailnet.controls, "/_admin/calls", "GET");
			assert(calls.whois >= 1, `tailscaled was not asked: ${JSON.stringify(calls)}`);
		});

		await check("tailscale: a granted server opens a shell, after tailscaled was asked again for the ticket and the session", async () => {
			const before = (await control(tailnet.controls, "/_admin/calls", "GET")).whois;
			await app.connect("dev");
			await app.waitTerminal(/devsshd\$ $/);
			await app.run("echo tailnet-$((6*7))");
			await app.waitTerminal(/^tailnet-42$/m);
			const after = (await control(tailnet.controls, "/_admin/calls", "GET")).whois;
			assert(after >= before + 4, `WhoIs asked ${after - before} times for a ticket and a session`);
		});

		await check("tailscale: the grant taken away, the running session ends with Access ended, without reconnecting", async () => {
			const address = env.tailnet.first;
			await control(tailnet.controls, `/_admin/revoke?target=${address}`);
			const banner = page.locator(".banner:visible", { hasText: "Access ended" });
			await banner.waitFor({ timeout: 10000 });
			await sleep(1500);
			assert((await app.pill()) !== "Connected", "the page came back by itself");
			await app.shot("17-tailscale-access-ended");
			app.problems.length = 0;
		});

		await check("tailscale: connecting again is refused in words", async () => {
			await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
			const banner = page.locator(".banner:visible", { hasText: "Access refused" });
			await banner.waitFor({ timeout: 10000 });
			// No longer in the host list: refused as an ID nobody lists (docs/GUIDE.md, "Mesh access check (NetBird)").
			assert(/not one of the servers this service opens sessions to/.test(await banner.innerText()), `banner: ${await banner.innerText()}`);
			app.problems.length = 0;
		});

		await check("tailscale: the grant given back, the same tab connects again", async () => {
			await control(tailnet.controls, `/_admin/revoke?target=${env.tailnet.first}&restore=1`);
			await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
			await app.waitConnected();
			await app.run("echo back-$((2+2))");
			await app.waitTerminal(/^back-4$/m);
		});

		await check("tailscale: while tailscaled cannot be asked nothing new opens, and a running session ends after the silence limit", async () => {
			await control(tailnet.controls, "/_admin/status?code=503");
			try {
				// MESH_SILENCE_LIMIT is 10 seconds in the suite's server: then the session is closed with 4005.
				const banner = page.locator(".banner:visible", { hasText: "Session could not be confirmed" });
				await banner.waitFor({ timeout: 20000 });
				const text = await banner.innerText();
				await until("the status bar to leave Connected", async () => (await app.pill()) !== "Connected", 5000);
				await app.shot("17-tailscale-silent");
				// Connecting again while tailscaled still cannot be asked: each attempt is refused (503, which the page
				// retries), and nothing opens.
				await page.locator(".banner:visible").getByRole("button", { name: "Connect again" }).click();
				for (let i = 0; i < 10; i++) {
					assert((await app.pill()) !== "Connected", "a session opened while tailscaled could not be asked");
					await sleep(500);
				}
				const retrying = (await page.locator(".banner:visible").allInnerTexts()).join(" ");
				assert(/reconnecting|Access can't be checked/.test(retrying), `banner: ${retrying}`);
				await page.locator(".banner:visible").getByRole("button", { name: "Stop" }).click().catch(() => {});
				return text.split("\n")[0];
			} finally {
				await control(tailnet.controls, "/_admin/status?code=0");
				app.problems.length = 0;
			}
		});
		await app.close();

		// Discovery: a relay whose servers are found in tailscaled instead of the access service (scripts/e2e/server -discovery).
		const found = await App.open(env.browser, tailnet.discovery.base, { url: null });
		await found.page.goto(`${tailnet.discovery.base}/?debug=1`);
		await found.page.locator(".empty").getByRole("button", { name: "Sign in" }).click();
		await found.page.locator(".account-text").waitFor({ timeout: 15000 });
		await found.page.locator(".identity .identity-expiry").waitFor({ timeout: 20000 });

		await check("tailscale discovery: the host list holds the servers found in tailscaled, less the one its check refuses", async () => {
			await found.host("dev").waitFor();
			const names = await found.page.locator(".host-name").allInnerTexts();
			assert(JSON.stringify(names) === JSON.stringify(["dev", "other"]), `hosts: ${names.join(", ")}`);
		});

		await check("tailscale discovery: a server found in tailscaled opens a shell", async () => {
			await found.connect("dev");
			await found.waitTerminal(/devsshd\$ $/);
			await found.run("echo found-$((6*7))");
			await found.waitTerminal(/^found-42$/m);
		});

		await check("tailscale discovery: a server taken out of the tag is refused at its next ticket", async () => {
			await control(tailnet.discovery.controls, "/_admin/tags?node=ts-other");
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
