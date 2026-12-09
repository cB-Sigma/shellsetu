// End-to-end suite for the whole app in a real browser:
//   Chromium -> the built web app (web/dist) -> /ssh.wasm -> WebSocket -> the real router and relay -> devsshd.
// The groups of signedin.cjs run the same against a server that requires sign-in, with fakes for the issuer, Vault
// and the access service; those of password.cjs log in with a password and with a server's own questions, and cover what the
// page remembers of a connection that worked; that of keychain.cjs keeps keys and identities in a fake Vault's KV
// store and logs in with them; those of personal.cjs connect to an address that is not in the host list; those of
// relaysigning.cjs get the certificate from Vault in the browser (a relay that cannot reach Vault), from step-ca, and
// from the relay's own CA key; those of suggestions.cjs cover autocomplete and the keychain at a password prompt; that of
// keychainlocal.cjs keeps the keychain encrypted in the browser itself (no Vault, no sign-in); that of keychainaws.cjs
// keeps it in a fake AWS Secrets Manager (KEYCHAIN_DRIVER=aws) reached through a fake STS; that of keychaingcp.cjs in a
// fake Google Secret Manager (KEYCHAIN_DRIVER=gcp) reached through a fake Google STS; that of mesh.cjs asks a
// fake NetBird after the access service (the mesh access check), and that of tailscale.cjs a fake tailscaled's LocalAPI instead.
// Each of those two groups ends on a relay of its own whose servers are found in that fake mesh (discovery).
// That of ai.cjs covers AI suggestions, with a fake AI service; that of ports.cjs servers on other ports than 22 (SSH_TARGETS
// with a port, and connections of a person's own typed with one) and a port that does not answer as SSH; that of
// background.cjs a session in a tab that is hidden, throttled and frozen, in a Chromium of its own; that of wag.cjs the
// remote MCP service (`shellsetu mcp serve --http`) for a relay's own agents (WAG), used by an MCP client.
// Run with `make e2e`, which builds everything first. Prints one line per check and exits 1 if any failed.
//
//   E2E_ONLY=files,transfers   run only these groups (names are the keys of `groups` below)
//   E2E_SHOTS=<directory>      save a screenshot of each stage there
"use strict";

const { chromium } = require("playwright");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { App, DevSSHD, bin, failureReason, freePort, repo, start } = require("./lib.cjs");

const results = [];
const numbers = {};

async function check(name, run) {
	const started = Date.now();
	let ok = true;
	let detail = "";
	try {
		detail = (await run()) ?? "";
	} catch (error) {
		ok = false;
		detail = failureReason(error);
		// Keep what the page looked like at the moment a check failed.
		await App.latest?.diagnose(name.replace(/[^a-z0-9]+/gi, "-").slice(0, 60));
	}
	results.push({ name, ok });
	console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  -- ${detail}` : ""}  (${Date.now() - started} ms)`);
	return ok;
}

// The development server most groups use, by its name in the relay's list.
const DEV = "dev";

async function main() {
	const work = fs.mkdtempSync(path.join(os.tmpdir(), "shellsetu-e2e-"));
	const env = { work, browser: null, base: "", servers: [], numbers };

	// Two SSH servers that accept the same identity (one CA, one user key) and present different host keys.
	// Its SFTP pauses while dev/sftp-hold exists (devsshd -sftp-hold): the transfers group holds a transfer it acts on.
	const devCredentials = path.join(work, DEV);
	const dev = new DevSSHD({ port: await freePort(), credentials: devCredentials, root: path.join(work, "dev-root"), extra: ["-sftp-hold", path.join(devCredentials, "sftp-hold")] });
	// `other` signs its certificate for the user "deploy": the same key signs in there under another name.
	const other = new DevSSHD({ port: await freePort(), credentials: path.join(work, "other"), root: path.join(work, "other-root"), user: "deploy" });
	for (const server of [dev, other]) fs.mkdirSync(server.root, { recursive: true });
	seed(dev.root);
	fs.writeFileSync(path.join(other.root, "other.txt"), "the other server\n");
	await dev.start();
	fs.mkdirSync(other.credentials, { recursive: true });
	for (const shared of ["ca_key", "id_ed25519"]) fs.copyFileSync(dev.file(shared), other.file(shared));
	await other.start();
	Object.assign(env, { dev, other });

	const targets = `dev=127.0.0.1:${dev.port},down=127.0.0.1:1,other=127.0.0.1:${other.port}`;
	const web = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets], /listening (\S+)\n/);
	env.base = `http://${(await web.ready)[1]}`;
	// A second relay that allows one session, to see what the page says when it is full.
	const small = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-max-sessions", "1"], /listening (\S+)\n/);
	env.smallBase = `http://${(await small.ready)[1]}`;
	// A third that requires sign-in, with fakes for the issuer, Vault (signing with the SSH servers' CA) and the access service.
	const signedServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-signed-in", dev.file("ca_key")], /issuer (\S+)\nvault (\S+)\naccess (\S+)\nlistening (\S+)\n/);
	const [, issuer, vault, access, signedAddress] = await signedServer.ready;
	env.signed = { base: `http://${signedAddress}`, issuer, vault, access };

	// Two SSH servers that take no certificate of that CA: `pw` takes a password, `otp` asks for the password and then
	// for a one-time code itself. They have a relay of their own, without sign-in and with it, so the host lists the
	// other groups count stay what they are.
	const secret = { password: "correct horse 9", code: "271828" };
	const pw = new DevSSHD({ port: await freePort(), credentials: path.join(work, "pw"), root: path.join(work, "pw-root"), extra: ["-password", secret.password] });
	const otp = new DevSSHD({ port: await freePort(), credentials: path.join(work, "otp"), root: path.join(work, "otp-root"), extra: ["-password", secret.password, "-otp", secret.code] });
	for (const server of [pw, otp]) {
		fs.mkdirSync(server.root, { recursive: true });
		fs.writeFileSync(path.join(server.root, "pw.txt"), "reached with a password\n");
		await server.start();
	}
	const passwordTargets = `dev=127.0.0.1:${dev.port},pw=127.0.0.1:${pw.port},otp=127.0.0.1:${otp.port}`;
	const passwordServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", passwordTargets], /listening (\S+)\n/);
	const passwordSigned = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", passwordTargets, "-signed-in", dev.file("ca_key")], /issuer (\S+)\nvault (\S+)\naccess (\S+)\nlistening (\S+)\n/);
	const [, , passwordVault, passwordAccess, passwordSignedAddress] = await passwordSigned.ready;
	env.password = { ...secret, pw, otp, base: `http://${(await passwordServer.ready)[1]}`, signed: { base: `http://${passwordSignedAddress}`, vault: passwordVault, access: passwordAccess } };
	// The same servers behind a relay with sign-in whose fake Vault also keeps people's keychains.
	// Its relay cannot reach that Vault, so the page signs with Vault itself (the fallback), as all pages did before
	// the relay signed: what the keychain checks count is then the page's own logins to Vault.
	const keychainServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", passwordTargets, "-signed-in", dev.file("ca_key"), "-keychain", "-relay-vault-unreachable"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\nlistening (\S+)\n/);
	const [, , keychainVault, , keychainAddress] = await keychainServer.ready;
	env.keychain = { ...secret, base: `http://${keychainAddress}`, vault: keychainVault };

	// The same servers behind a relay with sign-in whose keychain is KEYCHAIN_DRIVER=aws, kept by a fake AWS on loopback.
	const awsKeychainServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", passwordTargets, "-signed-in", dev.file("ca_key"), "-keychain-aws"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\naws (\S+)\nlistening (\S+)\n/);
	const [, awsIssuer, awsVault, , awsAddress, awsKeychainAddress] = await awsKeychainServer.ready;
	env.awsKeychain = { password: secret.password, base: `http://${awsKeychainAddress}`, issuer: awsIssuer, vault: awsVault, aws: awsAddress };
	// And again with KEYCHAIN_DRIVER=gcp, kept by a fake Google on loopback.
	const gcpKeychainServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", passwordTargets, "-signed-in", dev.file("ca_key"), "-keychain-gcp"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\ngcp (\S+)\nlistening (\S+)\n/);
	const [, gcpIssuer, gcpVault, , gcpAddress, gcpKeychainAddress] = await gcpKeychainServer.ready;
	env.gcpKeychain = { password: secret.password, base: `http://${gcpKeychainAddress}`, issuer: gcpIssuer, vault: gcpVault, gcp: gcpAddress };

	// `sug`: the same identity as `dev` (and a password), with a history file, bin/fakesudo, a log of every exec
	// request and an empty PATH for them, behind a relay of its own and one with sign-in and a keychain.
	const sug = new DevSSHD({ port: await freePort(), credentials: path.join(work, "sug"), root: path.join(work, "sug-root") });
	sug.execLog = path.join(work, "sug-exec.log");
	const noPrograms = path.join(work, "no-programs");
	const sugHistory = path.join(work, "sug-history");
	fs.mkdirSync(noPrograms);
	fs.mkdirSync(sug.root, { recursive: true });
	seed(sug.root);
	fs.writeFileSync(path.join(sug.root, "space name.txt"), "a name with a space\n");
	fs.writeFileSync(sugHistory, ["git stash", "docker compose up -d", "systemctl restart nginx", "git status", "ls -la"].join("\n") + "\n");
	sug.extra = ["-password", secret.password, "-sudo-password", secret.password, "-history", sugHistory, "-exec-log", sug.execLog, "-exec-path", noPrograms];
	fs.mkdirSync(sug.credentials, { recursive: true });
	for (const shared of ["ca_key", "id_ed25519"]) fs.copyFileSync(dev.file(shared), sug.file(shared));
	await sug.start();
	const sugTargets = `sug=127.0.0.1:${sug.port}`;
	const suggestServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", sugTargets], /listening (\S+)\n/);
	const sugKeychainServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", sugTargets, "-signed-in", dev.file("ca_key"), "-keychain", "-relay-vault-unreachable"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\nlistening (\S+)\n/);
	env.sug = sug;
	env.suggestBase = `http://${(await suggestServer.ready)[1]}`;
	const [, , sugVault, , sugKeychainAddress] = await sugKeychainServer.ready;
	env.sugKeychain = { base: `http://${sugKeychainAddress}`, vault: sugVault, password: secret.password };
	// The browser keychain: no sign-in and no Vault (KEYCHAIN_DRIVER auto chooses the browser), locking after a minute.
	const localKeychainServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", `pw=127.0.0.1:${pw.port},sug=127.0.0.1:${sug.port}`, "-keychain-autolock", "1"], /listening (\S+)\n/);
	env.localKeychain = { base: `http://${(await localKeychainServer.ready)[1]}`, password: secret.password };

	// Relays that carry personal connections (SSH_ALLOWED_NETWORKS): the development server stands at 192.0.2.10 for
	// them, nothing at the other addresses, and the listed server "dev" is given the address 192.0.2.20. Without
	// sign-in, with it, and with a Vault that keeps keychains. Every relay above runs without the setting.
	const personalArgs = ["-dist", path.join(repo, "web/dist"), "-targets", `dev=127.0.0.1:${dev.port}`, "-hosts", "dev=192.0.2.20", "-allowed-networks", "192.0.2.0/24,2001:db8::/32", "-addresses", `192.0.2.10=127.0.0.1:${dev.port}`];
	const signedPattern = /issuer (\S+)\nvault (\S+)\naccess (\S+)\nlistening (\S+)\n/;
	const personalServer = start(path.join(bin, "e2e-server"), personalArgs, /listening (\S+)\n/);
	const personalSigned = start(path.join(bin, "e2e-server"), [...personalArgs, "-signed-in", dev.file("ca_key")], signedPattern);
	const personalKeychain = start(path.join(bin, "e2e-server"), [...personalArgs, "-signed-in", dev.file("ca_key"), "-keychain", "-relay-vault-unreachable"], signedPattern);
	const [, , , personalAccess, personalSignedAddress] = await personalSigned.ready;
	const [, , personalVault, , personalKeychainAddress] = await personalKeychain.ready;
	env.personal = {
		base: `http://${(await personalServer.ready)[1]}`,
		signed: { base: `http://${personalSignedAddress}`, access: personalAccess },
		keychain: { base: `http://${personalKeychainAddress}`, vault: personalVault },
	};

	// A relay whose listed servers come from SSH_TARGETS with ports (dialled by the production dialer; web and beside,
	// at a documentation address because a port of the person's choosing is never dialled on loopback, where
	// -addresses says), next to a plain
	// HTTP server that stands for any service that is not SSH, and with personal connections typed with a port.
	const plainHTTP = http.createServer((_, response) => response.end("not ssh\n"));
	const httpReceived = [];
	plainHTTP.on("connection", socket => socket.on("data", chunk => httpReceived.push(chunk)));
	const httpPort = await freePort();
	await new Promise(resolve => plainHTTP.listen(httpPort, "127.0.0.1", resolve));
	const portsServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-ssh-targets", `alt=127.0.0.1:${dev.port},web=192.0.2.20:${httpPort},beside=192.0.2.20:2202`, "-allowed-networks", "192.0.2.0/24", "-addresses", `192.0.2.10:2222=127.0.0.1:${dev.port},192.0.2.11:8080=127.0.0.1:${httpPort},192.0.2.20:${httpPort}=127.0.0.1:${httpPort},192.0.2.20:${dev.port}=127.0.0.1:${dev.port}`], /listening (\S+)\n/);
	env.ports = { base: `http://${(await portsServer.ready)[1]}`, devPort: dev.port, httpPort, http: { received: httpReceived } };

	// Two more relays with sign-in: one that cannot reach its Vault (the page signs by itself), one that signs with a
	// fake step-ca and has no Vault at all.
	const fallbackServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-signed-in", dev.file("ca_key"), "-relay-vault-unreachable"], signedPattern);
	const [, , fallbackVault, fallbackAccess, fallbackAddress] = await fallbackServer.ready;
	env.fallback = { base: `http://${fallbackAddress}`, vault: fallbackVault, access: fallbackAccess };
	const stepServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-signed-in", dev.file("ca_key"), "-step-ca"], /issuer (\S+)\nstepca (\S+)\naccess (\S+)\nlistening (\S+)\n/);
	const [, stepIssuer, stepControls, stepAccess, stepAddress] = await stepServer.ready;
	env.step = { base: `http://${stepAddress}`, issuer: stepIssuer, stepca: stepControls, access: stepAccess };
	// And one that signs with the SSH servers' CA key itself (CERT_ISSUER=local), with no Vault and no step-ca.
	const localServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-signed-in", dev.file("ca_key"), "-local-ca"], /issuer (\S+)\nlocalca (\S+)\naccess (\S+)\nlistening (\S+)\n/);
	const [, localIssuer, localFingerprint, localAccess, localAddress] = await localServer.ready;
	env.local = { base: `http://${localAddress}`, issuer: localIssuer, fingerprint: localFingerprint, access: localAccess };

	// A relay with AI suggestions on (AI_ALLOW_WITHOUT_SIGN_IN), answered by a fake Anthropic API.
	const aiServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", `dev=127.0.0.1:${dev.port}`, "-ai"], /ai (\S+)\nlistening (\S+)\n/);
	const [, aiFake, aiAddress] = await aiServer.ready;
	env.ai = { base: `http://${aiAddress}`, fake: aiFake };

	// A relay with sign-in whose decisions also go through a fake NetBird (the mesh access check): dev and other are
	// given NetBird addresses, down keeps the browser's own, which is no server.
	const meshServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-hosts", "dev=100.64.0.20,other=100.64.0.21", "-signed-in", dev.file("ca_key"), "-netbird"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\nnetbird (\S+)\nlistening (\S+)\n/);
	const [, , , , meshNetBird, meshAddress] = await meshServer.ready;
	env.mesh = { base: `http://${meshAddress}`, netbird: meshNetBird };
	// The same with a fake tailscaled: dev is granted by its address, other by its tag, down (the browser's own
	// address) by nothing.
	const tailnetServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-hosts", "dev=100.64.0.20,other=100.64.0.21", "-signed-in", dev.file("ca_key"), "-tailscale"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\ntailscale (\S+)\nlistening (\S+)\n/);
	const [, , , , tailnetControls, tailnetAddress] = await tailnetServer.ready;
	env.tailnet = { base: `http://${tailnetAddress}`, controls: tailnetControls, first: "100.64.0.20" };
	// The same two meshes as the source of the servers (discovery) instead of the access service: dev and other are found in a
	// NetBird target group or by their Tailscale tags, next to a stray node the mesh's check refuses.
	const meshDiscoveryServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-hosts", "dev=100.64.0.20,other=100.64.0.21", "-signed-in", dev.file("ca_key"), "-netbird", "-discovery"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\nnetbird (\S+)\nlistening (\S+)\n/);
	const [, , , , discoveryNetBird, meshDiscoveryAddress] = await meshDiscoveryServer.ready;
	env.mesh.discovery = { base: `http://${meshDiscoveryAddress}`, netbird: discoveryNetBird };
	const tailnetDiscoveryServer = start(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, "-hosts", "dev=100.64.0.20,other=100.64.0.21", "-signed-in", dev.file("ca_key"), "-tailscale", "-discovery"], /issuer (\S+)\nvault (\S+)\naccess (\S+)\ntailscale (\S+)\nlistening (\S+)\n/);
	const [, , , , discoveryControls, tailnetDiscoveryAddress] = await tailnetDiscoveryServer.ready;
	env.tailnet.discovery = { base: `http://${tailnetDiscoveryAddress}`, controls: discoveryControls };

	env.browser = await chromium.launch({ args: ["--enable-precise-memory-info"] });
	env.open = options => App.open(env.browser, env.base, options);
	/** A page with the identity imported and a shell on `dev`. */
	env.connected = async options => {
		const app = await env.open(options);
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
		await app.connect(DEV);
		await app.waitTerminal(/devsshd\$ $/);
		return app;
	};

	/** A page with the identity imported and a Files tab on `dev`, and no terminal anywhere. */
	env.filesTab = async options => {
		const app = await env.open(options);
		await app.importIdentity(dev.file("id_ed25519"), dev.file("id_ed25519-cert.pub"));
		await app.openFiles(DEV);
		return app;
	};

	const groups = { ...require("./stages.cjs"), ...require("./signedin.cjs"), ...require("./password.cjs"), ...require("./keychain.cjs"), ...require("./personal.cjs"), ...require("./relaysigning.cjs"), ...require("./suggestions.cjs"), ...require("./keychainlocal.cjs"), ...require("./keychainaws.cjs"), ...require("./keychaingcp.cjs"), ...require("./mobile.cjs"), ...require("./mesh.cjs"), ...require("./tailscale.cjs"), ...require("./ai.cjs"), ...require("./ports.cjs"), ...require("./background.cjs"), ...require("./wag.cjs") };
	const only = (process.env.E2E_ONLY || "").split(",").filter(Boolean);
	try {
		for (const [name, run] of Object.entries(groups)) {
			if (only.length && !only.includes(name)) continue;
			console.log(`\n== ${name}`);
			try {
				await run(env, check);
			} catch (error) {
				// A group that cannot go on fails as a whole; the next one starts from a fresh page.
				const seen = await App.latest?.diagnose(name);
				await check(`${name}: group aborted`, () => Promise.reject(new Error(`${String(error.message).split("\n")[0]}${seen ? ` (on screen: ${seen})` : ""}`)));
			}
		}
	} finally {
		await env.browser.close();
		await Promise.all([web.stop(), small.stop(), signedServer.stop(), passwordServer.stop(), passwordSigned.stop(), keychainServer.stop(), personalServer.stop(), personalSigned.stop(), personalKeychain.stop(), fallbackServer.stop(), stepServer.stop(), localServer.stop(), suggestServer.stop(), sugKeychainServer.stop(), localKeychainServer.stop(), awsKeychainServer.stop(), meshServer.stop(), tailnetServer.stop(), meshDiscoveryServer.stop(), tailnetDiscoveryServer.stop(), gcpKeychainServer.stop(), aiServer.stop(), portsServer.stop(), new Promise(resolve => plainHTTP.close(resolve)), sug.stop("SIGTERM"), dev.stop("SIGTERM"), other.stop("SIGTERM"), pw.stop("SIGTERM"), otp.stop("SIGTERM")]);
		// A shell that is still exiting can write into a server's folder while it is removed: retry, as rm -rf would.
		fs.rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
	}

	const failed = results.filter(result => !result.ok);
	console.log(`\n${results.length - failed.length} of ${results.length} checks passed`);
	if (Object.keys(numbers).length) {
		console.log("\nMeasurements");
		for (const [name, value] of Object.entries(numbers)) console.log(`  ${name}: ${value}`);
	}
	if (failed.length) {
		console.log("\nFailed:");
		for (const result of failed) console.log(`  ${result.name}`);
		process.exitCode = 1;
	}
}

/** What the SSH server's home directory starts with. */
function seed(root) {
	const files = {
		"hello.txt": "Hello from devsshd.\n",
		"notes/todo.md": "# To do\n\n- try the terminal\n- try the file browser\n",
		"logs/app.log": "2026-01-01T00:00:00Z started\n2026-01-01T00:00:01Z ready\n",
		"bin/greet.sh": '#!/bin/sh\necho "hello, ${1:-world}"\n',
		".profile": "# a hidden file\n",
	};
	for (const [name, content] of Object.entries(files)) {
		const file = path.join(root, name);
		fs.mkdirSync(path.dirname(file), { recursive: true });
		fs.writeFileSync(file, content);
	}
	fs.chmodSync(path.join(root, "bin/greet.sh"), 0o755);
	fs.mkdirSync(path.join(root, "empty"));
	fs.symlinkSync("hello.txt", path.join(root, "hello-link"));
	fs.symlinkSync("notes", path.join(root, "notes-link"));
}

main().catch(error => {
	console.error(error);
	process.exit(1);
});

