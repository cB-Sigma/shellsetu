// The remote MCP service for the relay's own agents (WAG): a relay in WAG mode (a stand-in platform's grants, the
// agent deploy mapped to agentbox, the agents' certificates signed with the development servers' CA), `shellsetu mcp
// serve --http` on loopback in front of it, and an AI agent (scripts/e2e/mcpclient, the go-sdk's MCP client) that
// gets a grant, exchanges it at the relay and uses the service's tools. agentbox is a development server whose user
// is agent-deploy: it takes only a certificate for that principal. Then ID-JAG beside it: the person ada, through a
// client_secret_basic client and a private_key_jwt one, runs a command on the development server as root, the person
// policy's principal.
"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { DevSSHD, bin, freePort, repo } = require("./lib.cjs");

/** Starts command, keeping its standard error, and resolves when it writes a line matching pattern there. */
function startLogging(command, args, pattern, env) {
	const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"], env: env ? { ...process.env, ...env } : process.env });
	const output = { text: "" };
	const ready = new Promise((resolve, reject) => {
		child.stderr.on("data", data => {
			output.text += data;
			if (pattern.test(output.text)) resolve();
		});
		child.on("exit", code => reject(new Error(`${path.basename(command)} exited with ${code}: ${output.text.slice(-400)}`)));
		setTimeout(() => reject(new Error(`${path.basename(command)} did not start: ${output.text.slice(-400)}`)), 15000);
	});
	const stop = () => new Promise(resolve => {
		if (child.exitCode !== null) return resolve();
		child.on("exit", resolve);
		child.kill("SIGTERM");
	});
	return { child, ready, output, stop };
}

/** Resolves with the match of pattern in what child prints on its standard output. */
function printed(child, pattern) {
	return new Promise((resolve, reject) => {
		let text = "";
		child.stdout.on("data", data => {
			text += data;
			const match = text.match(pattern);
			if (match) resolve(match);
		});
		child.on("exit", code => reject(new Error(`exited with ${code}`)));
	});
}

/** Checks that the service logged each tool call by agent, and nothing a call carried; resolves with the count. */
function checkToolLog(text) {
	const calls = text.split("\n").filter(line => line.includes('"msg":"mcp tool call"'));
	const wanted = calls.filter(line => line.includes('"agent":"wag:deploy"') && line.includes('"duration_ms"') && line.includes('"outcome"'));
	if (calls.length < 5 || wanted.length !== calls.length) throw new Error(`${calls.length} lines: ${calls.join(" | ")}`);
	if (/agent-was-here|written by the remote MCP service|Bearer|eyJ/.test(text)) throw new Error("the log holds what a call carried, or a token");
	return `${calls.length} lines`;
}

/** Runs the agent and resolves with its lines: [{ ok, name, detail }]. */
function runAgent(args) {
	return new Promise((resolve, reject) => {
		const child = spawn(path.join(bin, "e2e-mcpclient"), args, { stdio: ["ignore", "pipe", "inherit"] });
		let text = "";
		child.stdout.on("data", data => (text += data));
		child.on("error", reject);
		child.on("exit", () =>
			resolve(
				text
					.split("\n")
					.filter(Boolean)
					.map(line => {
						const [verdict, name, detail] = line.split("\t");
						return { ok: verdict === "PASS", name, detail };
					}),
			),
		);
	});
}

async function wag(env, check) {
	const agentbox = new DevSSHD({ port: await freePort(), credentials: path.join(env.work, "agentbox"), root: path.join(env.work, "agentbox-root"), user: "agent-deploy" });
	fs.mkdirSync(agentbox.root, { recursive: true });
	fs.mkdirSync(agentbox.credentials, { recursive: true });
	for (const shared of ["ca_key", "id_ed25519"]) fs.copyFileSync(env.dev.file(shared), agentbox.file(shared));
	await agentbox.start();
	const mcpPort = await freePort();
	// A resource is https: the service serves TLS with a certificate the agent trusts.
	const resource = `https://127.0.0.1:${mcpPort}/mcp`;
	const tlsDir = path.join(env.work, "mcp-tls");
	fs.mkdirSync(tlsDir, { recursive: true });
	await new Promise((resolve, reject) => spawn(path.join(bin, "e2e-mcpclient"), ["cert", tlsDir], { stdio: "inherit" }).on("exit", code => (code === 0 ? resolve() : reject(new Error(`cert: ${code}`)))));
	const relay = startLogging(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", `agentbox=127.0.0.1:${agentbox.port},dev=127.0.0.1:${env.dev.port}`, "-wag", resource, "-wag-ca", env.dev.file("ca_key"), "-verbose"], /^/);
	// Its standard output says when it is ready (printed below); its standard error is only kept.
	relay.ready.catch(() => {});
	let service;
	try {
		const [, mint, relayAddress] = await printed(relay.child, /wag (\S+)\nlistening (\S+)\n/);
		const relayBase = `http://${relayAddress}`;
		service = startLogging(path.join(bin, "shellsetu"), ["mcp", "serve", "--http", `127.0.0.1:${mcpPort}`, "--relay", relayBase, "--resource", resource, "--tls-cert", path.join(tlsDir, "cert.pem"), "--tls-key", path.join(tlsDir, "key.pem"), "--accept-new-host-keys"], /remote MCP service serving/);
		await service.ready;
		for (const result of await runAgent(["-mcp", resource, "-relay", relayBase, "-mint", mint, "-ca", path.join(tlsDir, "cert.pem")])) {
			await check(`wag: ${result.name}`, async () => {
				if (!result.ok) throw new Error(result.detail);
				return result.detail;
			});
		}
		await check("wag: the certificate carried the agent's principal", async () => {
			if (!/msg="certificate issued" user=wag:deploy .*principal=agent-deploy/.test(relay.output.text)) throw new Error("the relay logged no certificate for agent-deploy");
		});
		await check("wag: the service logs each tool call by agent, without what it carried", async () => checkToolLog(service.output.text));
		// ID-JAG beside WAG: ada, through a client_secret_basic client and a private_key_jwt one, on her own server.
		const personArgs = ["-person", "dev", "-basic-client", "e2e-basic-app", "-basic-secret", "e2e-client-secret-for-the-suite-only-0001", "-key-client", "e2e-key-app"];
		for (const result of await runAgent(["-mcp", resource, "-relay", relayBase, "-mint", mint, "-ca", path.join(tlsDir, "cert.pem"), ...personArgs])) {
			await check(result.name, async () => {
				if (!result.ok) throw new Error(result.detail);
				return result.detail;
			});
		}
		await check("idjag: ada's certificates name the client, on the path for people via clients", async () => {
			for (const client of ["e2e-basic-app", "e2e-key-app"]) {
				if (!new RegExp(`msg="certificate issued" user=ada .*via_client=${client}`).test(relay.output.text)) throw new Error(`no certificate for ada via ${client}`);
			}
			if (!/msg="ID-JAG refused" .*reason=client_secret_invalid/.test(relay.output.text)) throw new Error("the wrong secret was not logged");
		});
		await check("idjag: the service names the person and the client", async () => {
			if (!/"msg":"mcp tool call","user":"ada","via_client":"e2e-key-app"/.test(service.output.text)) throw new Error("no tool call by ada via e2e-key-app");
		});
		await gatewayMode(env, check, agentbox, tlsDir, false);
		await gatewayMode(env, check, agentbox, tlsDir, true);
	} finally {
		await service?.stop();
		await relay.stop();
		await agentbox.stop("SIGTERM");
	}
}

/**
 * WAG through wag-gateway: a relay in gateway mode (no token endpoint of its own) taking a stand-in gateway's EdDSA
 * tokens, and an MCP service with --gateway pointed at the gateway; the gateway's agent uses the tools on agentbox,
 * and a person via a client runs a command on the development server.
 */
async function gatewayMode(env, check, agentbox, tlsDir, sshSign) {
	const mode = sshSign ? "gateway (the gateway signs)" : "gateway (the relay signs, with a login key)";
	const mcpPort = await freePort();
	const resource = `https://127.0.0.1:${mcpPort}/mcp`;
	const relay = startLogging(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", `agentbox=127.0.0.1:${agentbox.port},dev=127.0.0.1:${env.dev.port}`, "-wag-gateway", resource, "-wag-ca", env.dev.file("ca_key"), ...(sshSign ? ["-wag-gateway-ssh"] : []), "-verbose"], /^/);
	relay.ready.catch(() => {});
	let service;
	try {
		const [, issuer, mint, gatewayCert, relayAddress] = await printed(relay.child, /gateway (\S+) (\S+) (\S+)\nlistening (\S+)\n/);
		const relayBase = `http://${relayAddress}`;
		// The service trusts the stand-in gateway's certificate (and only it) for the gateway's metadata and keys.
		service = startLogging(path.join(bin, "shellsetu"), ["mcp", "serve", "--http", `127.0.0.1:${mcpPort}`, "--relay", relayBase, "--resource", resource, "--gateway", "--authorization-server", issuer, "--tls-cert", path.join(tlsDir, "cert.pem"), "--tls-key", path.join(tlsDir, "key.pem"), "--accept-new-host-keys"], /remote MCP service serving/, { SSL_CERT_FILE: gatewayCert });
		await service.ready;
		for (const result of await runAgent(["-mcp", resource, "-relay", relayBase, "-gateway", mint, "-person", "dev", "-ca", path.join(tlsDir, "cert.pem")])) {
			await check(result.name.replace(/^gateway:/, `${mode}:`), async () => {
				if (!result.ok) throw new Error(result.detail);
				return result.detail;
			});
		}
		await check(`${mode}: the relay maps the gateway's agent and person to its own`, async () => {
			const issuer = sshSign ? "issuer=wag-gateway" : "issuer=local";
			if (!new RegExp(`msg="certificate issued" user=wag:deploy .*${issuer}.*principal=agent-deploy`).test(relay.output.text)) throw new Error("no certificate for the agent deploy");
			if (!new RegExp(`msg="certificate issued" user=ada .*${issuer}.*via_client=e2e-gateway-app`).test(relay.output.text)) throw new Error("no certificate for ada via the client");
		});
		await check(`${mode}: the relay publishes a key set only for its login key`, async () => {
			const response = await fetch(`${relayBase}/.well-known/jwks.json`);
			const keys = response.ok ? (await response.json()).keys : [];
			if (sshSign ? response.status !== 404 : keys.length !== 1) throw new Error(`${response.status}, ${keys.length} keys`);
		});
	} finally {
		await service?.stop();
		await relay.stop();
	}
}

module.exports = { wag };
