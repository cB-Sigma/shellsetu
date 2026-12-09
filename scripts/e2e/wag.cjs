// The remote MCP service for the relay's own agents (WAG): a relay in WAG mode (a stand-in platform's grants, the
// agent deploy mapped to agentbox, the agents' certificates signed with the development servers' CA), `shellsetu mcp
// serve --http` on loopback in front of it, and an AI agent (scripts/e2e/mcpclient, the go-sdk's MCP client) that
// gets a grant, exchanges it at the relay and uses the service's tools. agentbox is a development server whose user
// is agent-deploy: it takes only a certificate for that principal. Then ID-JAG beside it: the person ada, through a
// client_secret_basic client and a private_key_jwt one, runs a command on the development server as root, the person
// policy's principal.
"use strict";

const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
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
	const calls = lines(text).filter(line => line.includes('"msg":"mcp tool call"'));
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
				lines(text)
					.filter(Boolean)
					.map(line => {
						const [verdict, name, detail] = line.split("\t");
						return { ok: verdict === "PASS", name, detail };
					}),
			),
		);
	});
}

/** The relay of the suite's WAG modes: the web app, agentbox and dev as its servers, and mode's flags. */
function startRelay(env, agentbox, ...mode) {
	const targets = `agentbox=127.0.0.1:${agentbox.port},dev=127.0.0.1:${env.dev.port}`;
	return startLogging(path.join(bin, "e2e-server"), ["-dist", path.join(repo, "web/dist"), "-targets", targets, ...mode, "-wag-ca", env.dev.file(CA_KEY), "-verbose"], /^/);
}

/** `shellsetu mcp serve --http` on mcpPort in front of relayBase, for resource, with the suite's TLS certificate. */
function startService(mcpPort, relayBase, resource, tlsDir, more = [], env = undefined) {
	const args = ["mcp", "serve", "--http", `127.0.0.1:${mcpPort}`, "--relay", relayBase, "--resource", resource, ...more];
	args.push("--tls-cert", certFile(tlsDir), "--tls-key", path.join(tlsDir, "key.pem"), "--accept-new-host-keys");
	return startLogging(path.join(bin, "shellsetu"), args, /remote MCP service serving/, env);
}

/** The agent's arguments for the service at resource, in front of relayBase, trusting the suite's certificate. */
function agentArgs(resource, relayBase, tlsDir, ...more) {
	return ["-mcp", resource, "-relay", relayBase, "-ca", certFile(tlsDir), ...more];
}

/** Where the agent gets the stand-in platform's grants. */
const mintArgs = mint => ["-mint", mint];

/** text's lines. */
const lines = text => text.split("\n");

/** The suite's TLS certificate for the service, made by `mcpclient cert`. */
const certFile = tlsDir => path.join(tlsDir, "cert.pem");

// The development servers' CA key file; the agent's name; ada's server and her two clients (the basic one's secret is
// the suite's own, nothing real).
const CA_KEY = "ca_key";
const AGENT = "wag:deploy";
const PERSON_SERVER = "dev";
const BASIC_CLIENT = "e2e-basic-app";
const KEY_CLIENT = "e2e-key-app";
const PERSON_ARGS = ["-person", PERSON_SERVER, "-basic-client", BASIC_CLIENT, "-basic-secret", "e2e-client-secret-for-the-suite-only-0001", "-key-client", KEY_CLIENT];

async function wag(env, check) {
	const agentbox = new DevSSHD({ port: await freePort(), credentials: path.join(env.work, "agentbox"), root: path.join(env.work, "agentbox-root"), user: "agent-deploy" });
	fs.mkdirSync(agentbox.root, { recursive: true });
	fs.mkdirSync(agentbox.credentials, { recursive: true });
	for (const shared of [CA_KEY, "id_ed25519"]) fs.copyFileSync(env.dev.file(shared), agentbox.file(shared));
	await agentbox.start();
	const mcpPort = await freePort();
	// A resource is https: the service serves TLS with a certificate the agent trusts.
	const resource = `https://127.0.0.1:${mcpPort}/mcp`;
	const tlsDir = path.join(env.work, "mcp-tls");
	fs.mkdirSync(tlsDir, { recursive: true });
	await new Promise((resolve, reject) => spawn(path.join(bin, "e2e-mcpclient"), ["cert", tlsDir], { stdio: "inherit" }).on("exit", code => (code === 0 ? resolve() : reject(new Error(`cert: ${code}`)))));
	const relay = startRelay(env, agentbox, "-wag", resource);
	// Its standard output says when it is ready (printed below); its standard error is only kept.
	relay.ready.catch(() => {});
	let service;
	try {
		const [, mint, relayAddress] = await printed(relay.child, /wag (\S+)\nlistening (\S+)\n/);
		const relayBase = `http://${relayAddress}`;
		service = startService(mcpPort, relayBase, resource, tlsDir);
		await service.ready;
		for (const result of await runAgent(agentArgs(resource, relayBase, tlsDir, ...mintArgs(mint)))) {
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
		for (const result of await runAgent(agentArgs(resource, relayBase, tlsDir, ...mintArgs(mint), ...PERSON_ARGS))) {
			await check(result.name, async () => {
				if (!result.ok) throw new Error(result.detail);
				return result.detail;
			});
		}
		await check("idjag: ada's certificates name the client, on the path for people via clients", async () => {
			for (const client of [BASIC_CLIENT, KEY_CLIENT]) {
				if (!new RegExp(`msg="certificate issued" user=ada .*via_client=${client}`).test(relay.output.text)) throw new Error(`no certificate for ada via ${client}`);
			}
			if (!/msg="ID-JAG refused" .*reason=client_secret_invalid/.test(relay.output.text)) throw new Error("the wrong secret was not logged");
		});
		await check("idjag: the service names the person and the client", async () => {
			if (!service.output.text.includes(`"msg":"mcp tool call","user":"ada","via_client":"${KEY_CLIENT}"`)) throw new Error(`no tool call by ada via ${KEY_CLIENT}`);
		});
		await gatewayMode(env, check, agentbox, tlsDir, false);
		await gatewayMode(env, check, agentbox, tlsDir, true);
		await policyMode(check, agentbox, env, tlsDir, "authzen");
		await policyMode(check, agentbox, env, tlsDir, "opa");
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
	const relay = startRelay(env, agentbox, "-wag-gateway", resource, ...(sshSign ? ["-wag-gateway-ssh"] : []));
	relay.ready.catch(() => {});
	let service;
	try {
		const [, issuer, mint, gatewayCert, relayAddress] = await printed(relay.child, /gateway (\S+) (\S+) (\S+)\nlistening (\S+)\n/);
		const relayBase = `http://${relayAddress}`;
		// The service trusts the stand-in gateway's certificate (and only it) for the gateway's metadata and keys.
		service = startService(mcpPort, relayBase, resource, tlsDir, ["--gateway", "--authorization-server", issuer], { SSL_CERT_FILE: gatewayCert });
		await service.ready;
		for (const result of await runAgent(agentArgs(resource, relayBase, tlsDir, "-gateway", mint, "-person", PERSON_SERVER))) {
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

// The policy suite's person and subject key (scripts/e2e/server/policy.go): the suite computes the HMAC the relay
// sends for a person, as a policy's author would.
const policyPersonToken = "e2e-person-token-for-the-policy-suite";
const policySubjectKey = "e2e-policy-subject-key-for-the-suite-only-0001";
const subjectOf = user => "hmac:" + crypto.createHmac("sha256", policySubjectKey).update(user).digest("hex");

/** Calls the relay (or the decision point's controls) and resolves with [status, body]. */
async function call(url, options = {}) {
	const response = await fetch(url, options);
	const text = await response.text();
	let body = {};
	try {
		body = JSON.parse(text);
	} catch {}
	return [response.status, body];
}

/** A request with a JSON body, as bearer when token is set. */
function jsonRequest(body, token) {
	const headers = { "Content-Type": "application/json" };
	if (token) headers.Authorization = `Bearer ${token}`;
	return { method: "POST", headers, body: JSON.stringify(body) };
}

/** A fresh Ed25519 public key in authorized_keys form. */
function sshPublicKey() {
	const raw = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }).subarray(-32);
	const field = data => Buffer.concat([Buffer.from([0, 0, 0, data.length]), data]);
	return "ssh-ed25519 " + Buffer.concat([field(Buffer.from("ssh-ed25519")), field(raw)]).toString("base64");
}

/**
 * The external policy (POLICY_DECISION_POINT) in WAG mode, with a stand-in decision point speaking protocol: everything
 * the agent and ada via a client do still works while the point says yes, and it is asked at each of the three
 * points; a no at the token endpoint leaves the grant unspent; a no for a session or a certificate is 403 for the
 * agent and for the page's person, who is named by an HMAC, never their address.
 */
async function policyMode(check, agentbox, env, tlsDir, protocol) {
	const mode = `policy (${protocol})`;
	const mcpPort = await freePort();
	const resource = `https://127.0.0.1:${mcpPort}/mcp`;
	const relay = startRelay(env, agentbox, "-wag", resource, "-policy", protocol);
	relay.ready.catch(() => {});
	let service;
	try {
		const [, mint, point, relayAddress] = await printed(relay.child, /wag (\S+)\npolicy (\S+)\nlistening (\S+)\n/);
		const relayBase = `http://${relayAddress}`;
		service = startService(mcpPort, relayBase, resource, tlsDir);
		await service.ready;
		for (const args of [[], PERSON_ARGS]) {
			for (const result of await runAgent(agentArgs(resource, relayBase, tlsDir, ...mintArgs(mint), ...args))) {
				await check(`${mode}: ${result.name}`, async () => {
					if (!result.ok) throw new Error(result.detail);
					return result.detail;
				});
			}
		}
		await check(`${mode}: the point was asked at each point, about the agent and about ada as an HMAC`, async () => {
			const [, asked] = await call(`${point}/control/asked`);
			const seen = new Set(asked.map(q => `${q.subject.type} ${q.subject.id} ${q.action.name}`));
			for (const subject of [`agent ${AGENT}`, `user_via_client ${subjectOf("ada")}`]) {
				for (const action of ["issue_token", "connect", "issue_certificate"]) {
					if (!seen.has(`${subject} ${action}`)) throw new Error(`never asked: ${subject} ${action}`);
				}
			}
			if (asked.some(q => q.protocol !== protocol || !q.request_id)) throw new Error("a question of another protocol, or without X-Request-ID");
			return `${asked.length} questions`;
		});
		// The stand-in point's rules: deny what a match matches, or allow everything again.
		const deny = match => call(`${point}/control/deny`, jsonRequest(match));
		const allowAll = () => call(`${point}/control/allow`, jsonRequest({}));
		const grant = await (await fetch(`${mint}?agent_id=agent-1`)).text();
		const exchange = () =>
			call(`${relayBase}/api/v1/oauth/token`, {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", resource, assertion: grant }),
			});
		let token;
		await check(`${mode}: a token the policy refuses is invalid_grant, and the grant is not spent`, async () => {
			await deny({ Subject: AGENT, Action: "issue_token" });
			const [status, body] = await exchange();
			if (status !== 400 || body.error !== "invalid_grant") throw new Error(`refused: ${status} ${JSON.stringify(body)}`);
			await allowAll();
			const [again, issued] = await exchange();
			if (again !== 200 || !issued.access_token) throw new Error(`the same grant, allowed: ${again} ${JSON.stringify(issued)}`);
			token = issued.access_token;
		});
		await check(`${mode}: a session or a certificate the policy refuses is 403 policy_denied`, async () => {
			await deny({ Subject: AGENT, Action: "connect" });
			await deny({ Subject: AGENT, Action: "issue_certificate" });
			const [ticket, refusal] = await call(`${relayBase}/api/v1/relay/tickets`, jsonRequest({ target: "agentbox", clientKind: "agent" }, token));
			const [certificate, refused] = await call(`${relayBase}/api/v1/certificates`, jsonRequest({ publicKey: sshPublicKey(), clientKind: "agent" }, token));
			await allowAll();
			if (ticket !== 403 || refusal.code !== "policy_denied" || certificate !== 403 || refused.code !== "policy_denied") throw new Error(`${ticket} ${JSON.stringify(refusal)}, ${certificate} ${JSON.stringify(refused)}`);
		});
		await check(`${mode}: the page's person is asked about too, by HMAC`, async () => {
			const person = subjectOf("alice@e2e.test");
			const [allowed, ticketBody] = await call(`${relayBase}/api/v1/relay/tickets`, jsonRequest({ target: PERSON_SERVER }, policyPersonToken));
			const [signed, signedBody] = await call(`${relayBase}/api/v1/certificates`, jsonRequest({ publicKey: sshPublicKey() }, policyPersonToken));
			if (allowed !== 200 || signed !== 200) throw new Error(`allowed: ${allowed} ${JSON.stringify(ticketBody)}, ${signed} ${JSON.stringify(signedBody)}`);
			await deny({ Subject: person });
			const [denied] = await call(`${relayBase}/api/v1/relay/tickets`, jsonRequest({ target: PERSON_SERVER }, policyPersonToken));
			const [refused] = await call(`${relayBase}/api/v1/certificates`, jsonRequest({ publicKey: sshPublicKey() }, policyPersonToken));
			await allowAll();
			if (denied !== 403 || refused !== 403) throw new Error(`denied: ${denied}, ${refused}`);
			const decisions = lines(relay.output.text).filter(line => line.includes('msg="policy decision"'));
			if (!decisions.some(line => line.includes(`subject=${person}`) && line.includes("outcome=deny"))) throw new Error("no refusal line for the person's HMAC");
			if (decisions.some(line => line.includes("alice@e2e.test"))) throw new Error("a policy line names the person's address");
		});
	} finally {
		await service?.stop();
		await relay.stop();
	}
}

module.exports = { wag };
