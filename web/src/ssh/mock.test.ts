import { beforeAll, describe, expect, it } from "vitest";
import { relayURL } from "../api";
import type { ConnectOptions, HostKeyInfo, SSHError, SSHStep } from "./api";
import { createMockWebSSH, demoIdentityFiles, mockControl } from "./mock";

const ssh = createMockWebSSH();
const decoder = new TextDecoder();

beforeAll(() => {
	mockControl.delayScale = 0;
});

interface Run {
	steps: SSHStep[];
	output(): string;
	hostKeys: HostKeyInfo[];
	closed: Promise<SSHError>;
	ready: Promise<void>;
}

function connect(target: string, overrides: Partial<ConnectOptions> = {}) {
	const chunks: Uint8Array[] = [];
	const run: Run = { steps: [], hostKeys: [], output: () => chunks.map(c => decoder.decode(c)).join(""), closed: null!, ready: null! };
	let onReady!: () => void;
	let onClosed!: (reason: SSHError) => void;
	run.ready = new Promise(resolve => (onReady = resolve));
	run.closed = new Promise(resolve => (onClosed = resolve));
	const connection = ssh.connect({
		url: relayURL(target, "", "https://ssh.example/"),
		host: target,
		user: "root",
		identity: demoIdentityFiles(),
		cols: 80,
		rows: 24,
		onStep: step => {
			run.steps.push(step);
			if (step === "ready") onReady();
		},
		onHostKey: async info => {
			run.hostKeys.push(info);
			return true;
		},
		onData: chunk => chunks.push(chunk),
		onClose: onClosed,
		...overrides,
	});
	return { connection, run };
}

const settle = () => new Promise(resolve => setTimeout(resolve, 5));

describe("relayURL", () => {
	it("builds a ws/wss URL on the page's origin", () => {
		expect(relayURL("stage-server-1", "", "https://ssh.example/some/page?x=1#y")).toBe("wss://ssh.example/api/v1/relay?target=stage-server-1");
		expect(relayURL("a b", "", "http://localhost:5173/")).toBe("ws://localhost:5173/api/v1/relay?target=a+b");
		expect(relayURL("t", "https://api.example/base/", "http://localhost:5173/")).toBe("wss://api.example/base/api/v1/relay?target=t");
		expect(relayURL("peer-1", "", "https://ssh.example/", "the-ticket")).toBe("wss://ssh.example/api/v1/relay?target=peer-1&ticket=the-ticket");
	});
});

describe("mock inspectIdentity", () => {
	it("reads a key and certificate like the real client", async () => {
		const info = await ssh.inspectIdentity(demoIdentityFiles({ ttlSeconds: 1800, keyId: "vault-alice", principals: ["root", "deploy"] }));
		expect(info.keyType).toBe("ssh-ed25519");
		expect(info.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
		expect(info.certificate).toMatchObject({ keyId: "vault-alice", principals: ["root", "deploy"] });
		const left = info.certificate!.validBefore - Date.now() / 1000;
		expect(left).toBeGreaterThan(1790);
		expect(left).toBeLessThanOrEqual(1800);
		expect(info.certificate!.extensions).toContain("permit-pty");
	});

	it("asks for a passphrase, and rejects a wrong one", async () => {
		const files = demoIdentityFiles({ encrypted: true });
		await expect(ssh.inspectIdentity(files)).rejects.toMatchObject({ code: "passphrase_required" });
		await expect(ssh.inspectIdentity({ ...files, passphrase: "wrong" })).rejects.toMatchObject({ code: "bad_passphrase" });
		await expect(ssh.inspectIdentity({ ...files, passphrase: "correct horse" })).resolves.toMatchObject({ keyType: "ssh-ed25519" });
	});

	it("rejects garbage and a certificate for another key", async () => {
		await expect(ssh.inspectIdentity({ privateKey: "nope" })).rejects.toMatchObject({ code: "bad_identity" });
		const mismatched = { privateKey: demoIdentityFiles().privateKey, certificate: demoIdentityFiles().certificate };
		await expect(ssh.inspectIdentity(mismatched)).rejects.toMatchObject({ code: "bad_identity" });
	});
});

describe("mock connection", () => {
	it("walks the steps in order, asks about the host key once, and runs a shell", async () => {
		const { connection, run } = connect("prod-web-1");
		await run.ready;
		expect(run.steps).toEqual(["relay", "handshake", "hostkey", "auth", "shell", "ready"]);
		expect(run.hostKeys).toHaveLength(1);
		expect(run.hostKeys[0]).toMatchObject({ type: "ssh-ed25519", isCertificate: false });
		connection.write("echo hello world\r");
		connection.write("pwd\r");
		await settle();
		expect(run.output()).toContain("hello world\r\n");
		expect(run.output()).toContain("/root\r\n");
		connection.write("exit 3\r");
		expect(await run.closed).toMatchObject({ code: "exited", exitStatus: 3 });
	});

	it("without a shell: the same steps ending in sftp, SFTP open at ready, no output, keystrokes dropped", async () => {
		const { connection, run } = connect("prod-web-1", { shell: false });
		await run.ready;
		expect(run.steps).toEqual(["relay", "handshake", "hostkey", "auth", "sftp", "ready"]);
		expect(run.hostKeys).toHaveLength(1);
		const sftp = await connection.sftp();
		expect(await connection.sftp()).toBe(sftp);
		expect((await sftp.list(await sftp.home())).length).toBeGreaterThan(0);
		connection.write("echo typed-into-nothing\r");
		connection.write("exit 3\r");
		await settle();
		expect(run.output()).toBe("");
		expect(await connection.ping()).toBeGreaterThan(0);
		connection.close();
		expect(await run.closed).toMatchObject({ code: "closed" });
	});

	it("reports each kind of ending", async () => {
		expect(await connect("dc2-unreachable").run.closed).toMatchObject({ code: "target_unreachable" });
		expect(await connect("legacy-bastion").run.closed).toMatchObject({ code: "auth_failed" });
		expect(await connect("prod-web-1", { onHostKey: async () => false }).run.closed).toMatchObject({ code: "hostkey_rejected" });
		expect(await connect("prod-web-1", { identity: demoIdentityFiles({ ttlSeconds: -60 }) }).run.closed).toMatchObject({ code: "auth_failed" });
		expect(await connect("prod-web-1", { user: "postgres" }).run.closed).toMatchObject({ code: "auth_failed" });

		const dropped = connect("prod-web-2");
		await dropped.run.ready;
		dropped.connection.write("drop 1\r");
		expect(await dropped.run.closed).toMatchObject({ code: "connection_lost" });
		expect(await connect("prod-web-2").run.closed).toMatchObject({ code: "relay_unreachable" });

		const closed = connect("prod-web-2");
		await closed.run.ready;
		closed.connection.close();
		expect(await closed.run.closed).toMatchObject({ code: "closed" });
	});

	it("keeps the same host key per host, presents a certificate on edge hosts, and rotates on rekeyed ones", async () => {
		const first = connect("prod-db-1");
		const second = connect("prod-db-1");
		const edge = connect("edge-fra-1");
		const rekeyA = connect("rekeyed-build-1");
		const rekeyB = connect("rekeyed-build-1");
		await Promise.all([first, second, edge, rekeyA, rekeyB].map(c => c.run.ready));
		expect(first.run.hostKeys[0].fingerprint).toBe(second.run.hostKeys[0].fingerprint);
		expect(edge.run.hostKeys[0]).toMatchObject({ isCertificate: true, type: "ssh-ed25519-cert-v01@openssh.com" });
		expect(edge.run.hostKeys[0].caFingerprint).toMatch(/^SHA256:/);
		expect(rekeyA.run.hostKeys[0].fingerprint).not.toBe(rekeyB.run.hostKeys[0].fingerprint);
		for (const c of [first, second, edge, rekeyA, rekeyB]) c.connection.close();
	});

	it("stops sending output while paused", async () => {
		let bytes = 0;
		const { connection, run } = connect("prod-web-1", { onData: chunk => (bytes += chunk.length) });
		await run.ready;
		connection.write("spam 8\r");
		await settle();
		connection.setPaused(true);
		await settle();
		const whilePaused = bytes;
		await new Promise(resolve => setTimeout(resolve, 30));
		expect(bytes).toBe(whilePaused);
		expect(bytes).toBeLessThan(8 * 1024 * 1024);
		connection.setPaused(false);
		await new Promise(resolve => setTimeout(resolve, 20));
		expect(bytes).toBeGreaterThan(whilePaused);
		connection.close();
	});
});

describe("mock SFTP", () => {
	async function sftp(target = "stage-server-1") {
		const { connection, run } = connect(target);
		await run.ready;
		return { client: await connection.sftp(), connection, run };
	}

	it("lists, creates, renames, writes, reads and removes", async () => {
		const { client, connection } = await sftp();
		expect(await client.home()).toBe("/root");
		const names = (await client.list("/root")).map(e => e.name);
		expect(names).toEqual(expect.arrayContaining([".bashrc", "notes.md", "releases", "current"]));
		expect((await client.list("/root")).find(e => e.name === "current")).toMatchObject({ kind: "symlink", linkIsDirectory: true });
		expect(await client.realpath("/root/current")).toBe("/root/releases/2026.11.4");
		expect(await client.list("/var/cache/big")).toHaveLength(6000);

		await client.mkdir("/root/tmp/work");
		await expect(client.mkdir("/root/tmp/work")).rejects.toMatchObject({ code: "sftp_failed" });
		await client.write("/root/tmp/work/a.txt", new TextEncoder().encode("hello"));
		await client.rename("/root/tmp/work/a.txt", "/root/tmp/work/b.txt");
		expect(await client.read("/root/tmp/work/b.txt", 3)).toMatchObject({ truncated: true, size: 5 });
		expect(decoder.decode((await client.read("/root/tmp/work/b.txt", 100)).data)).toBe("hello");
		await client.chmod("/root/tmp/work/b.txt", 0o600);
		expect(await client.stat("/root/tmp/work/b.txt")).toMatchObject({ modeText: "-rw-------", size: 5 });
		await expect(client.remove("/root/tmp/work")).rejects.toMatchObject({ code: "sftp_failed", message: "directory not empty" });
		await client.remove("/root/tmp/work", true);
		await expect(client.stat("/root/tmp/work")).rejects.toMatchObject({ code: "sftp_failed" });
		connection.close();
	});

	it("streams uploads and downloads with progress", async () => {
		const { client, connection } = await sftp();
		const payload = new Uint8Array(700_000).map((_, i) => i & 0xff);
		const seen: number[] = [];
		await client.upload("/root/tmp/blob.dat", new Blob([payload]).stream() as ReadableStream<Uint8Array>, payload.length, p => seen.push(p.transferred)).done;
		expect(seen.at(-1)).toBe(payload.length);

		const progress: number[] = [];
		const download = client.download("/root/tmp/blob.dat", p => progress.push(p.transferred));
		expect(download.size).toBe(payload.length);
		const received = new Uint8Array(await new Response(download.stream).arrayBuffer());
		await download.done;
		expect(received).toEqual(payload);
		expect(progress.at(-1)).toBe(payload.length);
		expect(progress.length).toBeGreaterThan(1);
		connection.close();
	});

	it("cancels transfers and fails them when the connection drops", async () => {
		mockControl.delayScale = 1;
		try {
			const { client, connection } = await sftp("stage-worker-1");
			const download = client.download("/root/db-dump.sql.gz");
			const reader = download.stream.getReader();
			await reader.read();
			download.cancel();
			await expect(download.done).rejects.toMatchObject({ code: "cancelled" });
			await expect(reader.read()).rejects.toMatchObject({ code: "cancelled" });

			const upload = client.upload("/root/tmp/big.bin", new Blob([new Uint8Array(40_000_000)]).stream() as ReadableStream<Uint8Array>, 40_000_000);
			setTimeout(() => upload.cancel(), 20);
			await expect(upload.done).rejects.toMatchObject({ code: "cancelled" });
			await expect(client.stat("/root/tmp/big.bin")).rejects.toMatchObject({ code: "sftp_failed" });

			const lost = client.download("/root/db-dump.sql.gz");
			lost.stream.getReader().read().catch(() => undefined);
			connection.write("drop\r");
			await expect(lost.done).rejects.toMatchObject({ code: "connection_lost" });
		} finally {
			mockControl.delayScale = 0;
		}
	});

	it("rejects a download of something that is not a file", async () => {
		const { client, connection } = await sftp();
		const download = client.download("/root/nope");
		await expect(download.done).rejects.toMatchObject({ code: "sftp_failed" });
		connection.close();
	});
});

describe("exec (autocomplete's lookups)", () => {
	it("answers the history and path lookups, and nothing else runs", async () => {
		const { historyLookup, parseHistory, parsePaths, pathsLookup } = await import("../suggest/lookup");
		const { connection, run } = connect("stage-server-1");
		await expect(connection.exec("history")).rejects.toMatchObject({ code: "error" });
		await run.ready;
		const history = historyLookup();
		expect(parseHistory((await connection.exec(history.id, { stdin: history.stdin })).stdout)).toContain("git status");
		const lookup = pathsLookup({ home: false, dir: "/" }, "e")!;
		const paths = await connection.exec(lookup.id, { stdin: lookup.stdin });
		expect(parsePaths(paths.stdout).names).toContain("etc/");
		await expect(connection.exec("rm -rf /" as "history")).rejects.toMatchObject({ code: "error" });
		connection.close();
		await expect(connection.exec(history.id, { stdin: history.stdin })).rejects.toMatchObject({ code: "closed" });
	});
});
