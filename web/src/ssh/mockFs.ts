/** Development and tests only: the in-memory file tree behind the mock's shell and SFTP. */
import { baseName, normalizePath, parentPath } from "../lib/paths";
import type { FileEntry } from "./api";
import { fail } from "./mockWire";

const encoder = new TextEncoder();

export interface MockNode {
	kind: "file" | "directory" | "symlink";
	mode: number;
	modified: number;
	uid: number;
	gid: number;
	children?: Map<string, MockNode>;
	/** Real contents (small files). */
	data?: Uint8Array;
	/** Size of a file whose contents are generated on demand (large files). */
	virtualSize?: number;
	target?: string;
}

const HOUR = 3600;
const now = () => Math.floor(Date.now() / 1000);

function dir(children: Record<string, MockNode> = {}, mode = 0o755, age = 30 * 24 * HOUR): MockNode {
	return { kind: "directory", mode, modified: now() - age, uid: 0, gid: 0, children: new Map(Object.entries(children)) };
}
function file(content: string | Uint8Array, mode = 0o644, age = 3 * 24 * HOUR): MockNode {
	return { kind: "file", mode, modified: now() - age, uid: 0, gid: 0, data: typeof content === "string" ? encoder.encode(content) : content };
}
function big(size: number, mode = 0o644, age = 12 * HOUR): MockNode {
	return { kind: "file", mode, modified: now() - age, uid: 0, gid: 0, virtualSize: size };
}
function link(target: string): MockNode {
	return { kind: "symlink", mode: 0o777, modified: now() - 90 * 24 * HOUR, uid: 0, gid: 0, target };
}

const MIB = 1024 * 1024;

const NGINX_CONF = `user www-data;
worker_processes auto;
pid /run/nginx.pid;

events {
	worker_connections 4096;
	multi_accept on;
}

http {
	sendfile on;
	tcp_nopush on;
	keepalive_timeout 65;
	server_tokens off;

	include /etc/nginx/mime.types;
	default_type application/octet-stream;

	access_log /var/log/nginx/access.log;
	error_log /var/log/nginx/error.log warn;

	gzip on;
	gzip_types text/plain text/css application/json application/javascript;

	upstream app {
		server 127.0.0.1:8080 max_fails=3 fail_timeout=10s;
		keepalive 32;
	}

	server {
		listen 443 ssl http2;
		server_name app.example.com;

		location / {
			proxy_pass http://app;
			proxy_set_header Host $host;
			proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
		}
	}
}
`;

const DEPLOY_SH = `#!/usr/bin/env bash
set -euo pipefail

release="\${1:?usage: deploy.sh <release>}"
root=/srv/app

echo "==> fetching $release"
curl -fsSL "https://artifacts.example.com/app/$release.tar.gz" | tar -xz -C "$root/releases"

echo "==> switching current"
ln -sfn "$root/releases/$release" "$root/current"

echo "==> restarting"
systemctl restart app.service
systemctl --no-pager status app.service | head -n 5
`;

const NOTES = `# prod-web maintenance

- [x] rotate TLS certificate (expires 2027-03-01)
- [x] bump nginx worker_connections to 4096
- [ ] move access logs to the log volume
- [ ] retire the legacy bastion once everyone uses certificates

## Useful

    journalctl -u app.service -f
    ss -ltnp | grep 8080
`;

const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 120" width="480" height="240">
	<rect width="240" height="120" rx="14" fill="#10141a"/>
	<path d="M38 44l22 16-22 16" fill="none" stroke="#6ea8fe" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
	<path d="M72 80h34" stroke="#e6e9ee" stroke-width="7" stroke-linecap="round"/>
	<text x="124" y="70" font-family="monospace" font-size="26" fill="#e6e9ee">app</text>
</svg>
`;

function logText(lines: number): string {
	const levels = ["INFO", "INFO", "INFO", "WARN", "INFO", "DEBUG", "ERROR"];
	const paths = ["/api/v1/orders", "/api/v1/session", "/healthz", "/api/v1/users/42", "/static/app.js"];
	const out: string[] = [];
	const start = Date.now() - lines * 1500;
	for (let i = 0; i < lines; i++) {
		const stamp = new Date(start + i * 1500).toISOString();
		const level = levels[(i * 7) % levels.length];
		out.push(`${stamp} ${level.padEnd(5)} request id=${(i * 2654435761) >>> 0} method=GET path=${paths[i % paths.length]} status=${level === "ERROR" ? 502 : 200} duration_ms=${(i * 37) % 480}`);
	}
	return out.join("\n") + "\n";
}

function manyFiles(count: number): Record<string, MockNode> {
	const out: Record<string, MockNode> = {};
	for (let i = 0; i < count; i++) {
		out[`chunk-${String(i).padStart(5, "0")}.cache`] = big(4096 + ((i * 7919) % 900_000), 0o600, (i % 400) * HOUR);
	}
	return out;
}

export function createTree(hostname: string): MockNode {
	return dir({
		root: dir(
			{
				".bashrc": file("# ~/.bashrc\nexport EDITOR=vim\nalias ll='ls -la'\nPS1='\\u@\\h:\\w\\$ '\n", 0o644, 200 * 24 * HOUR),
				".profile": file("# ~/.profile\n[ -f ~/.bashrc ] && . ~/.bashrc\n", 0o644, 200 * 24 * HOUR),
				".ssh": dir({ authorized_keys: file("", 0o600), known_hosts: file("", 0o644) }, 0o700),
				"deploy.sh": file(DEPLOY_SH, 0o755, 26 * HOUR),
				"notes.md": file(NOTES, 0o644, 2 * HOUR),
				"config.yaml": file("server:\n  listen: 0.0.0.0:8080\n  read_timeout: 15s\ndatabase:\n  url: postgres://app@db-1:5432/app\n  pool: 20\nlog:\n  level: info\n", 0o640, 5 * 24 * HOUR),
				"logo.svg": file(LOGO_SVG, 0o644, 40 * 24 * HOUR),
				"app.log": file(logText(14_000), 0o640, 60),
				"backup-2026-11-26.tar.gz": big(268 * MIB, 0o600, 20 * HOUR),
				"db-dump.sql.gz": big(1340 * MIB, 0o600, 4 * HOUR),
				"core.4121": big(38 * MIB, 0o600, 9 * 24 * HOUR),
				releases: dir({ "2026.11.3": dir({ app: big(24 * MIB, 0o755) }), "2026.11.4": dir({ app: big(24 * MIB, 0o755) }) }),
				current: link("/root/releases/2026.11.4"),
				tmp: dir({}, 0o755, HOUR),
			},
			0o700,
			HOUR,
		),
		etc: dir({
			hostname: file(hostname + "\n"),
			hosts: file(`127.0.0.1 localhost\n10.20.0.11 ${hostname}\n10.20.0.21 db-1\n`),
			"os-release": file('PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n'),
			nginx: dir({ "nginx.conf": file(NGINX_CONF), "mime.types": file("types {\n\ttext/html html;\n\ttext/css css;\n}\n") }),
			ssh: dir({ sshd_config: file("PermitRootLogin prohibit-password\nPasswordAuthentication no\nTrustedUserCAKeys /etc/ssh/trusted-user-ca-keys.pem\n", 0o600) }),
		}),
		var: dir({
			log: dir({
				syslog: big(41 * MIB, 0o640, 30),
				"auth.log": file(logText(400), 0o640, 120),
				nginx: dir({ "access.log": big(96 * MIB, 0o640, 10), "error.log": file(logText(60), 0o640, 900) }),
			}),
			cache: dir({ big: dir(manyFiles(6000)) }),
			www: dir({ html: dir({ "index.html": file("<!doctype html>\n<title>It works</title>\n<h1>It works</h1>\n") }) }),
		}),
		srv: dir({ app: dir({ current: link("/root/releases/2026.11.4") }) }),
		tmp: dir({}, 0o1777, 600),
		home: dir({ deploy: dir({ ".bashrc": file("# deploy\n") }, 0o750) }),
	});
}

export function modeText(node: MockNode): string {
	const bits = "rwxrwxrwx";
	let out = "";
	for (let i = 0; i < 9; i++) out += node.mode & (1 << (8 - i)) ? bits[i] : "-";
	return typeLetter(node) + out;
}

function typeLetter(node: MockNode): string {
	if (node.kind === "directory") return "d";
	return node.kind === "symlink" ? "l" : "-";
}

export function nodeSize(node: MockNode): number {
	if (node.kind === "directory") return 4096;
	if (node.kind === "symlink") return node.target?.length ?? 0;
	return node.virtualSize ?? node.data?.length ?? 0;
}

export class MockFs {
	constructor(readonly root: MockNode) {}

	/** Follows symlinks; null when the path does not exist. */
	lookup(path: string, follow = true, depth = 0): MockNode | null {
		let node = this.root;
		const parts = normalizePath(path).split("/").filter(Boolean);
		for (let i = 0; i < parts.length; i++) {
			if (node.kind !== "directory") return null;
			const child = node.children!.get(parts[i]);
			if (!child) return null;
			if (child.kind !== "symlink") {
				node = child;
				continue;
			}
			if (i === parts.length - 1 && !follow) return child;
			const resolved = depth < 8 ? this.lookup(child.target!, true, depth + 1) : null;
			if (!resolved) return null;
			node = resolved;
		}
		return node;
	}

	need(path: string, follow = true): MockNode {
		const node = this.lookup(path, follow);
		if (!node) throw fail("sftp_failed", "file does not exist");
		return node;
	}

	needDirectory(path: string): MockNode {
		const node = this.need(path);
		if (node.kind !== "directory") throw fail("sftp_failed", "not a directory");
		return node;
	}

	entry(path: string, node: MockNode): FileEntry {
		const entry: FileEntry = {
			name: baseName(path),
			path: normalizePath(path),
			kind: node.kind,
			size: nodeSize(node),
			mode: node.mode,
			modeText: modeText(node),
			modified: node.modified,
			uid: node.uid,
			gid: node.gid,
		};
		if (node.kind === "symlink") {
			entry.linkTarget = node.target;
			entry.linkIsDirectory = this.lookup(node.target!)?.kind === "directory";
		}
		return entry;
	}

	list(path: string): FileEntry[] {
		const directory = this.needDirectory(path);
		return [...directory.children!].map(([name, node]) => this.entry(`${normalizePath(path)}/${name}`, node));
	}

	private parentOf(path: string): { parent: MockNode; name: string } {
		const normal = normalizePath(path);
		if (normal === "/") throw fail("sftp_failed", "permission denied");
		return { parent: this.needDirectory(parentPath(normal)), name: baseName(normal) };
	}

	mkdir(path: string): void {
		const { parent, name } = this.parentOf(path);
		if (parent.children!.has(name)) throw fail("sftp_failed", "file already exists");
		parent.children!.set(name, { kind: "directory", mode: 0o755, modified: now(), uid: 0, gid: 0, children: new Map() });
		parent.modified = now();
	}

	rename(from: string, to: string): void {
		const source = this.parentOf(from);
		const node = source.parent.children!.get(source.name);
		if (!node) throw fail("sftp_failed", "file does not exist");
		const target = this.parentOf(to);
		if (target.parent.children!.has(target.name)) throw fail("sftp_failed", "file already exists");
		source.parent.children!.delete(source.name);
		target.parent.children!.set(target.name, node);
	}

	remove(path: string, recursive = false): void {
		const { parent, name } = this.parentOf(path);
		const node = parent.children!.get(name);
		if (!node) throw fail("sftp_failed", "file does not exist");
		if (node.kind === "directory" && node.children!.size > 0 && !recursive) throw fail("sftp_failed", "directory not empty");
		parent.children!.delete(name);
		parent.modified = now();
	}

	writeFile(path: string, content: { data: Uint8Array } | { virtualSize: number }): void {
		const { parent, name } = this.parentOf(path);
		const existing = parent.children!.get(name);
		if (existing?.kind === "directory") throw fail("sftp_failed", "is a directory");
		parent.children!.set(name, { kind: "file", mode: existing?.mode ?? 0o644, uid: 0, gid: 0, modified: now(), ...content });
		parent.modified = now();
	}

	/** Bytes [offset, offset+length) of a file; generated filler for virtual files. */
	slice(node: MockNode, offset: number, length: number): Uint8Array {
		const size = nodeSize(node);
		const end = Math.min(size, offset + length);
		if (node.data) return node.data.slice(offset, end);
		const out = new Uint8Array(Math.max(0, end - offset));
		for (let i = 0; i < out.length; i += 64) out[i] = (offset + i) & 0xff;
		return out;
	}
}
