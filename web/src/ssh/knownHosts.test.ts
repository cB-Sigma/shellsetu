import { beforeEach, describe, expect, it } from "vitest";
import type { HostKeyInfo } from "./api";
import { knownHostsKey } from "../lib/address";
import { KnownHosts } from "./knownHosts";

function memoryStorage() {
	const data = new Map<string, string>();
	return { getItem: (key: string) => data.get(key) ?? null, setItem: (key: string, value: string) => void data.set(key, value), data };
}

const key = (fingerprint: string, extra: Partial<HostKeyInfo> = {}): HostKeyInfo => ({
	type: "ssh-ed25519",
	fingerprint,
	isCertificate: false,
	publicKey: `ssh-ed25519 ${fingerprint}`,
	...extra,
});

describe("KnownHosts", () => {
	let storage: ReturnType<typeof memoryStorage>;
	let hosts: KnownHosts;
	beforeEach(() => {
		storage = memoryStorage();
		hosts = new KnownHosts(storage);
	});

	it("keeps a server on another port apart, and what was trusted on port 22 before ports existed", () => {
		// An entry written before ports existed: under the bare name.
		storage.setItem("shellsetu.knownHosts.v1", JSON.stringify({ "web-1": { type: "ssh-ed25519", fingerprint: "SHA256:aaa", publicKey: "k", addedAt: 1 } }));
		const plain = knownHostsKey({ name: "web-1" }).key;
		const alt = knownHostsKey({ name: "web-1", port: 2222 }).key;
		expect(hosts.check(plain, key("SHA256:aaa"))).toEqual({ status: "trusted" });
		expect(hosts.check(alt, key("SHA256:aaa"))).toEqual({ status: "new" });
		hosts.trust(alt, key("SHA256:bbb"), 2);
		expect(hosts.check(alt, key("SHA256:bbb"))).toEqual({ status: "trusted" });
		expect(hosts.check(plain, key("SHA256:bbb")).status).toBe("changed");
		expect(Object.keys(JSON.parse(storage.data.get("shellsetu.knownHosts.v1")!) as object)).toEqual(["web-1", "[web-1]:2222"]);
	});

	it("reads a connection of one's own where it was kept before ports, without a question, and moves it to its ID", () => {
		hosts.trust("lab", key("SHA256:aaa"), 1);
		const { key: id, legacy } = knownHostsKey({ name: "lab", id: "addr:192.0.2.10" });
		expect(hosts.check(id, key("SHA256:aaa"), legacy)).toEqual({ status: "trusted" });
		expect(hosts.get("addr:192.0.2.10")?.fingerprint).toBe("SHA256:aaa");
		expect(hosts.get("lab")).toBeUndefined();
		expect(hosts.check(id, key("SHA256:bbb"), legacy).status).toBe("changed");
		// On another port nothing from before is read.
		expect(hosts.check(knownHostsKey({ name: "lab", id: "addr:192.0.2.10:2222", port: 2222 }).key, key("SHA256:aaa"))).toEqual({ status: "new" });
	});

	it("takes another server's key under a connection's old name for nothing, and keeps a listed server's entry", () => {
		hosts.trust("web-1", key("SHA256:listed"), 1);
		const { key: id, legacy } = knownHostsKey({ name: "web-1", id: "addr:192.0.2.10" });
		expect(hosts.check(id, key("SHA256:other"), legacy)).toEqual({ status: "new" });
		expect(hosts.check(id, key("SHA256:listed"), legacy, true)).toEqual({ status: "trusted" });
		expect(hosts.get("web-1")?.fingerprint).toBe("SHA256:listed");
	});

	it("reads a listed server whose name is now written escaped under its old name", () => {
		hosts.trust("a:b", key("SHA256:aaa"), 1);
		const names = knownHostsKey({ name: "a:b" });
		expect(hosts.check(names.key, key("SHA256:aaa"), names.legacy)).toEqual({ status: "trusted" });
		expect(hosts.get("a%3Ab")?.fingerprint).toBe("SHA256:aaa");
		hosts.trust("c:d", key("SHA256:aaa"), 1);
		const other = knownHostsKey({ name: "c:d" });
		expect(hosts.check(other.key, key("SHA256:bbb"), other.legacy).status).toBe("changed");
	});

	it("asks about a host it has not seen", () => {
		expect(hosts.check("web-1", key("SHA256:aaa"))).toEqual({ status: "new" });
	});

	it("trusts a remembered key, per host name, across instances", () => {
		hosts.trust("web-1", key("SHA256:aaa"), 1000);
		expect(hosts.check("web-1", key("SHA256:aaa"))).toEqual({ status: "trusted" });
		expect(hosts.check("web-2", key("SHA256:aaa"))).toEqual({ status: "new" });
		expect(new KnownHosts(storage).check("web-1", key("SHA256:aaa"))).toEqual({ status: "trusted" });
	});

	it("reports a changed key together with what was trusted", () => {
		hosts.trust("web-1", key("SHA256:aaa"), 1000);
		const verdict = hosts.check("web-1", key("SHA256:bbb"));
		expect(verdict.status).toBe("changed");
		expect(verdict.status === "changed" && verdict.known).toMatchObject({ fingerprint: "SHA256:aaa", addedAt: 1000 });
	});

	it("trusts the CA of a host certificate, so a renewed certificate still matches", () => {
		const certificate = (fingerprint: string, ca: string) => key(fingerprint, { type: "ssh-ed25519-cert-v01@openssh.com", isCertificate: true, caFingerprint: ca });
		hosts.trust("edge-1", certificate("SHA256:one", "SHA256:ca"));
		expect(hosts.check("edge-1", certificate("SHA256:two", "SHA256:ca")).status).toBe("trusted");
		expect(hosts.check("edge-1", certificate("SHA256:two", "SHA256:other-ca")).status).toBe("changed");
		// A host that stops presenting its certificate counts as changed.
		expect(hosts.check("edge-1", key("SHA256:one")).status).toBe("changed");
	});

	it("treats a plain host that starts presenting a certificate as changed", () => {
		hosts.trust("web-1", key("SHA256:aaa"));
		expect(hosts.check("web-1", key("SHA256:aaa", { isCertificate: true, caFingerprint: "SHA256:ca" })).status).toBe("changed");
	});

	it("replaces and forgets", () => {
		hosts.trust("web-1", key("SHA256:aaa"));
		hosts.trust("web-1", key("SHA256:bbb"));
		expect(hosts.check("web-1", key("SHA256:bbb")).status).toBe("trusted");
		hosts.forget("web-1");
		expect(hosts.check("web-1", key("SHA256:bbb")).status).toBe("new");
	});

	it("survives broken or missing storage, and odd host names", () => {
		storage.data.set("shellsetu.knownHosts.v1", "{not json");
		expect(hosts.check("web-1", key("SHA256:aaa")).status).toBe("new");
		expect(new KnownHosts(null).check("web-1", key("SHA256:aaa")).status).toBe("new");
		expect(hosts.check("__proto__", key("SHA256:aaa")).status).toBe("new");
		expect(hosts.check("constructor", key("SHA256:aaa")).status).toBe("new");
	});
});
