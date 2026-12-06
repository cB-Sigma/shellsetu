/**
 * IP addresses and ports as a person types them for a connection of their own (personal/): read, checked and written
 * the one way the relay writes them (internal/sshaddr), so the same address and port are the same text everywhere.
 * This is for a good message before anything is sent; the relay decides (internal/http/personal.go), by its own
 * reading of the address. Any port may be given: the relay carries only SSH, whatever port it dials.
 */
import type { Target } from "../api";

/** What the ID of a personal connection starts with; the rest is the address. No listed server's ID starts so. */
export const PERSONAL_PREFIX = "addr:";

export type ParsedAddress = { ok: true; address: string } | { ok: false; problem: string };

const NOT_AN_ADDRESS = "Type an IP address, such as 192.0.2.10 or 2001:db8::10. Host names are not supported here.";

function fail(problem: string): ParsedAddress {
	return { ok: false, problem };
}

/** Four decimal numbers of 0 to 255 without leading zeros, or null. */
function ipv4Bytes(text: string): number[] | null {
	const parts = text.split(".");
	if (parts.length !== 4) return null;
	const bytes: number[] = [];
	for (const part of parts) {
		if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return null;
		bytes.push(Number(part));
	}
	return bytes;
}

/** The 16-bit groups of one side of "::" (or of a whole address); a dotted IPv4 tail counts as two. Null: not groups. */
function ipv6Side(text: string, last: boolean): number[] | null {
	if (text === "") return [];
	const groups: number[] = [];
	const parts = text.split(":");
	for (const [index, part] of parts.entries()) {
		if (last && index === parts.length - 1 && part.includes(".")) {
			const bytes = ipv4Bytes(part);
			if (!bytes) return null;
			groups.push((bytes[0] << 8) | bytes[1], (bytes[2] << 8) | bytes[3]);
		} else if (/^[0-9a-f]{1,4}$/i.test(part)) {
			groups.push(Number.parseInt(part, 16));
		} else {
			return null;
		}
	}
	return groups;
}

/** The eight 16-bit groups of an IPv6 address, or null. */
function ipv6Groups(text: string): number[] | null {
	const halves = text.split("::");
	if (halves.length > 2) return null;
	if (halves.length === 1) {
		const all = ipv6Side(text, true);
		return all?.length === 8 ? all : null;
	}
	const head = ipv6Side(halves[0], false);
	const tail = ipv6Side(halves[1], true);
	if (!head || !tail || head.length + tail.length > 7) return null;
	return [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

/** Where the longest run of two or more zero groups starts, and how long it is (the first of equal runs). */
function longestZeroRun(groups: readonly number[]): { start: number; length: number } {
	let best = { start: -1, length: 0 };
	let start = -1;
	for (let index = 0; index <= groups.length; index++) {
		if (index < groups.length && groups[index] === 0) {
			if (start < 0) start = index;
			continue;
		}
		if (start >= 0 && index - start > best.length && index - start >= 2) best = { start, length: index - start };
		start = -1;
	}
	return best;
}

/** Eight groups as text, the way RFC 5952 and Go's netip write an address. */
function ipv6Text(groups: readonly number[]): string {
	const run = longestZeroRun(groups);
	const hex = (part: readonly number[]) => part.map(group => group.toString(16)).join(":");
	if (run.start < 0) return hex(groups);
	return `${hex(groups.slice(0, run.start))}::${hex(groups.slice(run.start + run.length))}`;
}

/** Why an IPv4 address is never dialled; "" when it may be. */
function ipv4Problem([a, b, c, d]: readonly number[]): string {
	if (a + b + c + d === 0) return "0.0.0.0 is not a server's address.";
	if (a === 127) return "A loopback address (127.x.x.x) is this service itself, not a server.";
	if (a === 169 && b === 254) return "A link-local address (169.254.x.x) cannot be reached from this service.";
	if (a >= 224) return "A multicast or broadcast address is not a server.";
	return "";
}

/** Why an IPv6 address is never dialled; "" when it may be. */
function ipv6Problem(groups: readonly number[]): string {
	const leadingZeros = groups.slice(0, 7).every(group => group === 0);
	if (leadingZeros && groups[7] === 0) return ":: is not a server's address.";
	if (leadingZeros && groups[7] === 1) return "The loopback address (::1) is this service itself, not a server.";
	if ((groups[0] & 0xffc0) === 0xfe80) return "A link-local address (fe80::…) cannot be reached from this service.";
	if ((groups[0] & 0xff00) === 0xff00) return "A multicast address is not a server.";
	return "";
}

/**
 * Reads an address a person typed. An IPv4-mapped IPv6 address is the IPv4 address it stands for; a zone
 * ("fe80::1%eth0"), a port, brackets, a network ("/24") or a name is not an address. The addresses the relay never
 * dials (loopback, link-local, multicast, unspecified) are refused here with the reason.
 */
export function parseAddress(typed: string): ParsedAddress {
	const text = typed.trim();
	if (text === "" || text.length > 45) return fail(NOT_AN_ADDRESS);
	const four = ipv4Bytes(text);
	if (four) {
		const problem = ipv4Problem(four);
		return problem ? fail(problem) : { ok: true, address: four.join(".") };
	}
	if (!text.includes(":")) return fail(NOT_AN_ADDRESS);
	const groups = ipv6Groups(text);
	if (!groups) return fail(text.includes("%") ? "An address with a zone (%…) cannot be used here." : NOT_AN_ADDRESS);
	const mapped = groups.slice(0, 5).every(group => group === 0) && groups[5] === 0xffff;
	if (mapped) return parseAddress([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join("."));
	const problem = ipv6Problem(groups);
	return problem ? fail(problem) : { ok: true, address: ipv6Text(groups) };
}

/** The address in its one written form, or null when it is not one a connection can go to. */
export function canonicalAddress(typed: unknown): string | null {
	if (typeof typed !== "string") return null;
	const parsed = parseAddress(typed);
	return parsed.ok ? parsed.address : null;
}

/** SSH's port: the one dialled when none is given, and the one never written out. */
export const DEFAULT_PORT = 22;

/**
 * A port as a person types it in a form: 1 to 5 decimal digits (spaces around them aside), 1 to 65535. Null for
 * anything else. A leading zero is read as the number it writes ("022" is 22).
 */
export function parsePort(typed: string): number | null {
	const text = typed.trim();
	if (!/^\d{1,5}$/.test(text)) return null;
	const port = Number(text);
	return port >= 1 && port <= 65535 ? port : null;
}

/** A port written the one way the relay reads it: decimal digits without a leading zero, 1 to 65535. */
function strictPort(text: string): number | null {
	return /^[1-9]\d{0,4}$/.test(text) ? parsePort(text) : null;
}

/**
 * An address (or a host name) with its port, as people read it and as the relay writes the ID of a personal
 * connection after "addr:": the address alone on port 22, "address:port" on any other, "[address]:port" for IPv6.
 */
export function endpointText(address: string, port: number = DEFAULT_PORT): string {
	if (port === DEFAULT_PORT) return address;
	return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

/** An address read with its port; `endpoint` is the two in their one written form (endpointText). */
export type ParsedEndpoint = { ok: true; address: string; port: number; endpoint: string } | { ok: false; problem: string };

const NOT_AN_ENDPOINT = "Type an IP address with an optional port, such as 192.0.2.10, 192.0.2.10:2222 or [2001:db8::10]:2222.";

const notAnEndpoint: ParsedEndpoint = { ok: false, problem: NOT_AN_ENDPOINT };

function endpointFrom(address: ParsedAddress, port: number | null): ParsedEndpoint {
	if (!address.ok) return address;
	if (port === null) return notAnEndpoint;
	return { ok: true, address: address.address, port, endpoint: endpointText(address.address, port) };
}

/**
 * Reads an address with an optional port, as the relay reads what follows "addr:" (an unbracketed IPv6 address is
 * always port 22; an IPv6 address with a port takes brackets, and only an IPv6 address does), and also with port 22
 * written out. The address is read by parseAddress, with its refusals.
 */
export function parseEndpoint(typed: string): ParsedEndpoint {
	const text = typed.trim();
	if (text.startsWith("[")) {
		const close = text.indexOf("]:");
		const inner = close < 0 ? "" : text.slice(1, close);
		if (!inner.includes(":")) return notAnEndpoint;
		return endpointFrom(parseAddress(inner), strictPort(text.slice(close + 2)));
	}
	const whole = parseAddress(text);
	if (whole.ok || text.split(":").length !== 2) return endpointFrom(whole, DEFAULT_PORT);
	const [host, port] = text.split(":");
	return endpointFrom(parseAddress(host), strictPort(port));
}

/**
 * The address and port of "New connection", in their one written form. The port field may be left at 22 and the
 * port typed after the address instead (192.0.2.10:2222, [2001:db8::10]:2222); typed in both places, they must agree.
 */
export function typedEndpoint(address: string, port: string): ParsedEndpoint {
	const field = port.trim() === "" ? DEFAULT_PORT : parsePort(port);
	if (field === null) return { ok: false, problem: "A port is a number from 1 to 65535." };
	const parsed = parseEndpoint(address);
	if (!parsed.ok) return parsed;
	if (parsed.port !== DEFAULT_PORT && field !== DEFAULT_PORT && parsed.port !== field) return { ok: false, problem: `The address says port ${parsed.port} and the port field ${field}: keep one.` };
	const chosen = parsed.port === DEFAULT_PORT ? field : parsed.port;
	return { ok: true, address: parsed.address, port: chosen, endpoint: endpointText(parsed.address, chosen) };
}

/** The address and port in their one written form, or null when they are not ones a connection can go to. */
export function canonicalEndpoint(typed: unknown): string | null {
	if (typeof typed !== "string") return null;
	const parsed = parseEndpoint(typed);
	return parsed.ok ? parsed.endpoint : null;
}

/** An endpoint (endpointText) taken apart; one that cannot be read is an address on port 22. */
export function splitEndpoint(endpoint: string): { address: string; port: number } {
	const parsed = parseEndpoint(endpoint);
	return parsed.ok ? { address: parsed.address, port: parsed.port } : { address: endpoint, port: DEFAULT_PORT };
}

/** A server's address as the host list shows it: its host, with its port when that is not 22. */
export function shownAddress(target: Pick<Target, "host" | "port">): string {
	return endpointText(target.host, target.port ?? DEFAULT_PORT);
}

/** A name with "[", "]", ":" and "%" written %5B, %5D, %3A and %25: no escaped name has a colon or a bracket in it. */
function escapedName(name: string): string {
	return name.replace(/[%[\]:]/g, char => `%${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}`);
}

/**
 * What a server's host key is remembered under (ssh/knownHosts.ts), as the command-line client keeps it too
 * (internal/sshaddr): a listed server by its name on port 22, as before ports existed (so what was trusted then
 * still is), and by "[name]:port" on any other, as OpenSSH's known_hosts writes a host on another port; a name's
 * brackets, colons and "%" are escaped so that no name can stand for another name on another port. A connection of
 * the person's own is kept under its "addr:" ID on every port, whatever it is called. `legacy`, when set, is where
 * such a connection's key was kept before ports existed (its name, on port 22): read when nothing is kept under `key`.
 */
export function knownHostsKey(target: Pick<Target, "name" | "port" | "id">): KnownHostsNames {
	const port = target.port ?? DEFAULT_PORT;
	if (isPersonal(target) && target.id) return port === DEFAULT_PORT ? { key: target.id, legacy: { name: target.name, thisServer: false } } : { key: target.id };
	const name = escapedName(target.name);
	if (port !== DEFAULT_PORT) return { key: `[${name}]:${port}` };
	// A name the key writes escaped was kept under itself before.
	return name === target.name ? { key: name } : { key: name, legacy: { name: target.name, thisServer: true } };
}

/** Where a host key is kept, and where it may have been kept before ports existed (ssh/knownHosts.ts, check). */
export interface KnownHostsNames {
	key: string;
	legacy?: {
		name: string;
		/**
		 * What is kept under `name` can only be this server's (a listed server's own name). For a connection of the
		 * person's own it may be a listed server's of that name: trusted when it matches, and otherwise neither
		 * trusted nor taken for a changed key.
		 */
		thisServer: boolean;
	};
}

/** What the relay is asked for to reach an endpoint (endpointText: an address, with its port when not 22). */
export function personalId(endpoint: string): string {
	return PERSONAL_PREFIX + endpoint;
}

/** True for the target of a personal connection. */
export function isPersonal(target: Pick<Target, "id">): boolean {
	return target.id?.startsWith(PERSONAL_PREFIX) === true;
}

/**
 * The server among `targets` whose address (written any way) and port are `endpoint`'s (endpointText), or null. The
 * same address on another port is another server.
 */
export function listedAt<T extends Target>(targets: readonly T[], endpoint: string): T | null {
	return (
		targets.find(target => {
			const address = canonicalAddress(target.host);
			return !isPersonal(target) && address !== null && endpointText(address, target.port ?? DEFAULT_PORT) === endpoint;
		}) ?? null
	);
}
