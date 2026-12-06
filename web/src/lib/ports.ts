/**
 * The port a person chose for a listed server, as an SSH client lets them (shellsetu ssh name:port, -p): the relay is
 * asked to open the server on it instead of the port it is listed on (the ticket's "port", or ?port= without sign-in).
 * Whether the person may open the server is decided exactly as without it; the relay carries only SSH on any port,
 * and counts such requests toward the limit of a person's own connections.
 *
 * Remembered per server in localStorage, so that the next tab on that server, a tab restored after a reload and a
 * saved connection open it on the same port, until the person goes back to the default. Only server IDs and port
 * numbers are stored. With sign-in each person has a list of their own (as lib/connections.ts), without one there is
 * one list. Whatever storage holds is validated on the way in. Where the person has a Vault keychain, the choices are
 * kept there with the saved connections (personal/connectionsSync.ts), and this browser holds only what has not
 * reached it yet.
 */
import type { Target } from "../api";
import { authStore } from "../auth/signIn";
import { DEFAULT_PORT, isPersonal, parsePort } from "./address";
import { ownerOf } from "./connections";
import { createStore } from "./store";

const KEY = "shellsetu.ports.v1";
/** Servers remembered per person; past that, the ones chosen longest ago are forgotten. */
export const MAX_PORTS = 200;
const MAX_ID = 255;

type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/** One remembered choice: the server's ID (api.ts targetId), its port and when it was chosen (epoch ms; 0: unknown). */
export interface ChosenPort {
	id: string;
	port: number;
	at: number;
}

type Chosen = ChosenPort;

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

/** A TCP port: a whole number from 1 to 65535. */
export function isPort(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65535;
}

/**
 * The port field as typed: a port, null when it is left empty (the server's own port), undefined when it is not a
 * port.
 */
export function portField(typed: string): number | null | undefined {
	if (typed.trim() === "") return null;
	return parsePort(typed) ?? undefined;
}

/** Stored JSON → the valid choices, the newest first, at most MAX_PORTS, one per server. */
export function sanitizePorts(raw: unknown): Chosen[] {
	if (!Array.isArray(raw)) return [];
	const seen = new Set<string>();
	const kept: Chosen[] = [];
	for (const entry of raw.slice(0, MAX_PORTS * 2)) {
		const { id, port, at } = (entry ?? {}) as Record<string, unknown>;
		if (typeof id !== "string" || !id || id.length > MAX_ID || !isPort(port) || seen.has(id)) continue;
		seen.add(id);
		kept.push({ id, port, at: typeof at === "number" && Number.isFinite(at) && at >= 0 ? at : 0 });
		if (kept.length >= MAX_PORTS) break;
	}
	return kept;
}

function storageKey(owner: string): string {
	return owner ? `${KEY}:${owner}` : KEY;
}

/** This browser's choices for `owner`. */
export function loadPorts(owner: string, storage: StorageLike | null = safeStorage()): Chosen[] {
	return load(owner, storage);
}

/** Replaces this browser's choices for `owner`. */
export function storePorts(owner: string, chosen: readonly Chosen[], storage: StorageLike | null = safeStorage()): void {
	save(owner, chosen, storage);
}

function load(owner: string, storage: StorageLike | null): Chosen[] {
	try {
		return sanitizePorts(JSON.parse(storage?.getItem(storageKey(owner)) ?? "null"));
	} catch {
		return [];
	}
}

function save(owner: string, chosen: readonly Chosen[], storage: StorageLike | null): void {
	try {
		if (chosen.length === 0) storage?.removeItem(storageKey(owner));
		else storage?.setItem(storageKey(owner), JSON.stringify(chosen));
	} catch {
		// Blocked or full storage: the port is simply not remembered.
	}
}

/** Bumped whenever a remembered port changes, so what shows them can follow. */
export const portsTick = createStore(0);

/**
 * Where the choices are kept besides this browser (personal/connectionsSync.ts says here, as for saved connections).
 * Without it, or while it is not in use, this browser's choices are the choices.
 */
export interface SyncedPorts {
	/** The person's choices: what is kept elsewhere, with this browser's `local` ones that have not reached it yet. */
	view(owner: string, local: ChosenPort[]): ChosenPort[];
	/** The server `id` went back to its own port at `at`: forgotten there too. */
	forgot(owner: string, id: string, at: number): void;
	/** Something changed in this browser's copy: take it there. */
	changed(owner: string): void;
}

let synced: SyncedPorts | null = null;

export function setSyncedPorts(place: SyncedPorts | null): void {
	synced = place;
}

/** The choices of `owner` as the page uses them. */
function choices(owner: string, storage: StorageLike | null): Chosen[] {
	const local = load(owner, storage);
	return synced ? synced.view(owner, local) : local;
}

function idOf(target: Pick<Target, "id" | "name">): string {
	return target.id ?? target.name;
}

/** The port the server is listed on. */
export function listedPort(target: Pick<Target, "port">): number {
	return target.port ?? DEFAULT_PORT;
}

/** The port remembered for a listed server; null when none was chosen (or for a connection of the person's own). */
export function chosenPortFor(target: Pick<Target, "id" | "name" | "port">, storage: StorageLike | null = safeStorage()): number | null {
	const owner = ownerOf(authStore.get());
	if (owner === null || isPersonal(target)) return null;
	const port = choices(owner, storage).find(entry => entry.id === idOf(target))?.port ?? null;
	return port === listedPort(target) ? null : port;
}

/**
 * Remembers `port` for a listed server, or forgets its port (null, or the port it is listed on: its default), only
 * when that changes what is remembered. It returns the port remembered, null when none is.
 */
export function choosePort(target: Pick<Target, "id" | "name" | "port">, port: number | null, storage: StorageLike | null = safeStorage()): number | null {
	const owner = ownerOf(authStore.get());
	const kept = port !== null && isPort(port) && port !== listedPort(target) && !isPersonal(target) ? port : null;
	if (owner === null) return kept;
	// Nothing changes, so nothing is written or forgotten anywhere: in particular, a field left empty for a server with
	// no port remembered here does not forget a port chosen for it on another device that this page has not read yet.
	if (kept === chosenPortFor(target, storage)) return kept;
	const at = Date.now();
	const others = load(owner, storage).filter(entry => entry.id !== idOf(target));
	save(owner, kept === null ? others : [{ id: idOf(target), port: kept, at }, ...others].slice(0, MAX_PORTS), storage);
	if (kept === null) synced?.forgot(owner, idOf(target), at);
	synced?.changed(owner);
	portsTick.set(n => n + 1);
	return kept;
}

/**
 * The target on the port the person chose for it: dialled, shown and its host key kept on that port, and
 * `chosenPort` says what to ask the relay for. Itself when nothing (or its own port) was chosen, and for a connection
 * of the person's own, whose port is part of its address.
 */
export function onChosenPort(target: Target, port: number | null | undefined): Target {
	const plain: Target = { ...target };
	delete plain.chosenPort;
	if (port === null || port === undefined || !isPort(port) || port === listedPort(plain) || isPersonal(plain)) return plain;
	return { ...plain, port: port === DEFAULT_PORT ? undefined : port, chosenPort: port };
}

/** The target on the port remembered for it (onChosenPort). */
export function withChosenPort(target: Target): Target {
	return onChosenPort(target, chosenPortFor(target));
}

/** A server's name as a tab and the status bar show it: with ":port" when the person chose a port for it. */
export function nameOnPort(name: string, port: number | null | undefined): string {
	return isPort(port) ? `${name}:${port}` : name;
}

/** Whether the person has a port remembered for any server (Settings, "Clear saved connections"). */
export function hasChosenPorts(storage: StorageLike | null = safeStorage()): boolean {
	const owner = ownerOf(authStore.get());
	return owner !== null && choices(owner, storage).length > 0;
}

/** Forgets every port the person chose (Settings, "Clear saved connections", which forgets them where they are kept). */
export function forgetPorts(storage: StorageLike | null = safeStorage()): void {
	const owner = ownerOf(authStore.get());
	if (owner === null) return;
	save(owner, [], storage);
	portsTick.set(n => n + 1);
}
