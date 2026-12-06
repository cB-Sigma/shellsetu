import { bearerToken, expired } from "./auth/signIn";
import { config } from "./config";
import { isPersonal } from "./lib/address";

/** A non-2xx answer of the API: its status, its message, and the code and reason it names the refusal with. */
export class APIError extends Error {
	constructor(
		readonly status: number,
		message: string,
		/** e.g. "sign_in_required", "access_refused", "relay_busy"; "" when the answer has none. */
		readonly code = "",
		/** The access service's own reason for an "access_refused", e.g. "DEVICE_UNKNOWN". */
		readonly reason = "",
		/** For a "listed_target": the ID of the listed server the address belongs to. */
		readonly target = "",
		/** For a limit (AI suggestions' "rate_limited"): seconds until it lifts; 0 when the answer says nothing. */
		readonly retryAfter = 0,
	) {
		super(message);
	}
}

/** The Authorization header for the API: the person's token when this service has a sign-in, nothing otherwise. */
async function authorization(): Promise<Record<string, string>> {
	const bearer = await bearerToken();
	return bearer ? { Authorization: `Bearer ${bearer}` } : {};
}

async function readAnswer<T>(response: Response): Promise<T> {
	const body = await response.json().catch(() => null);
	if (!response.ok) {
		const text = (name: string) => (typeof body?.[name] === "string" ? (body[name] as string) : "");
		// The relay no longer accepts the sign-in: the page shows the person signed out.
		if (response.status === 401) expired();
		const retryAfter = typeof body?.retryAfter === "number" && body.retryAfter > 0 ? body.retryAfter : 0;
		throw new APIError(response.status, text("message") || `${response.status} ${response.statusText}`, text("code"), text("reason"), text("target"), retryAfter);
	}
	return body as T;
}

/** GET a JSON API path (e.g. "/api/v1/targets"); throws an APIError with the API's message on a non-2xx answer. */
export async function getJSON<T>(path: string, signal?: AbortSignal): Promise<T> {
	const response = await fetch(config.apiBase + path, { signal, headers: { Accept: "application/json", ...(await authorization()) } });
	return readAnswer<T>(response);
}

/** POST JSON to an API path; throws an APIError on a non-2xx answer. */
export async function postJSON<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
	const response = await fetch(config.apiBase + path, {
		method: "POST",
		signal,
		cache: "no-store",
		headers: { Accept: "application/json", "Content-Type": "application/json", ...(await authorization()) },
		body: JSON.stringify(body),
	});
	return readAnswer<T>(response);
}

/**
 * A server the relay can reach. `name` is shown and is what the page remembers a server by; `host` is shown; `id` is
 * what the relay is asked for (absent on older answers, where it is the name).
 */
export interface Target {
	name: string;
	host: string;
	id?: string;
	/** The port the relay dials; absent is 22. */
	port?: number;
	/**
	 * The port the person chose for this listed server (lib/ports.ts), which the relay is asked for: the ticket
	 * request's "port", or the WebSocket's ?port= without sign-in. `port` is then that port too. Never from the relay's
	 * list.
	 */
	chosenPort?: number;
}

/** What the relay is asked for to reach a target. */
export function targetId(target: Target): string {
	return target.id ?? target.name;
}

/**
 * The relay's WebSocket URL for a target, on the API's origin (ws for http, wss for https). `port` is the port the
 * person chose (0: none): without sign-in that is how the relay is asked for it; with a ticket it must be the
 * ticket's.
 */
export function relayURL(target: string, base = config.apiBase, page: string = location.href, ticket = "", port = 0): string {
	const url = new URL(`${base.replace(/\/$/, "")}/api/v1/relay`, page);
	url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
	url.searchParams.set("target", target);
	if (ticket) url.searchParams.set("ticket", ticket);
	if (port) url.searchParams.set("port", String(port));
	url.hash = "";
	return url.toString();
}

/**
 * Why the relay would not open a WebSocket for `target`, when it said so. A browser tells a page nothing about a
 * failed WebSocket opening, so the same URL is fetched as a plain GET: the relay answers that without opening a
 * session or dialling the server, with 404 for a server it does not know, 503 when it is at its session limit, and
 * 200 `{"success":true,"available":true}` when it would carry a session now. Null: neither refusal (the relay is
 * unreachable, or fine again).
 */
export async function relayRefusal(target: string, port = 0): Promise<"unknown_target" | "relay_busy" | null> {
	try {
		const url = new URL(relayURL(target, config.apiBase, location.href, "", port));
		url.protocol = url.protocol === "wss:" ? "https:" : "http:";
		const response = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(4000) });
		if (response.status === 404) return "unknown_target";
		if (response.status === 503) return "relay_busy";
	} catch {
		// Unreachable: the plain "can't reach the relay" stands.
	}
	return null;
}

/**
 * Which OpenSSH user certificate a session will log in with, as the relay is told when a ticket is asked for: the
 * certificate's serial number in canonical decimal (no leading zeros) and the fingerprint of its public key ("SHA256:" and 43 base64 characters),
 * the two things the server's own log names at login. It lets the record of a session be matched to that log. It is
 * only ever these two: never the certificate, a key or anything else of the identity (ssh/claim.ts makes it).
 */
export interface CertificateClaim {
	certificateSerial: string;
	certificateFingerprint: string;
}

/**
 * Asks the relay for a ticket for the server or address with that ID, telling it which certificate the session will
 * log in with when there is one. Throws an APIError when it refuses.
 */
async function ticketFor(id: string, certificate: CertificateClaim | null = null, onPort?: (port: number) => void, port = 0): Promise<string> {
	// Named one by one: whatever else the object given may hold does not travel.
	const body: Record<string, string | number> = certificate ? { target: id, certificateSerial: certificate.certificateSerial, certificateFingerprint: certificate.certificateFingerprint } : { target: id };
	if (port) body.port = port;
	const answer = await postJSON<{ ticket?: unknown; port?: unknown }>("/api/v1/relay/tickets", body, AbortSignal.timeout(15_000));
	if (typeof answer?.ticket !== "string" || !answer.ticket) throw new APIError(502, "The relay answered without a ticket.");
	const dialled = answer.port;
	if (typeof dialled === "number" && Number.isInteger(dialled) && dialled >= 1 && dialled <= 65535) onPort?.(dialled);
	return answer.ticket;
}

/**
 * Where there is no sign-in there is no ticket request to refuse an address, and a browser says nothing about a
 * refused WebSocket: the relay is asked first, with the plain GET it answers under the same rules. Throws the
 * refusal as an APIError; an unreachable relay is left for the connection itself to report.
 */
async function probeAddress(id: string, port = 0): Promise<void> {
	const url = new URL(relayURL(id, config.apiBase, location.href, "", port));
	url.protocol = url.protocol === "wss:" ? "https:" : "http:";
	let response: Response;
	try {
		response = await fetch(url, { cache: "no-store", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(8000) });
	} catch {
		return;
	}
	if (!response.ok) await readAnswer(response);
}

/**
 * Asks the relay whether it would carry a personal connection (lib/address.ts) with that ID now, without opening
 * one. Resolves when it would; throws an APIError otherwise: "address_not_allowed", "address_invalid", or
 * "listed_target" with the listed server's ID in `target`. With sign-in the question is a ticket request (the ticket
 * is left to expire); without, the relay's probe.
 */
export async function checkPersonal(id: string): Promise<void> {
	if ((await bearerToken()) === null) return probeAddress(id);
	await ticketFor(id);
}

/** Told when the relay sent a personal connection to the listed server its address belongs to (the listed ID). */
export const relayNotices: { listedInstead(target: Target, listedId: string): void } = { listedInstead: () => undefined };

/**
 * The relay's WebSocket URL for a new session. Without a sign-in that is the target's URL. With one, a browser cannot
 * put the person's token on a WebSocket handshake, and a token must never be in a URL: the page first POSTs to
 * /api/v1/relay/tickets with the token in a header, where the relay checks the sign-in and whether the person may
 * reach the server, and gets a ticket that works once, for half a minute, for this server. The URL carries that.
 * Throws an APIError when the relay refuses (its `code` says why).
 *
 * A personal connection whose address the relay says is one of the person's listed servers is opened as that listed
 * server instead (so the access service decides and records as for any listed server), and relayNotices is told.
 *
 * `onPort` is told the port the relay authorized for the session (with sign-in, the ticket says it): the one dialled,
 * which the page shows and keys the host key by, whatever the host list said.
 *
 * `certificate` says which certificate the session will log in with (null: a password, or a key without one). It
 * goes with the ticket request and nowhere else: never into the URL, and without a sign-in, where there is no ticket
 * request, it is not sent at all.
 *
 * A listed server the person chose a port for (`target.chosenPort`, lib/ports.ts) is asked for on that port: in the
 * ticket request, which binds it, and in the URL.
 */
export async function relayAddress(target: Target, certificate: CertificateClaim | null = null, onPort?: (port: number) => void): Promise<string> {
	const id = targetId(target);
	const port = target.chosenPort ?? 0;
	const signedIn = (await bearerToken()) !== null;
	const open = async (use: string) => (signedIn ? relayURL(use, config.apiBase, location.href, await ticketFor(use, certificate, onPort, port), port) : relayURL(use, config.apiBase, location.href, "", port));
	try {
		// Without sign-in a WebSocket's refusal says nothing: the probe asks first where the relay may refuse for the
		// address (a personal connection) or the port (a chosen one: another listed server's, or never dialled).
		if (!signedIn && (isPersonal(target) || port)) await probeAddress(id, port);
		return await open(id);
	} catch (error) {
		// A chosen port that is another listed server's is not switched to it: the card says which, and the person
		// opens it from the list (ssh/errors.ts, port_listed).
		if (!(error instanceof APIError) || error.code !== "listed_target" || !error.target || !isPersonal(target)) throw error;
		relayNotices.listedInstead(target, error.target);
		return open(error.target);
	}
}
