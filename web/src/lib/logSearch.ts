/**
 * The "Show logs" link of a session tab: LOG_SEARCH_URL, a URL template the server checked and tells the page in
 * /api/v1/config (docs/LOGS.md), filled for one session. Only the fixed placeholders are filled, each value
 * URL-encoded, and the page checks the template again before it makes a link of it.
 */
import { createStore } from "./store";

/** The placeholders a template may hold; anything else in braces makes the template unusable. */
export const LOG_SEARCH_PLACEHOLDERS: ReadonlySet<string> = new Set(["serial", "host", "user", "session", "start", "end"]);

/** The server's template; empty when there is none (no link is shown). */
export const logSearchStore = createStore("");

/** What a session tab knows to fill in. Times are epoch milliseconds, written as RFC 3339 in UTC. */
export interface LogSearchValues {
	serial?: string | null;
	host?: string;
	user?: string;
	session?: string;
	start?: number | null;
	end?: number;
}

const PLACEHOLDER = /\{([^{}]*)\}/g;
const LOCAL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1"]);

function parsed(text: string): URL | null {
	try {
		return new URL(text);
	} catch {
		return null;
	}
}

function allowedURL(url: URL | null): boolean {
	if (!url || url.username || url.password) return false;
	return url.protocol === "https:" || (url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname));
}

/** Whether a template is one the page will make a link of: the server's rules, checked again. */
export function usableTemplate(template: string): boolean {
	if (!template) return false;
	const names = Array.from(template.matchAll(PLACEHOLDER), match => match[1]);
	if (!names.every(name => LOG_SEARCH_PLACEHOLDERS.has(name))) return false;
	const filled = template.replace(PLACEHOLDER, "x");
	if (/[{}\s]/.test(filled)) return false;
	const url = parsed(filled);
	// Filled with something else, the link must still go to the same place: no placeholder in the scheme or host.
	const other = parsed(template.replace(PLACEHOLDER, "y"));
	return allowedURL(url) && other?.protocol === url?.protocol && other?.host === url?.host;
}

function timeText(epoch: number | null | undefined): string {
	return typeof epoch === "number" && Number.isFinite(epoch) ? new Date(epoch).toISOString() : "";
}

/** encodeURIComponent, and also ! ' ( ) *, which it leaves as they are and which Kibana's rison reads as syntax. */
function encodeValue(value: string): string {
	return encodeURIComponent(value).replace(/[!'()*]/g, character => `%${(character.codePointAt(0) ?? 0).toString(16).toUpperCase()}`);
}

/** The template filled for one session, or null when there is no usable template. Unknown values are empty. */
export function logSearchURL(template: string, values: LogSearchValues): string | null {
	if (!usableTemplate(template)) return null;
	const text: Record<string, string> = {
		serial: values.serial ?? "",
		host: values.host ?? "",
		user: values.user ?? "",
		session: values.session ?? "",
		start: timeText(values.start),
		end: timeText(values.end),
	};
	return template.replace(PLACEHOLDER, (_whole, name: string) => encodeValue(text[name] ?? ""));
}
