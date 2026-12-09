/**
 * For tests only (nothing of the app imports this): Vault as far as the keychain uses it, in memory. The Go tests and
 * the end-to-end suite have their own stand-in (internal/devauth); this one lets the unit tests run the keychain's
 * real requests without a network.
 */
import type { KeychainIndex } from "./model";
import type { KeychainSettings } from "./vault";
import { settle } from "../lib/settle";

export const FAKE_SETTINGS: KeychainSettings = { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "example-role", mount: "secret", prefix: "shellsetu" };
/** The entity IDs of the two people the fake knows, who log in with "ada-jwt" and "grace-jwt". */
export const ADA = "11111111-2222-3333-4444-555555555555";
export const GRACE = "99999999-8888-7777-6666-555555555555";

export interface Sent {
	method: string;
	path: string;
	token: string;
	body: unknown;
}

/**
 * Vault as far as the keychain uses it, in memory: the JWT login, sys/capabilities-self, a KV version 2 mount with
 * check-and-set, and revoke-self, under the policy that gives each entity its own folder. It counts the tokens alive.
 */
export class FakeVault {
	readonly sent: Sent[] = [];
	/** The `credentials` mode of every request: the page never sends cookies to Vault. */
	readonly credentials = new Set<string>();
	readonly live = new Map<string, string>();
	readonly secrets = new Map<string, { version: number; data: unknown }>();
	/** jwt → entity ID; a jwt that is not here is refused. */
	readonly people = new Map<string, string>([
		["ada-jwt", ADA],
		["grace-jwt", GRACE],
	]);
	policy = true;
	offline = false;
	logins = 0;
	revoked = 0;
	/** Called before each request is answered: a test changes the Vault in the middle of an operation with it. */
	before: (sent: Sent) => void = () => undefined;
	/** Requests answered with this status instead, by method and a part of the path. */
	readonly failing: { method: string; part: string; status: number }[] = [];

	readonly fetcher: typeof fetch = (input, init) => settle(() => {
		if (this.offline) throw new TypeError("Failed to fetch");
		const url = new URL(addressOf(input));
		const headers = (init?.headers ?? {}) as Record<string, string>;
		const sent: Sent = { method: init?.method ?? "GET", path: url.pathname.replace(/^\/v1\//, "") + url.search, token: headers["X-Vault-Token"] ?? "", body: typeof init?.body === "string" && init.body ? JSON.parse(init.body) : undefined };
		this.sent.push(sent);
		this.credentials.add(init?.credentials ?? "");
		this.before(sent);
		const forced = this.failing.find(rule => rule.method === sent.method && sent.path.includes(rule.part));
		if (forced) return this.answer(forced.status, { errors: ["forced failure"] });
		return this.route(sent);
	});

	private answer(status: number, body?: unknown): Response {
		return new Response(body === undefined ? null : JSON.stringify(body), { status });
	}

	private route(sent: Sent): Response {
		const path = sent.path.split("?")[0];
		if (path === "auth/jwt/login") return this.login(sent.body as { role: string; jwt: string });
		const entity = this.live.get(sent.token);
		if (!entity) return this.answer(403, { errors: ["permission denied"] });
		if (path === "auth/token/revoke-self") {
			this.live.delete(sent.token);
			this.revoked++;
			return this.answer(204);
		}
		if (path === "sys/capabilities-self") return this.capabilities(entity, (sent.body as { paths: string[] }).paths);
		const [, area, rest] = /^secret\/(data|metadata)\/(.*)$/.exec(path) ?? [];
		if (!area || !this.policy || !rest.startsWith(`shellsetu/${entity}/`)) return this.answer(403, { errors: ["permission denied"] });
		return area === "data" ? this.data(sent, rest) : this.metadata(sent, rest);
	}

	private login(body: { role: string; jwt: string }): Response {
		const entity = this.people.get(body.jwt);
		if (body.role !== "example-role" || entity === undefined) return this.answer(400, { errors: ["error validating token\nmore"] });
		const token = `hvs.token-${++this.logins}`;
		this.live.set(token, entity);
		return this.answer(200, { auth: { client_token: token, entity_id: entity, lease_duration: 900 } });
	}

	private capabilities(entity: string, paths: string[]): Response {
		const data: Record<string, string[]> = {};
		for (const path of paths) {
			const own = this.policy && entity !== "" && path.includes(`/shellsetu/${entity}/`);
			if (own && path.startsWith("secret/data/")) data[path] = ["create", "delete", "read", "update"];
			else if (own && path.startsWith("secret/metadata/")) data[path] = ["delete", "list", "read"];
			else data[path] = ["deny"];
		}
		return this.answer(200, { data });
	}

	private data(sent: Sent, rest: string): Response {
		const have = this.secrets.get(rest);
		if (sent.method === "GET") return have ? this.answer(200, { data: { data: have.data, metadata: { version: have.version } } }) : this.answer(404, { errors: [] });
		const body = sent.body as { options?: { cas?: number }; data: unknown };
		const current = have?.version ?? 0;
		if (body.options?.cas !== undefined && body.options.cas !== current) return this.answer(400, { errors: ["check-and-set parameter did not match the current version"] });
		this.secrets.set(rest, { version: current + 1, data: body.data });
		return this.answer(200, { data: { version: current + 1 } });
	}

	private metadata(sent: Sent, rest: string): Response {
		if (sent.method === "DELETE") {
			this.secrets.delete(rest);
			return this.answer(204);
		}
		const folder = rest.endsWith("/") ? rest : `${rest}/`;
		const keys = [...this.secrets.keys()].filter(path => path.startsWith(folder)).map(path => path.slice(folder.length));
		return keys.length ? this.answer(200, { data: { keys } }) : this.answer(404, { errors: [] });
	}

	/** What is stored in a person's folder, by the path below it. */
	folder(entity: string = ADA): Record<string, unknown> {
		const prefix = `shellsetu/${entity}/`;
		return Object.fromEntries([...this.secrets].filter(([path]) => path.startsWith(prefix)).map(([path, secret]) => [path.slice(prefix.length), secret.data]));
	}

	index(entity: string = ADA): KeychainIndex {
		return this.folder(entity).index as KeychainIndex;
	}
}

/** The address a request goes to, whichever way fetch was given it. */
function addressOf(input: RequestInfo | URL): string {
	if (typeof input === "string") return input;
	return input instanceof URL ? input.href : input.url;
}
