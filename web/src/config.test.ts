import { describe, expect, it } from "vitest";
import { assistFrom, keychainConfigFrom, loadServerSettings, readConfig } from "./config";

/** The end-to-end suite's fake cloud on loopback. */
const TEST_ENDPOINT = "http://127.0.0.1:4566";

describe("readConfig", () => {
	it("uses defaults when nothing is set", () => {
		expect(readConfig(undefined, {})).toEqual({ appName: "ShellSetu", apiBase: "" });
	});

	it("prefers runtime values over build-time values", () => {
		const config = readConfig({ VITE_APP_NAME: "Runtime" }, { VITE_APP_NAME: "Build", VITE_API_BASE: "/b" });
		expect(config).toEqual({ appName: "Runtime", apiBase: "/b" });
	});
});

describe("loadServerSettings", () => {
	const answering = (body: unknown, status = 200) => (async () => new Response(JSON.stringify(body), { status })) as typeof fetch;

	it("reads the server's sign-in settings", async () => {
		const on = { signIn: { state: "on", clientId: "page", tokenEndpoint: "https://login.example/token" }, certificates: { vaultAddr: "https://vault.example", jwtMount: "jwt", jwtRole: "r", signPath: "ssh/sign/r" } };
		expect(await loadServerSettings(answering({ success: true, ...on }), "")).toEqual(on);
		expect(await loadServerSettings(answering({ success: true, signIn: { state: "off" } }), "")).toEqual({ signIn: { state: "off" }, certificates: undefined });
	});

	it("asks the API under the configured base", async () => {
		let asked = "";
		const fetcher = (async (url: RequestInfo | URL) => {
			asked = url instanceof Request ? url.url : url.toString();
			return new Response('{"signIn":{"state":"off"}}');
		}) as typeof fetch;
		await loadServerSettings(fetcher, "https://api.example/base");
		expect(asked).toBe("https://api.example/base/api/v1/config");
	});

	it("never guesses that there is no sign-in: an unreadable answer is unavailable", async () => {
		const unavailable = { signIn: { state: "unavailable" } };
		expect(await loadServerSettings(answering({ signIn: { state: "off" } }, 500), "")).toEqual(unavailable);
		expect(await loadServerSettings(answering({ signIn: { state: "maybe" } }), "")).toEqual(unavailable);
		expect(await loadServerSettings(answering({}), "")).toEqual(unavailable);
		expect(await loadServerSettings((() => Promise.reject(new TypeError("offline"))) as typeof fetch, "")).toEqual(unavailable);
		expect(await loadServerSettings((async () => new Response("<html>")) as typeof fetch, "")).toEqual(unavailable);
	});
});

describe("assistFrom", () => {
	it("reads AI suggestions the server offers", () => {
		expect(assistFrom({ state: "on", provider: "Claude (Anthropic)", kinds: ["explain", "command", "fix"], maxInputBytes: 8192 })).toEqual({ provider: "Claude (Anthropic)", kinds: ["explain", "command"], maxInputBytes: 8192 });
	});

	it("is nothing for anything else: no AI suggestions at all", () => {
		for (const raw of [undefined, null, "on", { state: "off" }, { state: "on", provider: "", kinds: ["explain"], maxInputBytes: 1 }, { state: "on", provider: "x", kinds: ["fix"], maxInputBytes: 1 }, { state: "on", provider: "x", kinds: ["explain"], maxInputBytes: 0 }]) {
			expect(assistFrom(raw), JSON.stringify(raw)).toBeUndefined();
		}
	});

	it("comes with the server's settings, and is absent where the server says nothing", async () => {
		const answering = (body: unknown) => (async () => new Response(JSON.stringify(body))) as typeof fetch;
		const assist = { state: "on", provider: "Ollama", kinds: ["command"], maxInputBytes: 100 };
		expect((await loadServerSettings(answering({ signIn: { state: "off" }, assist }), "")).assist).toEqual({ provider: "Ollama", kinds: ["command"], maxInputBytes: 100 });
		expect("assist" in (await loadServerSettings(answering({ signIn: { state: "off" } }), "")) && (await loadServerSettings(answering({ signIn: { state: "off" } }), "")).assist).toBeFalsy();
	});
});

describe("keychainConfigFrom", () => {
	it("takes the four drivers and an auto-lock of 1 to 480 minutes", () => {
		for (const driver of ["auto", "vault", "local", "off"]) expect(keychainConfigFrom({ driver, autoLockMinutes: 30 })).toEqual({ driver, autoLockMinutes: 30 });
		expect(keychainConfigFrom(undefined)).toEqual({ driver: "auto", autoLockMinutes: 15 });
	});

	it("fails closed on a driver it does not know, and keeps the default for an auto-lock out of range", () => {
		for (const driver of ["AWS", "Vault", 1, null]) expect(keychainConfigFrom({ driver, autoLockMinutes: 15 }).driver).toBe("off");
		// Settings that are there but malformed are no default: off, never auto.
		for (const raw of [null, "local", 1, true, "aws"]) expect(keychainConfigFrom(raw)).toEqual({ driver: "off", autoLockMinutes: 15 });
		for (const autoLockMinutes of [0, 481, 1.5, "10", -1]) expect(keychainConfigFrom({ driver: "local", autoLockMinutes }).autoLockMinutes).toBe(15);
	});

	it("takes aws only with settings that pass the server's checks, and is off otherwise", () => {
		const aws = { region: "eu-central-1", roleArn: "arn:aws:iam::123456789012:role/kc", secretPrefix: "shellsetu/kc/" };
		expect(keychainConfigFrom({ driver: "aws", autoLockMinutes: 15, aws })).toEqual({ driver: "aws", autoLockMinutes: 15, aws });
		expect(keychainConfigFrom({ driver: "aws", autoLockMinutes: 15, aws: { ...aws, kmsKeyId: "alias/kc", extra: 1 } }).aws).toEqual({ ...aws, kmsKeyId: "alias/kc" });
		const broken: unknown[] = [undefined, { ...aws, region: "evil.example/x" }, { ...aws, region: "cn-north-1" }, { ...aws, roleArn: "arn:aws:iam::1:role/kc" }, { ...aws, secretPrefix: "kc/*" }, { ...aws, secretPrefix: "" }, { ...aws, kmsKeyId: "a key" }];
		expect(keychainConfigFrom({ driver: "aws", autoLockMinutes: 15, aws: { ...aws, testEndpoint: TEST_ENDPOINT } }).aws).toEqual({ ...aws, testEndpoint: TEST_ENDPOINT });
		broken.push({ ...aws, testEndpoint: "https://attacker.example" }, { ...aws, testEndpoint: "http://localhost:4566" });
		for (const settings of broken) expect(keychainConfigFrom({ driver: "aws", autoLockMinutes: 15, aws: settings })).toEqual({ driver: "off", autoLockMinutes: 15 });
		// AWS settings beside another driver are not carried.
		expect(keychainConfigFrom({ driver: "local", autoLockMinutes: 15, aws })).toEqual({ driver: "local", autoLockMinutes: 15 });
	});

	it("takes gcp only with settings that pass the server's checks, and is off otherwise", () => {
		const gcp = { project: "shellsetu-prod", quotaProject: "123456789012", pool: "shellsetu-people", provider: "entra", secretPrefix: "shellsetu-kc-", subjectClaim: "oid" };
		expect(keychainConfigFrom({ driver: "gcp", autoLockMinutes: 15, gcp })).toEqual({ driver: "gcp", autoLockMinutes: 15, gcp });
		expect(keychainConfigFrom({ driver: "gcp", autoLockMinutes: 15, gcp: { ...gcp, location: "europe-west3", quotaProject: "billing-project", extra: 1 } }).gcp).toEqual({ ...gcp, location: "europe-west3", quotaProject: "billing-project" });
		expect(keychainConfigFrom({ driver: "gcp", autoLockMinutes: 15, gcp: { ...gcp, testEndpoint: TEST_ENDPOINT } }).gcp).toEqual({ ...gcp, testEndpoint: TEST_ENDPOINT });
		const broken: unknown[] = [undefined, null, "gcp", { ...gcp, project: "Evil.example/x" }, { ...gcp, project: "abc" }, { ...gcp, quotaProject: "" }, { ...gcp, pool: "gcp-reserved" }, { ...gcp, provider: "gcp-x" }, { ...gcp, pool: "p" }];
		broken.push({ ...gcp, location: "europe-west3/x" }, { ...gcp, location: "global" }, { ...gcp, secretPrefix: "kc/" }, { ...gcp, secretPrefix: "1kc" }, { ...gcp, subjectClaim: "a.b" }, { ...gcp, subjectClaim: "" });
		broken.push({ ...gcp, testEndpoint: "https://attacker.example" }, { ...gcp, testEndpoint: "http://localhost:4566" });
		for (const settings of broken) expect(keychainConfigFrom({ driver: "gcp", autoLockMinutes: 15, gcp: settings })).toEqual({ driver: "off", autoLockMinutes: 15 });
		// GCP settings beside another driver are not carried, and auto never becomes gcp.
		expect(keychainConfigFrom({ driver: "local", autoLockMinutes: 15, gcp })).toEqual({ driver: "local", autoLockMinutes: 15 });
		expect(keychainConfigFrom({ driver: "auto", autoLockMinutes: 15, gcp })).toEqual({ driver: "auto", autoLockMinutes: 15 });
	});

	it("is read from the server's answer", async () => {
		const body = { success: true, signIn: { state: "off" }, keychain: { driver: "local", autoLockMinutes: 5 } };
		const settings = await loadServerSettings((async () => new Response(JSON.stringify(body))) as typeof fetch, "");
		expect(settings.keychain).toEqual({ driver: "local", autoLockMinutes: 5 });
	});
});
