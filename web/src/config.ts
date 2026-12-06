/**
 * The app's configuration: the one place that reads VITE_* variables.
 *
 * Values come at runtime first: the Go server writes /__import_meta_env__.js at startup from its own VITE_* environment
 * (index.html loads it before the app), so one image serves every environment and changing a value only needs a
 * restart. Build-time values (import.meta.env, from web/.env* files during `vite build`/`vite dev`) are the fallback.
 *
 * Everything here reaches the browser: never put secrets in VITE_* variables.
 */
export function readConfig(runtime: AppEnv | undefined, build: AppEnv) {
	return {
		/** Display name of the app. */
		appName: runtime?.VITE_APP_NAME ?? build.VITE_APP_NAME ?? "ShellSetu",
		/** Where the API is; empty means same origin (the Go server serves /api). */
		apiBase: runtime?.VITE_API_BASE ?? build.VITE_API_BASE ?? "",
	};
}

export const config = readConfig(globalThis.import_meta_env, import.meta.env);

/**
 * How the page gets its certificate after sign-in, from the server's settings: who signs (`issuer`), whether the page
 * asks the relay or Vault directly (`signing`), and where Vault is, for that and for a keychain. With step-ca and no
 * Vault the Vault fields are empty strings.
 */
export interface CertificateSettings {
	/**
	 * "vault" (also when left out), "openbao" (Vault's fork: the same API, so the page treats it as Vault), "step-ca",
	 * or "local" (the relay signs with its own CA key: always through the relay, never from the browser).
	 */
	issuer?: "vault" | "openbao" | "step-ca" | "local";
	/**
	 * "relay": the page asks the relay (POST /api/v1/certificates). "browser" (also when left out): the relay has not
	 * reached Vault, and the page logs in to Vault itself, as before the relay signed. Always "relay" with step-ca and
	 * local.
	 */
	signing?: "relay" | "browser";
	vaultAddr: string;
	jwtMount: string;
	jwtRole: string;
	signPath: string;
	/** Comma-separated principals to ask for; empty leaves them to the Vault role. */
	principals?: string;
	/**
	 * Where a person's keychain would be in the same Vault: a KV version 2 mount and the folder in it that holds one
	 * folder per person. Left out: no keychain. Set, the page still asks Vault whether the signed-in person may use
	 * their folder (keychain/store.ts) before it shows one.
	 */
	keychainMount?: string;
	keychainPrefix?: string;
}

/** The sign-in part of the server's settings. `state` "off" is the trial: no sign-in, import a key. */
export interface SignInConfig {
	state: "off" | "on" | "misconfigured" | "unavailable";
	clientId?: string;
	scopes?: string;
	tokenUse?: string;
	userClaim?: string;
	authorizationEndpoint?: string;
	tokenEndpoint?: string;
	endSessionEndpoint?: string;
	/** The oldest sign-in the relay takes, in seconds (OIDC_MAX_AUTH_AGE); absent: no limit. */
	maxAuthAge?: number;
}

/** Where the page keeps a person's keychain (KEYCHAIN_DRIVER, KEYCHAIN_AUTOLOCK_MIN on the server; docs/KEYCHAIN.md). */
export interface KeychainConfig {
	/**
	 * vault, local, aws, gcp, off: only that. auto: what an older relay may send (this one decides it): Vault wherever
	 * Vault is configured, the browser only where it is not configured at all; never aws or gcp.
	 */
	driver: "auto" | "vault" | "local" | "aws" | "gcp" | "off";
	/** How long an unlocked browser keychain stays open without being used. */
	autoLockMinutes: number;
	/** Where the AWS Secrets Manager keychain is; only with driver "aws" (KEYCHAIN_AWS_* on the server). */
	aws?: AwsKeychainConfig;
	/** Where the GCP Secret Manager keychain is; only with driver "gcp" (KEYCHAIN_GCP_* on the server). */
	gcp?: GcpKeychainConfig;
}

/** The AWS keychain's settings: none of them a credential (the page gets those from STS with the ID token). */
export interface AwsKeychainConfig {
	region: string;
	roleArn: string;
	secretPrefix: string;
	kmsKeyId?: string;
	/**
	 * Only from the end-to-end suite's relay (scripts/e2e/server), never from a production one: its fake AWS on the
	 * loopback interface, http://127.0.0.1:<port>. Used only by a page that is itself on loopback (drivers/aws/endpoints.ts).
	 */
	testEndpoint?: string;
}

/** The GCP keychain's settings: none of them a credential (the page gets its token from Google's STS with the ID token). */
export interface GcpKeychainConfig {
	/** The project that holds the secrets. */
	project: string;
	/** The project the page's calls are billed to (STS options.userProject, x-goog-user-project): an ID or a number. */
	quotaProject: string;
	/** The workforce pool and its OIDC provider the ID token is exchanged through. */
	pool: string;
	provider: string;
	/** A region for regional secrets; left out for global ones. */
	location?: string;
	secretPrefix: string;
	/** The ID token claim that names the person (google.subject in the provider's mapping). */
	subjectClaim: string;
	/** As AwsKeychainConfig.testEndpoint: the end-to-end suite's fake Google, on a loopback page only (drivers/gcp/endpoints.ts). */
	testEndpoint?: string;
}

export const DEFAULT_KEYCHAIN: KeychainConfig = { driver: "auto", autoLockMinutes: 15 };

const DRIVERS: ReadonlySet<string> = new Set(["auto", "vault", "local", "aws", "gcp", "off"]);

/** The same checks as the server's (internal/config/keychain_aws.go): each value becomes part of an address or a request. */
const AWS_REGION = /^[a-z]{2}(-gov)?-[a-z]+-[1-9]\d?$/;
const AWS_ROLE_ARN = /^arn:(aws|aws-us-gov):iam::\d{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/;
const AWS_SECRET_PREFIX = /^[A-Za-z0-9/_+=.@-]{1,256}$/;
/** A KMS key: its ARN or an alias's, an alias, or a key ID. */
const AWS_KMS_KEY = [/^arn:(aws|aws-us-gov):kms:[a-z0-9-]{1,32}:\d{12}:(key|alias)\/[A-Za-z0-9/_-]{1,256}$/, /^alias\/[A-Za-z0-9/_-]{1,256}$/, /^(mrk-)?[0-9a-f-]{32,36}$/];

/** The same checks as the server's (internal/config/keychain_gcp.go). */
const GCP_PROJECT = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const GCP_PROJECT_NUMBER = /^\d{1,20}$/;
const GCP_POOL = /^[a-z][a-z0-9-]{4,61}[a-z0-9]$/;
const GCP_PROVIDER = /^[a-z][a-z0-9-]{2,30}[a-z0-9]$/;
const GCP_LOCATION = /^[a-z]+-[a-z]+\d{1,2}$/;
const GCP_SECRET_PREFIX = /^[A-Za-z][\w-]{0,63}$/;
const GCP_CLAIM = /^[A-Za-z_]\w{0,63}$/;

/** Exactly http://127.0.0.1:<port> or http://[::1]:<port>, with at most a "/" after it: nothing a parser would rewrite. */
const LOOPBACK_ORIGIN = /^http:\/\/(127\.0\.0\.1|\[::1\]):[1-9]\d{0,4}\/?$/;

/** True for a loopback origin a cloud keychain's test endpoint may be (AwsKeychainConfig.testEndpoint, GcpKeychainConfig's). */
export function loopbackOrigin(address: string): boolean {
	return LOOPBACK_ORIGIN.test(address);
}

const text = (value: unknown): string => (typeof value === "string" ? value : "");

/** The AWS keychain's settings, checked; null when any is missing or not what the server would have sent. */
export function awsKeychainFrom(raw: unknown): AwsKeychainConfig | null {
	if (!raw || typeof raw !== "object") return null;
	const fields = raw as Record<string, unknown>;
	const region = text(fields.region);
	const roleArn = text(fields.roleArn);
	const secretPrefix = text(fields.secretPrefix);
	const kmsKeyId = text(fields.kmsKeyId);
	const testEndpoint = text(fields.testEndpoint);
	if (!AWS_REGION.test(region) || region.startsWith("cn-") || !AWS_ROLE_ARN.test(roleArn) || !AWS_SECRET_PREFIX.test(secretPrefix)) return null;
	if ((kmsKeyId && !AWS_KMS_KEY.some(form => form.test(kmsKeyId))) || (testEndpoint && !loopbackOrigin(testEndpoint))) return null;
	return { region, roleArn, secretPrefix, ...(kmsKeyId ? { kmsKeyId } : {}), ...(testEndpoint ? { testEndpoint } : {}) };
}

/** A workforce pool or provider ID: Google reserves those starting with "gcp-". */
const workforceID = (pattern: RegExp, value: string): boolean => pattern.test(value) && !value.startsWith("gcp-");

/** The GCP keychain's settings, checked; null when any is missing or not what the server would have sent. */
export function gcpKeychainFrom(raw: unknown): GcpKeychainConfig | null {
	if (!raw || typeof raw !== "object") return null;
	const fields = raw as Record<string, unknown>;
	const [project, quotaProject, pool, provider, location, secretPrefix, subjectClaim, testEndpoint] = ["project", "quotaProject", "pool", "provider", "location", "secretPrefix", "subjectClaim", "testEndpoint"].map(name => text(fields[name]));
	const projects = GCP_PROJECT.test(project) && (GCP_PROJECT.test(quotaProject) || GCP_PROJECT_NUMBER.test(quotaProject));
	const workforce = workforceID(GCP_POOL, pool) && workforceID(GCP_PROVIDER, provider);
	const names = GCP_SECRET_PREFIX.test(secretPrefix) && GCP_CLAIM.test(subjectClaim) && (location === "" || GCP_LOCATION.test(location));
	if (!projects || !workforce || !names || (testEndpoint && !loopbackOrigin(testEndpoint))) return null;
	return { project, quotaProject, pool, provider, secretPrefix, subjectClaim, ...(location ? { location } : {}), ...(testEndpoint ? { testEndpoint } : {}) };
}

/**
 * The server's keychain settings, checked: left out is the default; an unknown driver, aws or gcp without valid settings, or
 * settings that are there but not an object (null, a string), are "off" (fails closed).
 */
export function keychainConfigFrom(raw: unknown): KeychainConfig {
	if (raw === undefined) return DEFAULT_KEYCHAIN;
	if (!raw || typeof raw !== "object") return { ...DEFAULT_KEYCHAIN, driver: "off" };
	const { driver, autoLockMinutes, aws, gcp } = raw as Record<string, unknown>;
	const minutes = typeof autoLockMinutes === "number" && Number.isInteger(autoLockMinutes) && autoLockMinutes >= 1 && autoLockMinutes <= 480 ? autoLockMinutes : DEFAULT_KEYCHAIN.autoLockMinutes;
	if (driver === "aws") {
		const settings = awsKeychainFrom(aws);
		return settings ? { driver, autoLockMinutes: minutes, aws: settings } : { driver: "off", autoLockMinutes: minutes };
	}
	if (driver === "gcp") {
		const settings = gcpKeychainFrom(gcp);
		return settings ? { driver, autoLockMinutes: minutes, gcp: settings } : { driver: "off", autoLockMinutes: minutes };
	}
	return { driver: typeof driver === "string" && DRIVERS.has(driver) ? (driver as KeychainConfig["driver"]) : "off", autoLockMinutes: minutes };
}

/** The page's settings that depend on how the server is configured: GET /api/v1/config. */
export interface ServerSettings {
	signIn: SignInConfig;
	certificates?: CertificateSettings;
	/** True where the relay carries connections to addresses a person types (SSH_ALLOWED_NETWORKS on the server). */
	personalConnections?: boolean;
	/** LOG_SEARCH_URL on the server: the template of a session tab's "Show logs" link (lib/logSearch.ts). */
	logSearchUrl?: string;
	/** AI suggestions, present only where the operator turned them on (AI_PROVIDER on the server). */
	assist?: AssistConfig;
	/** Where the keychain is kept; told with sign-in and without. */
	keychain?: KeychainConfig;
}

/** What the server says of its AI suggestions: who answers (for the consent dialog), what may be asked, how much text. */
export interface AssistConfig {
	provider: string;
	kinds: Array<"explain" | "command">;
	maxInputBytes: number;
}

/** The assist part of /api/v1/config as the page uses it; anything unexpected is no AI suggestions at all. */
export function assistFrom(raw: unknown): AssistConfig | undefined {
	if (!raw || typeof raw !== "object") return undefined;
	const value = raw as Record<string, unknown>;
	if (value.state !== "on" || typeof value.provider !== "string" || !value.provider || !Array.isArray(value.kinds)) return undefined;
	const kinds = value.kinds.filter((kind): kind is "explain" | "command" => kind === "explain" || kind === "command");
	const max = typeof value.maxInputBytes === "number" && Number.isFinite(value.maxInputBytes) && value.maxInputBytes > 0 ? Math.floor(value.maxInputBytes) : 0;
	if (kinds.length === 0 || max === 0) return undefined;
	return { provider: value.provider.slice(0, 200), kinds, maxInputBytes: max };
}

/** The certificate settings as the page uses them: a Vault field the server left out (step-ca without Vault) is "". */
function certificatesFrom(certificates: Partial<CertificateSettings> | null | undefined): CertificateSettings | undefined {
	if (!certificates) return undefined;
	return { ...certificates, vaultAddr: text(certificates.vaultAddr), jwtMount: text(certificates.jwtMount), jwtRole: text(certificates.jwtRole), signPath: text(certificates.signPath) };
}

/**
 * Asks the server for the page's sign-in settings. They are read at runtime, not built in, so one image serves every
 * deployment. A server that cannot be asked counts as "unavailable": the page then offers nothing rather than
 * guessing that there is no sign-in.
 */
export async function loadServerSettings(fetcher: typeof fetch = fetch, base: string = config.apiBase): Promise<ServerSettings> {
	try {
		const response = await fetcher(`${base}/api/v1/config`, { headers: { Accept: "application/json" }, cache: "no-store" });
		const body = (await response.json()) as Partial<ServerSettings> | null;
		const state = body?.signIn?.state;
		if (response.ok && body?.signIn && (state === "off" || state === "on" || state === "misconfigured" || state === "unavailable")) {
			const logSearchUrl = typeof body.logSearchUrl === "string" && body.logSearchUrl ? body.logSearchUrl : undefined;
			return { signIn: body.signIn, certificates: certificatesFrom(body.certificates), personalConnections: body.personalConnections === true || undefined, logSearchUrl, keychain: body.keychain === undefined ? undefined : keychainConfigFrom(body.keychain), assist: assistFrom(body.assist) };
		}
	} catch {
		// Falls through: unreachable or unreadable.
	}
	return { signIn: { state: "unavailable" } };
}
