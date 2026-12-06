/**
 * The certificate a signed-in person connects with, obtained without any import step: a new Ed25519 key is made in
 * the tab (webssh.generateKey), its public key is signed for the person's sign-in (by the relay with Vault or
 * step-ca, or by Vault directly while the relay cannot reach it: source.ts), and the pair becomes the identity in
 * memory (ssh/identity.ts). It is renewed, with a new key, before it expires. The private key is never
 * sent anywhere and never stored: a reload starts again from the sign-in.
 */
import { createStore } from "../lib/store";
import type { Identity, IdentityInfo, WebSSH } from "../ssh/api";
import { clearIdentity, clearOwnKey, identityStore, setIdentity } from "../ssh/identity";
import { loadWebSSH } from "../ssh/loader";
import { RenewalPlan } from "./renewal";
import { authStore, bearerToken, certificatesFrom, expired, renewedBearerToken } from "./signIn";
import { CertificateError, chooseSource, realParts, SpentTokens, vaultDirect, type CertificateSource } from "./source";
import { SignInError } from "./tokens";
import { vaultLogin, vaultSign, VaultError } from "./vault";
import type { CertificateSettings } from "../config";

export interface CertificateJobState {
	/** idle: nothing to do (signed out, or certificates are imported). working: asking for one. ready / error: the last result. */
	status: "idle" | "working" | "ready" | "error";
	/** Why the last attempt failed, as a sentence. */
	error: string;
}

export const certificateJob = createStore<CertificateJobState>({ status: "idle", error: "" });

/**
 * What issuing needs from outside; tests replace all of it. `token`, `login` and `sign` are the browser's own way to
 * Vault; `source`, when given, chooses where the certificate comes from instead (source.ts). Without it the browser
 * signs with Vault.
 */
export interface IssueDeps {
	client(): Promise<Pick<WebSSH, "generateKey" | "inspectIdentity">>;
	token(): Promise<string | null>;
	login(settings: CertificateSettings, jwt: string): Promise<string>;
	sign(settings: CertificateSettings, vaultToken: string, publicKey: string): Promise<string>;
	source?(settings: CertificateSettings): CertificateSource;
}

/** The tokens this tab has presented to step-ca; kept for the page's lifetime, like the tokens themselves. */
const spent = new SpentTokens();
const token = () => bearerToken();

const realDeps: IssueDeps = {
	client: loadWebSSH,
	token,
	login: vaultLogin,
	sign: vaultSign,
	source: settings => chooseSource(settings, realParts(token, renewedBearerToken, expired, spent)),
};

/** One issuance: a new key, a signature on its public half, and what the certificate says. */
export async function issueCertificate(settings: CertificateSettings, deps: IssueDeps = realDeps): Promise<{ identity: Identity; info: IdentityInfo }> {
	const source = deps.source?.(settings) ?? vaultDirect(settings, deps);
	const jwt = await source.token();
	if (!jwt) throw new SignInError("Sign in to get a certificate.");
	const client = await deps.client();
	const key = await client.generateKey();
	const certificate = await source.sign(key.publicKey, jwt);
	const identity: Identity = { privateKey: key.privateKey, certificate };
	const info = await client.inspectIdentity(identity);
	if (!info.certificate) throw new VaultError("The certificate service answered with something that is not a certificate for this key.");
	return { identity, info };
}

const plan = new RenewalPlan();
let running: Promise<void> | null = null;
let timer: ReturnType<typeof setInterval> | null = null;
/** Counts sign-ins: a certificate that arrives after a sign-out is dropped. */
let generation = 0;

function failureText(error: unknown): string {
	if (error instanceof VaultError || error instanceof SignInError || error instanceof CertificateError) return error.message;
	return error instanceof Error && error.message ? error.message : "The certificate could not be obtained.";
}

async function obtain(settings: CertificateSettings): Promise<void> {
	const started = generation;
	certificateJob.set({ status: "working", error: "" });
	try {
		const { identity, info } = await issueCertificate(settings);
		if (started !== generation) return;
		setIdentity(identity, info, "signed");
		plan.issued(info.certificate?.validAfter ?? 0, info.certificate?.validBefore ?? 0);
		certificateJob.set({ status: "ready", error: "" });
	} catch (error) {
		if (started !== generation) return;
		plan.failed();
		certificateJob.set({ status: "error", error: failureText(error) });
		throw error;
	}
}

/** Gets a certificate now (the first one, a renewal, or "Renew" pressed). Concurrent calls share one attempt. */
export function renewCertificate(): Promise<void> {
	const settings = certificatesFrom();
	if (!settings || authStore.get().status !== "signed_in") return Promise.resolve();
	running ??= obtain(settings).finally(() => {
		running = null;
	});
	return running;
}

function tick(): void {
	if (authStore.get().status === "signed_in" && !running && plan.due()) renewCertificate().catch(() => undefined);
}

/**
 * Before a connection in a deployment that signs certificates: waits for one that is usable now, getting it first
 * when there is none or it has run out. Rejects with the reason when it cannot be had.
 */
export async function ensureCertificate(now: number = Date.now()): Promise<void> {
	if (!certificatesFrom()) return;
	const before = identityStore.get().info?.certificate?.validBefore ?? 0;
	const usable = identityStore.get().identity !== null && (before === 0 || before * 1000 > now);
	if (usable) return;
	await renewCertificate();
}

/** Follows the sign-in: a certificate as soon as the person is signed in, none once they are not. */
export function followSignIn(): void {
	let was = authStore.get().status;
	const react = () => {
		const { status } = authStore.get();
		if (status === was) return;
		was = status;
		generation += 1;
		if (status === "signed_in" && certificatesFrom()) {
			plan.reset();
			tick();
			return;
		}
		plan.stop();
		certificateJob.set({ status: "idle", error: "" });
		if (identityStore.get().source === "signed") clearIdentity();
		// A key the person imported to log in with instead goes with the sign-in too.
		clearOwnKey();
	};
	authStore.subscribe(react);
	timer ??= setInterval(tick, 5000);
	// A tab that slept through the renewal time catches up the moment it is looked at again.
	if (typeof document !== "undefined") document.addEventListener("visibilitychange", tick);
}

/** For tests: stops the timer. */
export function stopFollowing(): void {
	if (timer) clearInterval(timer);
	timer = null;
}
