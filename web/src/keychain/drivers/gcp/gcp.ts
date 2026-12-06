/**
 * The GCP Secret Manager keychain (KEYCHAIN_DRIVER=gcp; docs/KEYCHAIN.md, "GCP Secret Manager"): one secret per
 * person, `<prefix><hex SHA-256 of the subject>`, holding the whole keychain (cloud/document.ts), reached from the page
 * only. An administrator makes the secret and grants the person, and only them, two roles on it (scripts/gcpkeychain);
 * the page can neither make a secret nor change who may use one.
 *
 * - Credentials: the person's ID token is exchanged at Google's STS, through the workforce pool's provider, for an
 *   access token (sts.ts) that lives in this object's memory only, until a minute before it expires, and is dropped by
 *   `lock` (sign-out, leaving the page, another person signing in) and on any 401. It is never logged, stored or sent
 *   anywhere but to Google's two endpoints. It is a bearer token: nothing is signed by time, so this device's clock
 *   matters only for when the token is exchanged again.
 * - Reads: `versions/latest` is eventually consistent (Google: the strong consistency of reading a version just added
 *   "doesn't apply when you access a secret version using aliases or latest"); a version read by its number is not.
 *   So a read takes `latest`, or the last version this browser wrote when that is newer, and then reads the versions
 *   after it by number until there is none: what it ends with is the newest version, whatever `latest` lagged behind.
 * - Writes: AddSecretVersion has no condition (no etag), so two devices can still write on the same version. Every
 *   write runs under a lock that the person's tabs in this browser share, reads as above, applies its change and adds a
 *   version. Google numbers versions 1, 2, 3…: when the new version's number is not the one after the version read,
 *   another tab or device added versions in between, which this write replaced, so the change is applied again on top
 *   of the newest of them and written again. A save this browser made that another device's replaced without noticing
 *   (three devices at once) is found by this browser's next save (cloud/standing.ts) and the person is told.
 * - People: as every cloud keychain (cloud/driver.ts): every request checks first that the ID token is still the
 *   operation's person's and the keychain was not closed meanwhile.
 * - Errors: Google's answers become KeychainErrors with a sentence of the page's own; its messages are not shown.
 */
import { decodeClaims, textClaim } from "../../../auth/pkce";
import type { GcpKeychainConfig } from "../../../config";
import type { DriverCapabilities } from "../../driver";
import { KeychainError, type KeychainFailure } from "../../errors";
import type { KeychainIndex } from "../../model";
import { CloudDriver, type Change, type CloudOptions, type Operation, type Read } from "../cloud/driver";
import { documentText, EMPTY_DOCUMENT, parseDocument, savedAs, withChangesOf, type KeychainDocument, type StoreNames } from "../cloud/document";
import { savedVersionOf, standingOf } from "../cloud/standing";
import type { Written } from "../cloud/written";
import { endpointsOf, secretName } from "./endpoints";
import { GcpError } from "./request";
import { accessVersion, addVersion, type SecretCall } from "./secrets";
import { exchangeToken } from "./sts";

export const GCP_CAPABILITIES: DriverCapabilities = { lock: false, passkey: false, backup: false, hostsDocument: false, syncsDevices: true, operatorReadable: true };

export const GCP_NAMES: StoreNames = { cloud: "Google Cloud", service: "Google Cloud Secret Manager", administrator: "a Google Cloud administrator" };

export interface GcpOptions extends CloudOptions {
	settings: GcpKeychainConfig;
}

/**
 * A subject the page accepts: what IdPs use as immutable IDs (UUIDs, base64url, Okta's and Auth0's forms), at most
 * Google's 127 bytes, and nothing that a URL, an IAM principal (principal://…/subject/<subject>) or a binding could
 * read as anything but the one name: no "/", "*", "%", space or other character. scripts/gcpkeychain checks the same.
 */
export const SUBJECT = /^[\w.@|+=:-]{1,127}$/;
/** The token is exchanged again when it has less than this left. */
const MARGIN_MS = 60_000;
/** A write replaced by another device's is applied again on top of it at most this often. */
const WRITE_ATTEMPTS = 5;
/** Versions read after `latest` before giving up: more than this many saves while one read runs is not normal. */
const MAX_WALK = 32;
/**
 * How long a save waits before reading again when another save seems to have replaced this browser's last one: the
 * other device may be in the middle of applying its change again on top of this browser's (writeUnderLock).
 */
const SETTLE_MS = 1500;

const ADMIN = "A Google Cloud administrator has to set it up (docs/KEYCHAIN.md).";
const REFUSED_STS = `Google Cloud did not accept your sign-in for the keychain. ${ADMIN}`;
const NOT_SET_UP = `Your keychain is not set up for you in Google Cloud. ${ADMIN}`;
const DISABLED = "A Google Cloud administrator has disabled or destroyed your keychain's latest version, so the page neither reads nor saves it. Ask them.";
const REPLACED = "Your last save was replaced by another save (made on another device at about the same time, or a version a Google Cloud administrator added), so nothing was saved now. Look at your keychain and save again what is missing; Google Cloud keeps the replaced version until an administrator prunes old versions.";
const CHANGING = "Your keychain kept being changed elsewhere while saving. Nothing more was saved; look at your keychain and try again.";

/** What each of Google's answers means for the person (STS's OAuth errors, Secret Manager's statuses). */
const FAILURES: Record<string, [KeychainFailure, string]> = {
	invalid_grant: ["refused", REFUSED_STS],
	invalid_request: ["refused", REFUSED_STS],
	invalid_target: ["refused", REFUSED_STS],
	unauthorized_client: ["refused", REFUSED_STS],
	access_denied: ["refused", REFUSED_STS],
	PERMISSION_DENIED: ["refused", NOT_SET_UP],
	NOT_FOUND: ["refused", NOT_SET_UP],
	FAILED_PRECONDITION: ["refused", DISABLED],
	UNAUTHENTICATED: ["sign_in", "Google Cloud no longer accepts your sign-in. Sign in again."],
};

/** Any failure as the KeychainError the page shows. */
export function keychainFailure(error: unknown): KeychainError {
	if (error instanceof KeychainError) return error;
	if (!(error instanceof GcpError)) return new KeychainError("unreachable", "Your keychain in Google Cloud could not be reached.");
	if (error.retryable) return new KeychainError("unreachable", "Google Cloud is busy or failing just now. Try again in a moment.");
	const [reason, message] = FAILURES[error.code] ?? ["refused", `Google Cloud refused the request (${error.code}).`];
	return new KeychainError(reason, message);
}

/** The ID token's subject in `claim`, checked: it names the person's secret and their IAM principal. */
export function subjectOf(idToken: string, claim: string): string {
	const subject = textClaim(decodeClaims(idToken), claim);
	if (!SUBJECT.test(subject)) throw new KeychainError("refused", "Your sign-in does not name you in a way Google Cloud's keychain accepts (the claim is missing, too long, or has characters it does not allow). Ask an administrator.");
	return subject;
}

/** The person's secret's ID: the prefix and the hex SHA-256 of the subject, so no subject is in a secret's name. */
export async function secretIdOf(prefix: string, subject: string): Promise<string> {
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(subject)));
	return prefix + [...digest].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

/** The access token held for one person, and their secret's name. */
interface GcpHeld {
	sub: string;
	accessToken: string;
	/** By this device's clock, a minute early. */
	until: number;
	secret: string;
}

/**
 * A version read: the keychain, or a version an administrator disabled or destroyed ("gone"; number 0 when it was
 * `latest`, whose number Google does not say then).
 */
type Version = { found: true; number: number; document: KeychainDocument } | { found: false; number: number };

/** A read of the newest version: the keychain, and that version's number (0: there is none). */
interface GcpRead extends Read {
	number: number;
}

const NONE: GcpRead = { document: EMPTY_DOCUMENT, exists: false, versionId: "", number: 0 };

/**
 * What adding a version came to: its number and, when the answer was lost and versions were added on top of it since,
 * the newest of them (which holds the save); `settled` when the save's own version could not be found again.
 */
interface Added {
	number: number;
	later?: GcpRead;
	settled?: boolean;
}

/** Google refused an addVersion before doing anything: sending it again cannot add a second version. */
const throttled = (error: unknown): boolean => error instanceof GcpError && error.throttled;

/**
 * Whether a failed addVersion may still have added the version: Google failed or timed out answering (5xx,
 * UNAVAILABLE, DEADLINE_EXCEEDED…), or the answer never came back.
 */
function addedPerhaps(error: unknown): boolean {
	if (error instanceof GcpError) return error.retryable && !error.throttled;
	return error instanceof KeychainError && error.reason === "unreachable";
}

export class GcpDriver extends CloudDriver<GcpHeld> {
	readonly id = "gcp";
	readonly capabilities = GCP_CAPABILITIES;
	protected readonly replacedMessage = REPLACED;

	constructor(private readonly options: GcpOptions) {
		super(options, "shellsetu-keychain-gcp");
	}

	protected subjectOf(idToken: string): string {
		return subjectOf(idToken, this.options.settings.subjectClaim);
	}

	protected retryable(error: unknown): boolean {
		return error instanceof GcpError && error.retryable;
	}

	protected failure(error: unknown): KeychainError {
		return keychainFailure(error);
	}

	/**
	 * The access token and secret for the operation's own person: those held, or a new token from STS. Asked before
	 * every request, and refused before anything is sent when the keychain was closed or the ID token is now someone
	 * else's (tokenFor).
	 */
	private async session(operation: Operation): Promise<SecretCall> {
		const { settings } = this.options;
		const { secretManager, sts } = endpointsOf(settings);
		const idToken = await this.tokenFor(operation);
		const held = this.heldFor(operation);
		if (held && held.until > this.now()) return { base: secretManager, secret: held.secret, accessToken: held.accessToken, quotaProject: settings.quotaProject };
		this.held = null;
		const secret = await this.secretOf(operation.sub);
		// Checked again: the hash took a moment, and the exchange sends the ID token.
		await this.tokenFor(operation);
		const exchange = { url: sts, pool: settings.pool, provider: settings.provider, quotaProject: settings.quotaProject, idToken };
		const sent = this.now();
		// Not retried here: `call` tries the whole request again, the check of the person first.
		const token = await exchangeToken(this.fetcher, exchange);
		this.keep(operation, { sub: operation.sub, accessToken: token.accessToken, until: sent + token.lifetimeMs - MARGIN_MS, secret });
		return { base: secretManager, secret, accessToken: token.accessToken, quotaProject: settings.quotaProject };
	}

	/** The resource name of a person's secret. */
	private async secretOf(sub: string): Promise<string> {
		const { settings } = this.options;
		return secretName(settings, await secretIdOf(settings.secretPrefix, sub));
	}

	/** The last save this browser made in `secret`; null for none, and for memory of another secret (moved, or other settings). */
	private remembered(secret: string): Written | null {
		const last = this.written.get();
		return last?.secret === secret ? last : null;
	}

	/**
	 * One request on the person's secret, tried again while Google is busy (each time asking `session` first, so each
	 * attempt is checked for the person) or, for a request that changes something, only while `worthRetrying` says;
	 * a token Google no longer takes (401, refused before anything was done) is exchanged again, once.
	 */
	private async call<T>(operation: Operation, request: (call: SecretCall) => Promise<T>, worthRetrying?: (error: unknown) => boolean): Promise<T> {
		const attempt = async () => request(await this.session(operation));
		try {
			return await this.retrying(attempt, worthRetrying);
		} catch (error) {
			if (!(error instanceof GcpError) || error.status !== 401) throw error;
		}
		this.held = null;
		return this.retrying(attempt, worthRetrying);
	}

	/** One version, "latest" or by number: the keychain in it, "gone" (disabled or destroyed), or null (no such version). */
	private async version(operation: Operation, which: number | "latest"): Promise<Version | null> {
		try {
			const { version, text } = await this.call(operation, call => accessVersion(this.fetcher, call, which));
			return { found: true, number: version, document: parseDocument(text, GCP_NAMES) };
		} catch (error) {
			if (error instanceof GcpError && error.code === "NOT_FOUND") return null;
			if (error instanceof GcpError && error.code === "FAILED_PRECONDITION") return { found: false, number: which === "latest" ? 0 : which };
			throw error;
		}
	}

	/**
	 * Where a read starts: `latest`, or the last version this browser wrote in this secret when that is newer (latest
	 * lags) and still there; `latest` when that version is not there (the secret was made again, so it starts over);
	 * the first version when latest answers none (it may lag behind the first version too). A `latest` that is
	 * disabled may lag too: the walk starts before the first version then. Null: there is no version.
	 */
	private async start(operation: Operation, secret: string): Promise<Version | null> {
		const remembered = this.remembered(secret)?.version ?? 0;
		const latest = await this.version(operation, "latest");
		if (latest?.found && latest.number >= remembered) return latest;
		if (remembered > 0) {
			const mine = await this.version(operation, remembered);
			if (mine) return mine;
		}
		return latest ?? this.version(operation, 1);
	}

	/**
	 * The newest version: from `start`, every version after it by number (consistent reads) until there is none. The
	 * newest one disabled or destroyed is refused: the page never writes over what an administrator stopped.
	 */
	private async readNewest(operation: Operation, secret: string): Promise<GcpRead> {
		let current = await this.start(operation, secret);
		if (!current) return NONE;
		for (let step = 0; ; step++) {
			if (step >= MAX_WALK) throw current.found ? new KeychainError("unreachable", CHANGING) : new KeychainError("refused", DISABLED);
			const next = await this.version(operation, current.number + 1);
			if (!next) break;
			current = next;
		}
		if (!current.found) throw new KeychainError("refused", DISABLED);
		return this.readOf(current.document, current.number);
	}

	private readOf(document: KeychainDocument, number: number): GcpRead {
		const read = { document, exists: true, versionId: "", number };
		return { ...read, versionId: savedVersionOf(read) };
	}

	protected async readCurrent(operation: Operation): Promise<Read> {
		return this.readNewest(operation, await this.secretOf(operation.sub));
	}

	/**
	 * Whether another save replaced this browser's last one (standing.ts). Once the person was told of a replacement,
	 * that version and every later one stand, until this browser saves again: they are told once.
	 */
	private replacedIn(read: GcpRead, secret: string): boolean {
		const last = this.remembered(secret);
		if (last?.told && last.version !== undefined && read.number >= last.version) return false;
		return standingOf(read, last, this.now(), { mustExist: false, waitMs: 0 }) === "replaced";
	}

	/**
	 * The newest version, to save on. When another save seems to have replaced this browser's last one, it reads
	 * once more after a moment (the other device may be applying its change again on top of this browser's); still
	 * replaced, the person is told, once, and nothing is saved.
	 */
	private async readToSave(operation: Operation, secret: string): Promise<GcpRead> {
		const read = await this.readNewest(operation, secret);
		if (!this.replacedIn(read, secret)) return read;
		await this.sleep(SETTLE_MS);
		const again = await this.readNewest(operation, secret);
		if (this.replacedIn(again, secret)) this.replaced(again, again.number > 0 ? { version: again.number, secret } : { secret });
		return again;
	}

	/**
	 * Adds a version. Sent again only when Google refused it before doing anything (429): a version may have been added
	 * though the answer failed (5xx, a timeout, a lost answer), and the newest version then says whether it was. When
	 * it is this save's own version, the write goes on as if it had been answered. When a later version lists this
	 * save, the save's own version is found again by number, and the write goes on from it with that later version
	 * (`later`): a save of another tab or device may lie between the version read and this one's, and the later
	 * version was built without it. Otherwise it was not added.
	 */
	private async add(operation: Operation, secret: string, text: string, seq: number, saveId: string): Promise<Added> {
		try {
			return { number: await this.call(operation, call => addVersion(this.fetcher, call, text), throttled) };
		} catch (error) {
			if (!addedPerhaps(error)) throw error;
			const newest = await this.readNewest(operation, secret);
			if (newest.versionId === saveId) return { number: newest.number };
			if (!newest.document.history.some(([savedSeq, id]) => savedSeq === seq && id === saveId)) throw error;
			const own = await this.ownVersion(operation, newest.number, saveId);
			return own === null ? { number: newest.number, settled: true } : { number: own, later: newest };
		}
	}

	/** The number of the version a save made, looking back from the version before `newest`; null when not found. */
	private async ownVersion(operation: Operation, newest: number, saveId: string): Promise<number | null> {
		for (let number = newest - 1; number > 0 && newest - number <= MAX_WALK; number--) {
			const version = await this.version(operation, number);
			if (version?.found && this.readOf(version.document, number).versionId === saveId) return number;
		}
		return null;
	}

	/**
	 * The newest version another tab or device added between `after` (the newest this write knew of) and `before` (the
	 * version it made), read by number; null when there is none (Google skipped numbers, or they were disabled).
	 */
	private async between(operation: Operation, after: number, before: number): Promise<GcpRead | null> {
		for (let number = before - 1; number > after && before - number <= MAX_WALK; number--) {
			const version = await this.version(operation, number);
			if (version?.found) return this.readOf(version.document, number);
		}
		return null;
	}

	/**
	 * Reads the newest version and, unless another save replaced this browser's last one (said once, and nothing is
	 * written), applies the change and adds a version; while that version is not the one after the version read,
	 * applies the change again on top of the version another tab or device added in between, and adds it again. When
	 * versions were added on top of this browser's own since (its answer was lost), they hold the change already but
	 * were built without the one in between: that one is carried onto the newest of them instead (withChangesOf), or,
	 * where the page could not have saved both (over a limit, a label twice), left replaced, and its device told so.
	 */
	protected async writeUnderLock(operation: Operation, change: Change): Promise<KeychainIndex> {
		const secret = await this.secretOf(operation.sub);
		let read = await this.readToSave(operation, secret);
		// The newest version this write knows of: the one read, then the one it added itself.
		let known = read.number;
		// What each attempt applies to the version it read: the change, or another save carried over (see above); null
		// when that save cannot be carried, and is left replaced.
		let apply: (document: KeychainDocument) => KeychainDocument | null = change;
		// The saves this write made: a version in between that lists one of them already holds the change.
		const mine = new Set<string>();
		// The index of the newest version when it is this write's own, added after the one read (which another tab or
		// device added in between): an attempt that then has nothing to add leaves this write's version the newest.
		let newest: KeychainIndex | null = null;
		for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt++) {
			const next = apply(read.document) ?? read.document;
			if (next === read.document) return newest ?? next.index;
			const saveId = crypto.randomUUID();
			const document = savedAs(next, read.document.seq + 1, saveId);
			const text = documentText(document, GCP_NAMES);
			this.stillOpen(operation);
			mine.add(saveId);
			const added = await this.add(operation, secret, text, document.seq, saveId);
			const index = this.wrote(document, saveId, { version: added.number, secret });
			if (added.settled || added.number === known + 1) return index;
			const theirs = await this.between(operation, known, added.number);
			if (!theirs || theirs.document.history.some(([, id]) => mine.has(id))) return index;
			if (added.later) {
				// The later version holds this browser's change already: only the save in between is carried.
				const base = read.document;
				apply = document => withChangesOf(document, base, theirs.document);
				read = added.later;
				known = added.later.number;
				newest = null;
				continue;
			}
			read = theirs;
			known = added.number;
			newest = index;
		}
		throw new KeychainError("conflict", CHANGING);
	}
}
