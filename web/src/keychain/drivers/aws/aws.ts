/**
 * The AWS Secrets Manager keychain (KEYCHAIN_DRIVER=aws; docs/KEYCHAIN.md, "AWS Secrets Manager"): one secret per
 * person, `<prefix><sub>/keychain`, holding the whole keychain (document.ts), reached from the page only.
 *
 * - Credentials: the person's ID token is exchanged at STS for the keychain role's credentials (sts.ts), which live in
 *   this object's memory only, for at most their 15 minutes, and are dropped by `lock` (sign-out, leaving the page,
 *   another person signing in). They are never logged, stored or sent anywhere but to AWS's two endpoints.
 * - Writes: Secrets Manager has no check-and-set, so the last write wins, and its reads are eventually consistent (a
 *   read just after a write can answer the version before it). Every write therefore runs under a lock that the
 *   person's tabs in this browser share (Web Locks; this tab's own queue where the browser has none), reads the secret
 *   again inside it until AWS shows at least the last write this browser made (`Written`, shared by the tabs), applies
 *   its change to what it read, and writes the result; when AWS does not catch up within seconds, nothing is written.
 *   Two tabs never undo each other's change (with Web Locks and localStorage). Two devices can: a save on one device
 *   made while AWS does not yet show the other device's save replaces it. Each version lists the last 16 saves that
 *   led to it (document.ts), so when the replaced save is this browser's last one, its next save finds that save
 *   missing from what AWS has, within those 16 saves, and tells the person instead of writing. docs/KEYCHAIN.md.
 * - People: an operation is for the person signed in when it started. Every request checks that the ID token is still
 *   theirs and the keychain was not closed meanwhile, before anything is sent, so one person's keychain never goes to
 *   another person's secret.
 * - Errors: AWS's answers become KeychainErrors with a sentence of the page's own; its messages are not shown.
 */
import type { AwsKeychainConfig } from "../../../config";
import { decodeClaims, textClaim } from "../../../auth/pkce";
import type { DriverCapabilities } from "../../driver";
import { KeychainError, type KeychainFailure } from "../../errors";
import type { KeychainIndex } from "../../model";
import { CloudDriver, type Change, type CloudOptions, type Operation, type Read, type Standing } from "../cloud/driver";
import { documentText, EMPTY_DOCUMENT, parseDocument, savedAs, VERSION_ID, type StoreNames } from "../cloud/document";
import { AwsError } from "./request";
import { callSecretsManager, type SecretsOperation } from "./secrets";
import { endpointsOf } from "./endpoints";
import { assumeRoleWithWebIdentity, SESSION_SECONDS, type AwsCredentials } from "./sts";

export { writeLock, type Exclusive } from "../cloud/lock";
export { storedMemory, tabMemory, type Written, type WrittenMemory } from "../cloud/written";

export const AWS_CAPABILITIES: DriverCapabilities = { lock: false, passkey: false, backup: false, hostsDocument: false, syncsDevices: true, operatorReadable: true };

export interface AwsOptions extends CloudOptions {
	settings: AwsKeychainConfig;
}

/** How the page names AWS when it speaks of the keychain's document (cloud/document.ts). */
export const AWS_NAMES: StoreNames = { cloud: "AWS", service: "AWS Secrets Manager", administrator: "an AWS administrator" };

/** What the person's secret is called after the prefix and the subject: no subject ends in it, so names never overlap. */
export const SECRET_SUFFIX = "/keychain";
/** A subject that can be part of a secret name and of the IAM policy's resource: no "/", no IAM wildcard. */
const SUBJECT = /^[A-Za-z0-9_+=.@-]{1,255}$/;
/** Secrets Manager's longest name. */
const MAX_NAME = 512;
/** Credentials are exchanged again when they have less than this left, by AWS's clock (awsNow). */
const MARGIN_MS = 60_000;
/** A write that meets a secret made meanwhile (another tab or device made it first) starts again this often. */
const WRITE_ATTEMPTS = 3;
const SESSION_PREFIX = "shellsetu-";
/** AWS's answer when credentials were good when sent but are not any more: exchanged again, once. */
const EXPIRED: ReadonlySet<string> = new Set(["ExpiredTokenException", "UnrecognizedClientException", "InvalidSignatureException"]);
const NOT_FOUND = "ResourceNotFoundException";
const EXISTS = "ResourceExistsException";

const ADMIN = "An AWS administrator has to allow it (docs/KEYCHAIN.md).";
const REFUSED_STS = `AWS did not accept your sign-in for the keychain. ${ADMIN}`;
const REFUSED_SECRET = `AWS does not let you use your keychain's secret. ${ADMIN}`;
const KMS = "AWS could not use the KMS key that encrypts your keychain. An AWS administrator has to check the key's policy.";

/** What each of AWS's answers means for the person. */
const FAILURES: Record<string, [KeychainFailure, string]> = {
	AccessDenied: ["refused", REFUSED_STS],
	InvalidIdentityToken: ["refused", REFUSED_STS],
	IDPRejectedClaim: ["refused", REFUSED_STS],
	RegionDisabledException: ["refused", "AWS STS is not enabled in the keychain's region. An AWS administrator has to enable it."],
	ExpiredTokenException: ["sign_in", "AWS no longer accepts your sign-in. Sign in again."],
	AccessDeniedException: ["refused", REFUSED_SECRET],
	LimitExceededException: ["refused", "AWS keeps every version of your keychain for at least 24 hours and at most about 100 of them: after that many saves in a day, saving is refused until older versions expire, which can take up to 24 hours. Your keychain can still be read and used."],
	InvalidRequestException: ["refused", "AWS refused the request; your keychain's secret may be scheduled for deletion. Ask an AWS administrator."],
	DecryptionFailure: ["refused", KMS],
	EncryptionFailure: ["refused", KMS],
	KMSAccessDeniedException: ["refused", KMS],
};

/** Any failure as the KeychainError the page shows. */
export function keychainFailure(error: unknown): KeychainError {
	if (error instanceof KeychainError) return error;
	if (!(error instanceof AwsError)) return new KeychainError("unreachable", "Your keychain in AWS could not be reached.");
	if (error.retryable) return new KeychainError("unreachable", "AWS is busy or failing just now. Try again in a moment.");
	const [reason, message] = FAILURES[error.type] ?? ["refused", `AWS refused the request (${error.type}).`];
	return new KeychainError(reason, message);
}

/** The ID token's subject, checked: it becomes part of a secret name. */
export function subjectOf(idToken: string): string {
	const sub = textClaim(decodeClaims(idToken), "sub");
	if (!SUBJECT.test(sub)) throw new KeychainError("refused", "Your sign-in's subject cannot name a secret in AWS (it is empty, too long, or has characters AWS does not allow). Ask an administrator.");
	return sub;
}

/** The role session's name: the subject itself where it fits (it is in the secret's name anyway), else its hash. */
export async function sessionNameOf(sub: string): Promise<string> {
	if (SESSION_PREFIX.length + sub.length <= 64) return SESSION_PREFIX + sub;
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sub)));
	return SESSION_PREFIX + [...digest].map(byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 40);
}

interface Session {
	credentials: AwsCredentials;
	name: string;
}

/** The credentials held for one person. */
interface AwsHeld {
	credentials: AwsCredentials;
	sub: string;
}

/** Waits, in ms, before a read that is behind the last write is made again: about 8 s in all. */
const STALE_WAITS = [250, 500, 1000, 2000, 4000];
/**
 * How long the last write is waited for. AWS's reads catch up within seconds; past this, a version that is still
 * "behind" was put back on purpose (an administrator restored an older version): the person is told once that their
 * last save was replaced. A secret that was deleted is taken as it is.
 */
const WRITTEN_FOR_MS = 5 * 60_000;

const REPLACED = "Your last save was replaced by another save (made on another device at about the same time, or a version an AWS administrator put back), so nothing was saved now. Look at your keychain and save again what is missing; AWS keeps the replaced version for at least 24 hours, and an AWS administrator can restore it.";
const BEHIND = "AWS does not show your last save yet (it can take a few seconds). Nothing was changed; try again in a moment.";

export class AwsDriver extends CloudDriver<AwsHeld> {
	readonly id = "aws";
	readonly capabilities = AWS_CAPABILITIES;
	protected readonly replacedMessage = REPLACED;
	/** AWS's clock minus this device's, in ms, as the last exchange showed it. */
	private skew = 0;

	constructor(private readonly options: AwsOptions) {
		super(options, "shellsetu-keychain-aws");
	}

	protected subjectOf(idToken: string): string {
		return subjectOf(idToken);
	}

	protected retryable(error: unknown): boolean {
		return error instanceof AwsError && error.retryable;
	}

	protected failure(error: unknown): KeychainError {
		return keychainFailure(error);
	}

	/** AWS's time now, as far as this page can tell. */
	private awsNow(): number {
		return this.now() + this.skew;
	}

	/**
	 * The secret's name and credentials for it, for the operation's own person: those held, or new ones from STS.
	 * Refused before anything is sent when the keychain was closed, or the ID token is now someone else's.
	 */
	private async session(operation: Operation): Promise<Session> {
		const token = await this.tokenFor(operation);
		const { sub } = operation;
		const name = `${this.options.settings.secretPrefix}${sub}${SECRET_SUFFIX}`;
		if (name.length > MAX_NAME) throw new KeychainError("refused", "Your sign-in's subject is too long to name a secret in AWS.");
		const held = this.heldFor(operation);
		if (held && held.credentials.expiresAt - this.awsNow() > MARGIN_MS) return { credentials: held.credentials, name };
		this.held = null;
		const { roleArn } = this.options.settings;
		const url = endpointsOf(this.options.settings).sts;
		const sessionName = await sessionNameOf(sub);
		const credentials = await this.retrying(() => assumeRoleWithWebIdentity(this.fetcher, { url, roleArn, webIdentityToken: token, sessionName }));
		this.stillOpen(operation);
		// STS made the credentials for exactly SESSION_SECONDS: their expiry less that is AWS's time now, give or take
		// the answer's way back. Requests are signed for AWS's time from then on, whatever this device's clock says.
		this.skew = credentials.expiresAt - SESSION_SECONDS * 1000 - this.now();
		this.keep(operation, { credentials, sub });
		return { credentials, name };
	}

	/** One operation on the person's secret; credentials that AWS no longer takes are exchanged again, once. */
	private async call(operation: Operation, action: SecretsOperation, input: (name: string) => Record<string, unknown>): Promise<Record<string, unknown>> {
		const endpoint = { url: endpointsOf(this.options.settings).secretsManager, region: this.options.settings.region };
		const run = (session: Session) => this.retrying(() => callSecretsManager(this.fetcher, endpoint, session.credentials, action, input(session.name), this.awsNow()));
		try {
			return await run(await this.session(operation));
		} catch (error) {
			if (!(error instanceof AwsError) || !EXPIRED.has(error.type)) throw error;
		}
		this.held = null;
		return run(await this.session(operation));
	}

	/** The keychain as AWS answers it now; an empty one while the secret has not been made (or is not seen yet). */
	private async read(operation: Operation): Promise<Read> {
		try {
			const answer = await this.call(operation, "GetSecretValue", name => ({ SecretId: name }));
			if (typeof answer.SecretString !== "string") throw new KeychainError("refused", "Your keychain's secret in AWS holds binary data, not a keychain. The page leaves it as it is.");
			return { document: parseDocument(answer.SecretString, AWS_NAMES), exists: true, versionId: typeof answer.VersionId === "string" ? answer.VersionId : "" };
		} catch (error) {
			if (error instanceof AwsError && error.type === NOT_FOUND) return { document: EMPTY_DOCUMENT, exists: false, versionId: "" };
			throw error;
		}
	}

	/**
	 * Reads until AWS shows at least the last write this browser made, waiting a little longer each time. Secrets
	 * Manager's reads are eventually consistent: a read just after a write can still answer the version before it.
	 * "behind" at the end: what the last read showed, which is behind. `mustExist`: the secret is known to exist, so
	 * "not found" is behind. A write older than WRITTEN_FOR_MS is not waited for (cloud/standing.ts).
	 */
	private async settledRead(operation: Operation, mustExist = false): Promise<{ read: Read; standing: Standing }> {
		let read = await this.read(operation);
		for (const wait of STALE_WAITS) {
			const standing = this.standing(read, mustExist, WRITTEN_FOR_MS);
			if (standing !== "behind") return { read, standing };
			await this.sleep(wait); // NOSONAR: polling: each read waits for the pause after the previous one
			read = await this.read(operation); // NOSONAR: polling: each read waits for the pause after the previous one
		}
		return { read, standing: this.standing(read, mustExist, WRITTEN_FOR_MS) };
	}

	protected async readCurrent(operation: Operation): Promise<Read> {
		return (await this.settledRead(operation)).read;
	}

	/**
	 * The read waits until AWS shows the last write this browser made, so a change is never applied to an older
	 * version; when AWS does not catch up, nothing is written. When the secret was made by someone else between the
	 * read and the write, starts again.
	 */
	protected async writeUnderLock(operation: Operation, change: Change): Promise<KeychainIndex> {
		// The version of a CreateSecret that was answered "exists": the secret is there, and may be this very write.
		let created: string | null = null;
		for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt++) {
			const outcome = await this.writeOnce(operation, change, created);
			if (typeof outcome !== "string") return outcome.index;
			created = outcome;
		}
		throw new KeychainError("conflict", "Your keychain was changed elsewhere at the same moment. Try again.");
	}

	/** One attempt at a write: the index written, or the version of a CreateSecret that was told the secret exists. */
	private async writeOnce(operation: Operation, change: Change, created: string | null): Promise<{ index: KeychainIndex } | string> {
		const { read, standing } = await this.settledRead(operation, created !== null);
		if (standing === "behind") throw new KeychainError("unreachable", BEHIND);
		if (standing === "replaced") this.replaced(read);
		if (created !== null && read.versionId === created) return { index: this.wrote(read.document, created) };
		const next = change(read.document);
		if (next === read.document) return { index: next.index };
		// The same token on every retry of this write: AWS makes one version of it, however often it is sent, and that
		// version's ID is the token, so the document can list it in its own history.
		const token = crypto.randomUUID();
		const document = savedAs(next, read.document.seq + 1, token);
		const text = documentText(document, AWS_NAMES);
		this.stillOpen(operation);
		if (read.exists) return { index: this.wrote(document, await this.putSecretValue(operation, text, token)) };
		const made = await this.createSecret(operation, text, token);
		return made === null ? token : { index: this.wrote(document, made) };
	}

	/** Adds a version to the secret; resolves with its version ID. */
	private async putSecretValue(operation: Operation, text: string, token: string): Promise<string> {
		return versionIdOf(await this.call(operation, "PutSecretValue", name => ({ SecretId: name, SecretString: text, ClientRequestToken: token })), token);
	}

	/**
	 * Makes the secret, the first time; resolves with its version ID, or null when it exists already (made meanwhile,
	 * or not yet seen by the read).
	 */
	private async createSecret(operation: Operation, text: string, token: string): Promise<string | null> {
		const { kmsKeyId } = this.options.settings;
		try {
			return versionIdOf(await this.call(operation, "CreateSecret", name => ({ Name: name, SecretString: text, ClientRequestToken: token, ...(kmsKeyId ? { KmsKeyId: kmsKeyId } : {}) })), token);
		} catch (error) {
			if (error instanceof AwsError && error.type === EXISTS) return null;
			throw error;
		}
	}
}

/** The version ID in AWS's answer to a write; the request's token (which AWS makes the version ID) when it has none. */
function versionIdOf(answer: Record<string, unknown>, token: string): string {
	return typeof answer.VersionId === "string" && VERSION_ID.test(answer.VersionId) ? answer.VersionId : token;
}
