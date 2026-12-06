/** The one place SSH errors become sentences. */
import { APIError } from "../api";
import { SignInError } from "../auth/tokens";
import { keychainStore } from "../keychain/store";
import { targetsStore } from "../targets";
import type { DriverId } from "../keychain/driver";
import type { SSHError, SSHErrorCode } from "./api";

/** Problems the page finds itself before (or instead of) asking the SSH client. */
export type LocalErrorCode =
	| "no_identity"
	| "certificate_expired"
	| "certificate_not_yet_valid"
	| "engine_failed"
	| "unknown_target"
	| "relay_busy"
	| "restored"
	/** The page signs its own certificate and could not get one. */
	| "certificate_unavailable"
	/** The relay wants a (new) sign-in. */
	| "sign_in_required"
	/** The relay could not check the sign-in: the issuer is unreachable. */
	| "sign_in_unavailable"
	/** Sign-in is set up incompletely on the server. */
	| "misconfigured"
	/** The access service or the mesh says this person, on this device, may not reach the server; `message` is the reason code. */
	| "access_refused"
	/** The access service or the mesh could not be asked. */
	| "access_unavailable"
	/** The identity of the keychain this connection logs in with is not there any more; `message` is its label. */
	| "identity_missing"
	/** That identity is there, but the saved key it logs in with is not; `message` is the identity's label. */
	| "identity_key_missing"
	/** The keychain could not be read (Vault unreachable, or it said no); `message` is the identity's label. */
	| "keychain_unavailable"
	/** A connection of the person's own: the relay does not connect to this address. */
	| "address_not_allowed"
	/** A connection of the person's own: what it names is not an IP address. */
	| "address_invalid"
	/** The port chosen for a listed server is another listed server's; `message` is that server's ID. */
	| "port_listed"
	/** The port chosen for a listed server is refused: the server is on this service's own machine or link. */
	| "port_not_allowed";

/** The local problems that importing an identity (or, with signed certificates, getting a new one) fixes. */
export function needsIdentity(error: SessionError | null): boolean {
	const local = error?.local;
	return local === "no_identity" || local === "certificate_expired" || local === "certificate_not_yet_valid" || local === "certificate_unavailable";
}

/** The failures that choosing another way to log in (or typing the password again) fixes: the server said no to this one. */
export function loginRefused(error: SessionError | null): boolean {
	if (!error || error.local) return false;
	return error.code === "auth_failed" || error.code === "password_refused" || error.code === "password_unavailable" || error.code === "auth_cancelled";
}

/** A connection that was to log in with an identity of the keychain could not get it: another way to log in is offered. */
export function keychainFailed(error: SessionError | null): boolean {
	const local = error?.local;
	return local === "identity_missing" || local === "identity_key_missing" || local === "keychain_unavailable";
}

/** The local problems that signing in again fixes. */
export function needsSignIn(error: SessionError | null): boolean {
	return error?.local === "sign_in_required";
}

/** Refusals that waiting does not change: a dropped session that meets one stops instead of retrying. */
export const FINAL_REFUSALS: ReadonlySet<LocalErrorCode> = new Set(["unknown_target", "sign_in_required", "misconfigured", "access_refused", "port_listed", "port_not_allowed"]);

export interface SessionError extends SSHError {
	local?: LocalErrorCode;
}

export interface ErrorText {
	/** A short heading, e.g. "Sign-in refused". */
	title: string;
	/** One plain sentence saying what happened and, where it helps, what to do. */
	detail: string;
}

const TEXT: Record<SSHErrorCode, ErrorText> = {
	relay_unreachable: {
		title: "Can't reach the relay",
		detail: "The connection to this service could not be opened. Check your network or VPN and try again.",
	},
	target_unreachable: {
		title: "Server unreachable",
		detail: "The relay is up, but the server's SSH port did not answer. The server may be down or still starting.",
	},
	not_ssh_server: {
		title: "Not an SSH server",
		detail: "That port does not answer as an SSH server. This service carries only SSH; check the port number.",
	},
	handshake_failed: {
		title: "SSH handshake failed",
		detail: "The server did not complete the SSH handshake. It may not be an SSH server, or it took too long to answer.",
	},
	outdated_server: {
		title: "Server's SSH is outdated",
		detail: "The server offers or accepts only outdated security built on SHA-1, which is no longer used. Its SSH server needs updating by whoever runs it; if it is your RSA key it refuses, an Ed25519 or ECDSA key may work.",
	},
	hostkey_rejected: {
		title: "Host key not trusted",
		detail: "The connection was stopped because the server's host key was not accepted.",
	},
	auth_failed: {
		title: "Sign-in refused",
		detail: "The server refused your key or certificate. The certificate may have expired, or it does not allow this user.",
	},
	password_refused: {
		title: "Password refused",
		detail: "The server refused the password, or an answer to one of its questions, for this user. Check the user name and try again.",
	},
	password_unavailable: {
		title: "No password login here",
		detail: "This server does not take a password for this user: it accepts keys or certificates only. Choose another way to log in.",
	},
	auth_cancelled: {
		title: "Login not finished",
		detail: "The server's question was closed without an answer, so the login was stopped.",
	},
	passphrase_required: {
		title: "Passphrase needed",
		detail: "This private key is encrypted. Enter its passphrase to use it.",
	},
	bad_passphrase: {
		title: "Wrong passphrase",
		detail: "That passphrase does not unlock this private key.",
	},
	bad_identity: {
		title: "Key or certificate not usable",
		detail: "The private key or certificate could not be read, or the certificate was not issued for this key.",
	},
	keepalive_timeout: {
		title: "Server stopped answering",
		detail: "The server has not replied for 30 seconds, so the session was closed.",
	},
	connection_lost: {
		title: "Connection lost",
		detail: "The connection dropped while the session was running.",
	},
	exited: {
		title: "Session ended",
		detail: "The remote shell exited.",
	},
	closed: {
		title: "Disconnected",
		detail: "You closed this session.",
	},
	sftp_failed: {
		title: "File operation failed",
		detail: "The server refused the file operation.",
	},
	cancelled: {
		title: "Cancelled",
		detail: "The transfer was cancelled.",
	},
	access_ended: {
		title: "Access ended",
		detail: "This session was ended: an administrator disconnected it, or your access to this server no longer holds (the access service or the network's access rules no longer allow it).",
	},
	access_unknown: {
		title: "Session could not be confirmed",
		detail: "The relay could not confirm that this session may continue (the access service or the network's access rules could not be asked), so it closed it. Try again shortly.",
	},
	error: {
		title: "Something went wrong",
		detail: "The SSH client reported an unexpected error.",
	},
};

const LOCAL_TEXT: Record<LocalErrorCode, ErrorText> = {
	no_identity: {
		title: "No key imported",
		detail: "Import your private key and certificate to connect.",
	},
	certificate_expired: {
		title: "Certificate expired",
		detail: "Your certificate has expired. Sign a new one and import it, then connect again.",
	},
	certificate_not_yet_valid: {
		title: "Certificate not valid yet",
		detail: "Your certificate's validity starts in the future. Check this computer's clock, or import a current certificate.",
	},
	engine_failed: {
		title: "SSH client didn't load",
		detail: "The in-browser SSH client could not be started. Reload the page and try again.",
	},
	address_not_allowed: {
		title: "Address not allowed",
		detail: "This service does not connect to this address: it is outside the networks it may reach, or one it never connects to. Ask whoever runs this service.",
	},
	port_listed: {
		title: "Another server on this port",
		detail: "This port of this host is another server in your list. Open that server from the list, or choose another port.",
	},
	port_not_allowed: {
		title: "Port not allowed",
		detail: "This server is on this service's own machine or link, so it is opened only on the port it is listed on. Choose Default port.",
	},
	address_invalid: {
		title: "Not an address",
		detail: "This connection does not name an IP address. Remove it and add it again with the address.",
	},
	unknown_target: {
		title: "Server not available here",
		detail: "This server is not on this relay's list of servers any more. Refresh the host list, or ask whoever runs this service.",
	},
	restored: {
		title: "Not connected",
		detail: "This tab was open before the page was reloaded. Sessions end with the page, so it needs to be connected again.",
	},
	certificate_unavailable: {
		title: "No certificate yet",
		detail: "Your certificate could not be obtained from the certificate service, so there is nothing to sign in to the server with.",
	},
	sign_in_required: {
		title: "Sign in again",
		detail: "Your sign-in is no longer valid. Sign in again to open this session.",
	},
	sign_in_unavailable: {
		title: "Sign-in can't be checked",
		detail: "The sign-in service could not be reached to check who you are. Try again shortly.",
	},
	misconfigured: {
		title: "Service not set up",
		detail: "Sign-in is not set up completely on this service, so it opens no sessions. Whoever runs it has to finish the configuration.",
	},
	access_refused: {
		title: "Access refused",
		detail: "You may not open a session to this server from this device.",
	},
	access_unavailable: {
		title: "Access can't be checked",
		detail: "Your access to this server could not be checked just now (the access service or the network's access rules could not be asked). Try again shortly.",
	},
	identity_missing: {
		title: "Identity not in your keychain",
		detail: "The identity this connection logs in with is not in your keychain any more. Choose another way to log in.",
	},
	identity_key_missing: {
		title: "Key not in your keychain",
		detail: "The saved key this identity logs in with is not in your keychain any more. Choose another way to log in.",
	},
	keychain_unavailable: {
		title: "Keychain can't be reached",
		detail: "Your keychain in Vault could not be read just now, so there is nothing to log in with. Try again, or choose another way to log in.",
	},
	relay_busy: {
		title: "Relay is busy",
		detail: "The relay is carrying as many sessions as it allows. Close a session you no longer need, or try again shortly.",
	},
};

export const ALL_ERROR_CODES = Object.keys(TEXT) as SSHErrorCode[];

/** An SSHError the page raises itself, in the shape the SSH client's own errors have: an Error with a code. */
export class PageSSHError extends Error implements SSHError {
	constructor(
		readonly code: SSHErrorCode,
		message: string,
	) {
		super(message);
	}
}

/** Accepts whatever a promise rejected with and returns an SSHError-shaped object. */
export function toSSHError(value: unknown): SessionError {
	if (value && typeof value === "object" && "code" in value && typeof (value as SSHError).code === "string") {
		const error = value as SessionError;
		return { ...error, message: typeof error.message === "string" ? error.message : "" };
	}
	if (value instanceof Error) return { code: "error", message: value.message };
	return { code: "error", message: typeof value === "string" ? value : "" };
}

/** The reasons for refusing (the access service's, or the mesh access check's), as sentences. */
const REFUSAL_TEXT: ReadonlyMap<string, string> = new Map([
	["DEVICE_UNKNOWN", "The device you are connecting from is not known on the private network. Check that this device is connected to it (VPN), then try again."],
	["IDENTITY_MISMATCH", "This device is registered to someone else. Sign in as its owner, or use a device registered to you."],
	["NOT_REACHABLE", "The network's access rules do not let your device reach this server."],
	["NOT_A_SERVER", "This is not one of the servers this service opens sessions to."],
]);

/** The sentence for a refusal by the access service, by its reason code. */
export function refusalText(reason: string): string {
	return REFUSAL_TEXT.get(reason) ?? LOCAL_TEXT.access_refused.detail;
}

/** A failure found while preparing a connection, carried as an Error so it can be thrown. */
export class SessionFailure extends Error {
	constructor(readonly reason: SessionError) {
		super(reason.message);
	}
}

const REFUSAL_CODES: ReadonlySet<string> = new Set(["sign_in_required", "sign_in_unavailable", "misconfigured", "access_refused", "access_unavailable", "unknown_target", "relay_busy", "address_not_allowed", "address_invalid", "port_not_allowed"]);

/**
 * Turns whatever stopped the preparation of a connection into a session error: a failure found by the page, a
 * refusal of the relay (by its code), a sign-in that has to be repeated, or the relay not answering at all.
 */
export function preparationError(error: unknown): SessionError {
	if (error instanceof SessionFailure) return error.reason;
	if (error instanceof SignInError) return { code: "relay_unreachable", message: "", local: error.refused ? "sign_in_required" : "sign_in_unavailable" };
	if (error instanceof APIError && error.code === "listed_target" && error.target) return { code: "relay_unreachable", message: error.target, local: "port_listed" };
	if (error instanceof APIError && REFUSAL_CODES.has(error.code)) {
		return { code: "relay_unreachable", message: error.code === "access_refused" ? error.reason : "", local: error.code as LocalErrorCode };
	}
	if (error instanceof APIError && error.status === 401) return { code: "relay_unreachable", message: "", local: "sign_in_required" };
	return { code: "relay_unreachable", message: error instanceof Error ? error.message : "" };
}

const KEYCHAIN_PLACE: Record<DriverId, string> = { local: "Your keychain in this browser", vault: "Your keychain in Vault", aws: "Your keychain in AWS", gcp: "Your keychain in Google Cloud" };

/** The sentence for a keychain failure that names the identity it was about. */
function keychainText(local: LocalErrorCode, label: string): string {
	if (local === "identity_missing") return `The identity “${label}” is not in your keychain any more. Choose another way to log in.`;
	if (local === "identity_key_missing") return `The saved key that “${label}” logs in with is not in your keychain any more. Choose another way to log in.`;
	const which = KEYCHAIN_PLACE[keychainStore.get().driver ?? "vault"];
	return `${which} could not be read just now, so “${label}” could not be fetched. Try again, or choose another way to log in.`;
}

/** The sentence for a chosen port that is another listed server's (`id`), naming it as the host list does. */
function portListedText(id: string): string {
	const listed = targetsStore.get().targets.find(target => (target.id ?? target.name) === id);
	return `This port of this host is “${listed?.name ?? id}”, another server in your list. Open it from the list, or choose another port.`;
}

/** Title and sentence for an error. */
export function describeError(error: SessionError): ErrorText {
	if (error.local === "access_refused") return { title: LOCAL_TEXT.access_refused.title, detail: refusalText(error.message) };
	if (keychainFailed(error) && error.message) return { title: LOCAL_TEXT[error.local!].title, detail: keychainText(error.local!, error.message) };
	if (error.local === "port_listed" && error.message) return { title: LOCAL_TEXT.port_listed.title, detail: portListedText(error.message) };
	if (error.local) return LOCAL_TEXT[error.local];
	const text = TEXT[error.code] ?? TEXT.error;
	if (error.code === "exited") {
		if (error.exitStatus === undefined) return text;
		return {
			title: text.title,
			detail: error.exitStatus === 0 ? "The remote shell exited normally." : `The remote shell exited with status ${error.exitStatus}.`,
		};
	}
	return text;
}

/** The client's own wording, when it adds something to the sentence (shown small, under it). */
export function technicalDetail(error: SessionError): string | null {
	if (error.local) return null;
	const message = error.message?.trim();
	if (!message || error.code === "closed" || error.code === "exited" || error.code === "cancelled") return null;
	return message;
}

/** One line for toasts and list rows: SFTP failures read best as the server's own reason. */
export function errorLine(value: unknown): string {
	const error = toSSHError(value);
	if (error.code === "sftp_failed" && error.message) return capitalize(error.message);
	const text = describeError(error);
	return error.code === "error" && error.message ? capitalize(error.message) : text.detail;
}

function capitalize(text: string): string {
	return text.charAt(0).toUpperCase() + text.slice(1);
}
