/**
 * The ways a tab can log in to its server, and which of them this deployment offers. The method is chosen per
 * connection (the "Connect as" menu of a host, the card of a login that was refused); nothing here holds a secret.
 */
import { certificatesFrom } from "../auth/signIn";
import type { Identity, IdentityInfo } from "./api";
import { identityStore, ownKeyStore, setIdentity, setOwnKey } from "./identity";

export type LoginMethod =
	/** The certificate the page gets from the certificate service after sign-in. Only where that is configured. */
	| "certificate"
	/** A private key the person imports, with its certificate and passphrase when it has them. */
	| "key"
	/** A password, and whatever else the server asks (a one-time code): typed when the connection wants it. */
	| "password";

export const LOGIN_LABEL: Record<LoginMethod, string> = {
	certificate: "Certificate from sign-in",
	key: "My key",
	password: "Password",
};

/** The methods on offer, the default first. */
export function loginMethods(signed: boolean = certificatesFrom() !== null): LoginMethod[] {
	return signed ? ["certificate", "key", "password"] : ["key", "password"];
}

/** What a connection uses when nothing else was chosen: the certificate from sign-in where there is one, else the imported key. */
export function defaultLogin(signed: boolean = certificatesFrom() !== null): LoginMethod {
	return signed ? "certificate" : "key";
}

/** A stored or passed-in value as a method this deployment offers; anything else is the default. */
export function loginFrom(value: unknown, signed: boolean = certificatesFrom() !== null): LoginMethod {
	const methods = loginMethods(signed);
	return methods.includes(value as LoginMethod) ? (value as LoginMethod) : methods[0];
}

/**
 * The key a "key" or "certificate" login signs with. Where certificates are signed for the person, the main identity
 * is that certificate and a key of their own is kept beside it; otherwise the imported identity is the only one.
 */
export function keyFor(method: "certificate" | "key"): { identity: Identity | null; info: IdentityInfo | null } {
	if (method === "key" && certificatesFrom()) return ownKeyStore.get();
	return identityStore.get();
}

/** Keeps a key the person imported where a "key" login finds it. */
export function importKey(identity: Identity, info: IdentityInfo): void {
	if (certificatesFrom()) setOwnKey(identity, info);
	else setIdentity(identity, info);
}
