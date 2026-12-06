/**
 * The identity connections use (private key + certificate): imported by the person, or made in the tab and signed
 * after sign-in (auth/certificate.ts). It lives in this module's memory only: nothing here touches localStorage,
 * sessionStorage or IndexedDB, and a reload forgets it.
 */
import { createStore } from "../lib/store";
import type { Identity, IdentityInfo } from "./api";

/** Where an identity came from: the person imported it, or the page had it signed at sign-in. */
export type IdentitySource = "imported" | "signed";

export interface IdentityState {
	identity: Identity | null;
	info: IdentityInfo | null;
	source: IdentitySource | null;
}

export const identityStore = createStore<IdentityState>({ identity: null, info: null, source: null });

export function setIdentity(identity: Identity, info: IdentityInfo, source: IdentitySource = "imported"): void {
	identityStore.set({ identity, info, source });
}

export function clearIdentity(): void {
	identityStore.set({ identity: null, info: null, source: null });
}

/**
 * A key the person imports to log in with where the service signs certificates ("My key" instead of "Certificate
 * from sign-in"). The store above then holds the signed pair, so this one is kept beside it, in memory the same way.
 * Without signed certificates an imported key is simply the identity above and this stays empty.
 */
export const ownKeyStore = createStore<Pick<IdentityState, "identity" | "info">>({ identity: null, info: null });

export function setOwnKey(identity: Identity, info: IdentityInfo): void {
	ownKeyStore.set({ identity, info });
}

export function clearOwnKey(): void {
	ownKeyStore.set({ identity: null, info: null });
}

/** Under this many seconds the countdown turns warning-coloured. */
export const EXPIRY_WARNING_SECONDS = 5 * 60;

export type CertificateState =
	/** A bare key, no certificate. */
	| { state: "none" }
	/** validBefore is 0: never expires. */
	| { state: "forever" }
	| { state: "not_yet_valid"; startsIn: number }
	| { state: "valid" | "warning"; secondsLeft: number }
	| { state: "expired"; secondsAgo: number };

export function certificateState(info: IdentityInfo | null, nowMs: number): CertificateState {
	const certificate = info?.certificate;
	if (!certificate) return { state: "none" };
	const now = Math.floor(nowMs / 1000);
	if (certificate.validAfter > 0 && now < certificate.validAfter) return { state: "not_yet_valid", startsIn: certificate.validAfter - now };
	if (certificate.validBefore === 0) return { state: "forever" };
	const left = certificate.validBefore - now;
	if (left <= 0) return { state: "expired", secondsAgo: 0 - left };
	return { state: left < EXPIRY_WARNING_SECONDS ? "warning" : "valid", secondsLeft: left };
}

/** Whether a connection may be started with this identity right now. */
export function canConnect(state: CertificateState): boolean {
	return state.state !== "expired" && state.state !== "not_yet_valid";
}

/** 1380 → "23m", 252 → "4m 12s", 45 → "45s", 3720 → "1h 02m". Seconds only show when they matter. */
export function formatTimeLeft(seconds: number): string {
	const total = Math.max(0, Math.floor(seconds));
	if (total < 60) return `${total}s`;
	const minutes = Math.floor(total / 60);
	if (total < EXPIRY_WARNING_SECONDS) return `${minutes}m ${String(total % 60).padStart(2, "0")}s`;
	if (minutes < 60) return `${minutes}m`;
	const hours = Math.floor(minutes / 60);
	if (hours < 48) return `${hours}h ${String(minutes % 60).padStart(2, "0")}m`;
	return `${Math.floor(hours / 24)}d`;
}

/** The line shown on the identity card and in the status bar. */
export function expiryLabel(state: CertificateState): string {
	switch (state.state) {
		case "none":
			return "No certificate";
		case "forever":
			return "Does not expire";
		case "not_yet_valid":
			return `Valid in ${formatTimeLeft(state.startsIn)}`;
		case "expired":
			return state.secondsAgo < 60 ? "Expired just now" : `Expired ${formatTimeLeft(state.secondsAgo)} ago`;
		default:
			return `Expires in ${formatTimeLeft(state.secondsLeft)}`;
	}
}

export type Tone = "neutral" | "ok" | "warning" | "error";

export function expiryTone(state: CertificateState): Tone {
	switch (state.state) {
		case "valid":
		case "forever":
			return "ok";
		case "warning":
			return "warning";
		case "expired":
		case "not_yet_valid":
			return "error";
		default:
			return "neutral";
	}
}

export type PastedKind = "private_key" | "certificate" | "public_key" | "unknown";

/** Tells a private key from a certificate by its text, so files can be dropped or pasted in any order. */
export function classifyKeyText(text: string): PastedKind {
	const trimmed = text.trim();
	if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(trimmed)) return "private_key";
	if (/^[a-z0-9@.-]+-cert-v\d+@openssh\.com\s+[A-Za-z0-9+/=]+/.test(trimmed)) return "certificate";
	if (/^(ssh-|ecdsa-|sk-)[a-z0-9@.-]+\s+[A-Za-z0-9+/=]+/.test(trimmed)) return "public_key";
	return "unknown";
}

/** "SHA256:abcdef…" split for display: the scheme small, the hash in monospace. */
export function shortFingerprint(fingerprint: string, keep = 12): string {
	const hash = fingerprint.replace(/^SHA256:/, "");
	return hash.length <= keep * 2 + 1 ? hash : `${hash.slice(0, keep)}…${hash.slice(-keep)}`;
}

/** "ssh-ed25519" → "ED25519": the short name people use for a key type. */
export function keyTypeLabel(type: string): string {
	const plain = type.replace(/-cert-v\d+@openssh\.com$/, "");
	if (plain === "ssh-ed25519") return "ED25519";
	if (plain === "ssh-rsa" || plain.startsWith("rsa-sha2")) return "RSA";
	const curve = /^ecdsa-sha2-nistp(\d+)$/.exec(plain);
	if (curve) return `ECDSA P-${curve[1]}`;
	if (plain.startsWith("sk-ssh-ed25519")) return "ED25519-SK";
	if (plain.startsWith("sk-ecdsa")) return "ECDSA-SK";
	return plain;
}

/**
 * How often the certificate's meter moves, in seconds: a 300th of the certificate's validity (at most about a pixel
 * of the bar), at least every second. A bar that moves a pixel at a time looks the same as one that glides, and the
 * page lays out (and draws a frame) only when it moves.
 */
export function meterStep(validitySeconds: number): number {
	return Math.max(1, Math.ceil(validitySeconds / 300));
}
