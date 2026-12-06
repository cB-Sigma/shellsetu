import { describe, expect, it } from "vitest";
import type { IdentityInfo } from "./api";
import { canConnect, certificateState, classifyKeyText, expiryLabel, expiryTone, formatTimeLeft, keyTypeLabel, meterStep, shortFingerprint } from "./identity";

const NOW = 1_800_000_000_000;
const nowSeconds = NOW / 1000;

function info(validAfter: number, validBefore: number): IdentityInfo {
	return {
		keyType: "ssh-ed25519",
		fingerprint: "SHA256:abc",
		publicKey: "ssh-ed25519 AAAA",
		certificate: { keyId: "alice", serial: "1", principals: ["root"], validAfter, validBefore, caFingerprint: "SHA256:ca", extensions: [] },
	};
}

describe("formatTimeLeft", () => {
	it("shows minutes, and seconds only when they matter", () => {
		expect(formatTimeLeft(23 * 60 + 40)).toBe("23m");
		expect(formatTimeLeft(4 * 60 + 12)).toBe("4m 12s");
		expect(formatTimeLeft(65)).toBe("1m 05s");
		expect(formatTimeLeft(45)).toBe("45s");
		expect(formatTimeLeft(3600)).toBe("1h 00m");
		expect(formatTimeLeft(3720)).toBe("1h 02m");
		expect(formatTimeLeft(3 * 86400)).toBe("3d");
		expect(formatTimeLeft(-5)).toBe("0s");
	});
});

describe("certificateState", () => {
	it("is valid with plenty of time left", () => {
		const state = certificateState(info(nowSeconds - 60, nowSeconds + 23 * 60), NOW);
		expect(state).toEqual({ state: "valid", secondsLeft: 23 * 60 });
		expect(expiryLabel(state)).toBe("Expires in 23m");
		expect(expiryTone(state)).toBe("ok");
		expect(canConnect(state)).toBe(true);
	});

	it("warns under five minutes", () => {
		const state = certificateState(info(nowSeconds - 60, nowSeconds + 299), NOW);
		expect(state.state).toBe("warning");
		expect(expiryLabel(state)).toBe("Expires in 4m 59s");
		expect(expiryTone(state)).toBe("warning");
		expect(canConnect(state)).toBe(true);
		expect(certificateState(info(0, nowSeconds + 300), NOW).state).toBe("valid");
	});

	it("is expired from the second it runs out, and blocks connecting", () => {
		const state = certificateState(info(nowSeconds - 3600, nowSeconds), NOW);
		expect(state).toEqual({ state: "expired", secondsAgo: 0 });
		expect(expiryLabel(state)).toBe("Expired just now");
		expect(expiryTone(state)).toBe("error");
		expect(canConnect(state)).toBe(false);
		expect(expiryLabel(certificateState(info(0, nowSeconds - 190), NOW))).toBe("Expired 3m 10s ago");
	});

	it("handles certificates that are not valid yet, never expire, or are absent", () => {
		const early = certificateState(info(nowSeconds + 120, nowSeconds + 3600), NOW);
		expect(early).toEqual({ state: "not_yet_valid", startsIn: 120 });
		expect(canConnect(early)).toBe(false);
		expect(expiryLabel(certificateState(info(0, 0), NOW))).toBe("Does not expire");
		const bare = certificateState({ keyType: "ssh-ed25519", fingerprint: "SHA256:abc", publicKey: "" }, NOW);
		expect(expiryLabel(bare)).toBe("No certificate");
		expect(canConnect(bare)).toBe(true);
		expect(certificateState(null, NOW).state).toBe("none");
	});
});

describe("classifyKeyText", () => {
	it("tells private keys, certificates and public keys apart", () => {
		expect(classifyKeyText("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY-----\n")).toBe("private_key");
		expect(classifyKeyText("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----")).toBe("private_key");
		expect(classifyKeyText("ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5 alice@laptop")).toBe("certificate");
		expect(classifyKeyText("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 alice@laptop")).toBe("public_key");
		expect(classifyKeyText("hello")).toBe("unknown");
	});
});

describe("labels", () => {
	it("names key types and shortens fingerprints", () => {
		expect(keyTypeLabel("ssh-ed25519")).toBe("ED25519");
		expect(keyTypeLabel("ssh-ed25519-cert-v01@openssh.com")).toBe("ED25519");
		expect(keyTypeLabel("ecdsa-sha2-nistp256")).toBe("ECDSA P-256");
		expect(keyTypeLabel("ssh-rsa")).toBe("RSA");
		expect(shortFingerprint("SHA256:" + "a".repeat(20) + "b".repeat(23), 6)).toBe("aaaaaa…bbbbbb");
		expect(shortFingerprint("SHA256:short")).toBe("short");
	});
});

describe("meterStep", () => {
	it("moves the certificate's meter about a pixel at a time: a 300th of the validity, at least a second", () => {
		expect(meterStep(5 * 60)).toBe(1);
		expect(meterStep(60 * 60)).toBe(12);
		expect(meterStep(16 * 60 * 60)).toBe(192);
		expect(meterStep(10)).toBe(1);
	});
});
