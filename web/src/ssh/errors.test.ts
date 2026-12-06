import { describe, expect, it } from "vitest";
import type { SSHErrorCode } from "./api";
import { APIError } from "../api";
import { SignInError } from "../auth/tokens";
import { targetsStore } from "../targets";
import { ALL_ERROR_CODES, describeError, errorLine, FINAL_REFUSALS, loginRefused, needsIdentity, needsSignIn, preparationError, SessionFailure, technicalDetail, toSSHError } from "./errors";

// Fails to compile when a code is added to the contract without being listed here (and so without a sentence).
const EVERY_CODE: Record<SSHErrorCode, true> = {
	relay_unreachable: true,
	target_unreachable: true,
	not_ssh_server: true,
	handshake_failed: true,
	outdated_server: true,
	hostkey_rejected: true,
	auth_failed: true,
	password_refused: true,
	password_unavailable: true,
	auth_cancelled: true,
	passphrase_required: true,
	bad_passphrase: true,
	bad_identity: true,
	keepalive_timeout: true,
	connection_lost: true,
	exited: true,
	closed: true,
	sftp_failed: true,
	cancelled: true,
	access_ended: true,
	access_unknown: true,
	error: true,
};

describe("describeError", () => {
	it("has a title and a full sentence for every code in the contract", () => {
		const byName = (a: string, b: string) => a.localeCompare(b);
		expect([...ALL_ERROR_CODES].sort(byName)).toEqual(Object.keys(EVERY_CODE).sort(byName));
		for (const code of ALL_ERROR_CODES) {
			const text = describeError({ code, message: "" });
			expect(text.title.length, code).toBeGreaterThan(3);
			expect(text.detail, code).toMatch(/^[A-Z].*\.$/);
			expect(text.detail, code).not.toContain("_");
		}
	});

	it("falls back to a general sentence for a code it does not know", () => {
		expect(describeError({ code: "brand_new" as SSHErrorCode, message: "" }).title).toBe("Something went wrong");
	});

	it("says how the shell exited", () => {
		expect(describeError({ code: "exited", message: "", exitStatus: 0 }).detail).toBe("The remote shell exited normally.");
		expect(describeError({ code: "exited", message: "", exitStatus: 130 }).detail).toBe("The remote shell exited with status 130.");
		expect(describeError({ code: "exited", message: "" }).detail).toBe("The remote shell exited.");
	});

	it("says a server that offers only outdated algorithms needs updating, and keeps the client's words for the detail", () => {
		const error = { code: "outdated_server" as const, message: "old-box only offers outdated key exchange (diffie-hellman-group14-sha1), which is not secure enough" };
		expect(describeError(error)).toEqual({
			title: "Server's SSH is outdated",
			detail: "The server offers or accepts only outdated security built on SHA-1, which is no longer used. Its SSH server needs updating by whoever runs it; if it is your RSA key it refuses, an Ed25519 or ECDSA key may work.",
		});
		expect(technicalDetail(error)).toContain("diffie-hellman-group14-sha1");
	});

	it("never takes a failed handshake for an outdated server because of what its message says", () => {
		// The message of a failed handshake can carry the server's own words (a disconnect's description).
		const spoofed = { code: "handshake_failed" as const, message: "the SSH handshake with x failed: disconnect, reason 2: x only offers outdated key exchange (diffie-hellman-group14-sha1)" };
		expect(describeError(spoofed).title).toBe("SSH handshake failed");
	});

	it("explains problems found before connecting", () => {
		expect(describeError({ code: "auth_failed", message: "", local: "certificate_expired" }).title).toBe("Certificate expired");
		expect(describeError({ code: "bad_identity", message: "", local: "no_identity" }).title).toBe("No key imported");
	});
});

describe("toSSHError", () => {
	it("passes SSHError-shaped objects through and wraps everything else", () => {
		expect(toSSHError({ code: "auth_failed", message: "denied" })).toEqual({ code: "auth_failed", message: "denied" });
		expect(toSSHError(new Error("boom"))).toEqual({ code: "error", message: "boom" });
		expect(toSSHError("text")).toEqual({ code: "error", message: "text" });
		expect(toSSHError(undefined)).toEqual({ code: "error", message: "" });
		expect(toSSHError({ code: "closed" }).message).toBe("");
	});
});

describe("technicalDetail and errorLine", () => {
	it("keeps the client's wording for failures, not for ordinary endings", () => {
		expect(technicalDetail({ code: "auth_failed", message: "ssh: handshake failed" })).toBe("ssh: handshake failed");
		expect(technicalDetail({ code: "closed", message: "closed" })).toBeNull();
		expect(technicalDetail({ code: "auth_failed", message: "x", local: "certificate_expired" })).toBeNull();
	});

	it("shows SFTP failures as the server's reason", () => {
		expect(errorLine({ code: "sftp_failed", message: "permission denied" })).toBe("Permission denied");
		expect(errorLine({ code: "connection_lost", message: "eof" })).toBe("The connection dropped while the session was running.");
		expect(errorLine(new Error("disk full"))).toBe("Disk full");
	});
});

describe("preparationError", () => {
	it("passes on what the page found itself", () => {
		expect(preparationError(new SessionFailure({ code: "auth_failed", message: "", local: "certificate_expired" }))).toEqual({ code: "auth_failed", message: "", local: "certificate_expired" });
	});

	it("names the relay's refusals by their code", () => {
		for (const code of ["sign_in_required", "sign_in_unavailable", "misconfigured", "access_unavailable", "unknown_target", "relay_busy"] as const) {
			expect(preparationError(new APIError(503, "x", code))).toEqual({ code: "relay_unreachable", message: "", local: code });
		}
	});

	it("says which listed server a chosen port is, by its name, and that the relay keeps its own machine to the listed port", () => {
		targetsStore.patch({ targets: [{ id: "srv-2", name: "beside", host: "192.0.2.20", port: 2202 }] });
		const listed = preparationError(new APIError(409, "x", "listed_target", "", "srv-2"));
		expect(listed).toEqual({ code: "relay_unreachable", message: "srv-2", local: "port_listed" });
		expect(describeError(listed)).toEqual({ title: "Another server on this port", detail: "This port of this host is “beside”, another server in your list. Open it from the list, or choose another port." });
		expect(describeError({ ...listed, message: "gone" }).detail).toMatch(/“gone”/);
		const own = preparationError(new APIError(403, "x", "port_not_allowed"));
		expect(own).toEqual({ code: "relay_unreachable", message: "", local: "port_not_allowed" });
		expect(describeError(own).detail).toMatch(/only on the port it is listed on/);
		targetsStore.patch({ targets: [] });
	});

	it("keeps the reason for refusing, and words it", () => {
		const error = preparationError(new APIError(403, "no", "access_refused", "DEVICE_UNKNOWN"));
		expect(error).toEqual({ code: "relay_unreachable", message: "DEVICE_UNKNOWN", local: "access_refused" });
		expect(describeError(error).detail).toMatch(/not known on the private network/);
		expect(describeError({ ...error, message: "IDENTITY_MISMATCH" }).detail).toMatch(/registered to someone else/);
		expect(describeError({ ...error, message: "NOT_REACHABLE" }).detail).toMatch(/access rules/);
		for (const reason of ["SOMETHING_NEW", "constructor", "toString", "__proto__", "hasOwnProperty", ""]) {
			const text = describeError({ ...error, message: reason }).detail;
			expect(text, reason).toBe("You may not open a session to this server from this device.");
		}
		expect(technicalDetail(error)).toBeNull();
	});

	it("treats a lapsed sign-in as one, whoever noticed", () => {
		const want = { code: "relay_unreachable", message: "", local: "sign_in_required" };
		expect(preparationError(new SignInError("Your sign-in has expired."))).toEqual(want);
		expect(preparationError(new SignInError("The sign-in service could not be reached.", false))).toEqual({ code: "relay_unreachable", message: "", local: "sign_in_unavailable" });
		expect(preparationError(new APIError(401, "unauthorized"))).toEqual(want);
		expect(needsSignIn(want as never)).toBe(true);
	});

	it("leaves anything else as an unreachable relay, to be probed", () => {
		expect(preparationError(new TypeError("Failed to fetch"))).toEqual({ code: "relay_unreachable", message: "Failed to fetch" });
		expect(preparationError(new APIError(500, "boom"))).toEqual({ code: "relay_unreachable", message: "boom" });
		expect(preparationError("x")).toEqual({ code: "relay_unreachable", message: "" });
	});

	it("knows which refusals waiting does not change", () => {
		expect([...FINAL_REFUSALS].sort((a, b) => a.localeCompare(b))).toEqual(["access_refused", "misconfigured", "port_listed", "port_not_allowed", "sign_in_required", "unknown_target"]);
		expect(needsIdentity({ code: "error", message: "", local: "certificate_unavailable" })).toBe(true);
		expect(needsIdentity({ code: "relay_unreachable", message: "", local: "access_refused" })).toBe(false);
	});
});

describe("a login the server did not accept", () => {
	it("says what was refused, in words of its own for each way to log in", () => {
		expect(describeError({ code: "password_refused", message: "" })).toEqual({
			title: "Password refused",
			detail: "The server refused the password, or an answer to one of its questions, for this user. Check the user name and try again.",
		});
		expect(describeError({ code: "password_unavailable", message: "" }).title).toBe("No password login here");
		expect(describeError({ code: "auth_cancelled", message: "" }).title).toBe("Login not finished");
		// The key's own sentence is unchanged.
		expect(describeError({ code: "auth_failed", message: "" }).detail).toContain("refused your key or certificate");
	});

	it("is what the choice of another login is offered for, and nothing else is", () => {
		for (const code of ["auth_failed", "password_refused", "password_unavailable", "auth_cancelled"] as const) expect(loginRefused({ code, message: "" }), code).toBe(true);
		for (const code of ["relay_unreachable", "hostkey_rejected", "closed", "exited", "connection_lost", "bad_identity"] as const) expect(loginRefused({ code, message: "" }), code).toBe(false);
		// Found by the page before any server was asked: the identity is what needs fixing, not the method.
		expect(loginRefused({ code: "auth_failed", message: "", local: "certificate_expired" })).toBe(false);
		expect(loginRefused(null)).toBe(false);
	});
});
