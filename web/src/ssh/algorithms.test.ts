import { describe, expect, it } from "vitest";
import { algorithmsSummary, keyExchangeMark } from "./algorithms";
import type { SSHAlgorithms } from "./api";
import { algorithmsFor } from "./mock";

const classical: SSHAlgorithms = {
	keyExchange: "curve25519-sha256",
	postQuantum: false,
	hostKey: "rsa-sha2-512",
	clientToServer: { cipher: "aes128-ctr", mac: "hmac-sha2-256-etm@openssh.com" },
	serverToClient: { cipher: "aes256-ctr", mac: "hmac-sha2-256-etm@openssh.com" },
};

describe("agreed algorithms", () => {
	it("marks a hybrid key exchange post-quantum and names what was agreed", () => {
		const agreed = algorithmsFor("stage-server-1");
		expect(keyExchangeMark(agreed)).toBe("Post-quantum");
		expect(algorithmsSummary(agreed)).toBe(
			"Key exchange: mlkem768x25519-sha256 (post-quantum: a recording of this session can't be decrypted later by a quantum computer)\nHost key: ssh-ed25519\nCipher: aes128-gcm@openssh.com",
		);
	});

	it("marks any other key exchange classical, with each direction's cipher and MAC", () => {
		expect(keyExchangeMark(classical)).toBe("Classical");
		const summary = algorithmsSummary(classical).split("\n");
		expect(summary[0]).toMatch(/^Key exchange: curve25519-sha256 \(classical/);
		expect(summary[2]).toBe("Ciphers: aes128-ctr with hmac-sha2-256-etm@openssh.com (to the server), aes256-ctr with hmac-sha2-256-etm@openssh.com (from it)");
		expect(keyExchangeMark(algorithmsFor("legacy-box"))).toBe("Classical");
	});
});
