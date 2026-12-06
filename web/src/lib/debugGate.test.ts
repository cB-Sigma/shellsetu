import { describe, expect, it } from "vitest";
import { debugAllowed } from "./debugGate";

describe("debugAllowed", () => {
	it("needs the query parameter", () => {
		for (const search of ["", "?", "?mock=1", "?nodebug=1", "?x=debug"]) {
			expect(debugAllowed(search, "localhost", true), search).toBe(false);
			expect(debugAllowed(search, "127.0.0.1", false), search).toBe(false);
		}
	});

	it("works on this machine in any build", () => {
		for (const hostname of ["localhost", "127.0.0.1", "[::1]"]) {
			for (const search of ["?debug", "?debug=1", "?a=b&debug"]) expect(debugAllowed(search, hostname, false), `${hostname}${search}`).toBe(true);
		}
	});

	it("does nothing on any other host in a production build", () => {
		for (const hostname of ["ssh.internal.example", "localhost.evil.example", "127.0.0.1.evil.example", "127.0.0.2", "10.0.0.5", "evil-localhost", "", "LOCALHOST.example", "[::2]", "0.0.0.0"]) {
			expect(debugAllowed("?debug=1", hostname, false), hostname).toBe(false);
		}
	});

	it("works on any host in a development build", () => {
		expect(debugAllowed("?debug", "dev-box.lan", true)).toBe(true);
	});
});
