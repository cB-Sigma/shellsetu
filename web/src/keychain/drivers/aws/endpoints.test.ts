import { describe, expect, it } from "vitest";
import { KeychainError } from "../../errors";
import { loopbackOrigin } from "../../../config";
import { endpointsOf } from "./endpoints";
import { FAKE_AWS } from "./fakeAws";

describe("the AWS keychain's endpoints", () => {
	it("are the region's own, wherever the page is, without a test endpoint", () => {
		for (const host of ["shell.example.com", "127.0.0.1", undefined]) {
			expect(endpointsOf(FAKE_AWS, host)).toEqual({ sts: "https://sts.eu-central-1.amazonaws.com/", secretsManager: "https://secretsmanager.eu-central-1.amazonaws.com/" });
		}
		expect(endpointsOf({ ...FAKE_AWS, testEndpoint: "" }, "shell.example.com").sts).toBe("https://sts.eu-central-1.amazonaws.com/");
	});

	it("are a loopback test endpoint only when the page is on loopback too", () => {
		expect(endpointsOf({ ...FAKE_AWS, testEndpoint: "http://127.0.0.1:4566" }, "127.0.0.1")).toEqual({ sts: "http://127.0.0.1:4566/sts/", secretsManager: "http://127.0.0.1:4566/secretsmanager/" });
		expect(endpointsOf({ ...FAKE_AWS, testEndpoint: "http://[::1]:4566/" }, "[::1]").secretsManager).toBe("http://[::1]:4566/secretsmanager/");
	});

	it("are none (a refusal, never AWS's instead) for a test endpoint a production page could be sent to", () => {
		const refused = (testEndpoint: string, host = "127.0.0.1") => {
			try {
				endpointsOf({ ...FAKE_AWS, testEndpoint }, host);
				return false;
			} catch (error) {
				return error instanceof KeychainError && error.reason === "refused";
			}
		};
		// A page served under its real host name: whatever the endpoint says.
		expect(refused("http://127.0.0.1:4566", "shell.example.com")).toBe(true);
		expect(refused("http://127.0.0.1:4566", "localhost")).toBe(true);
		for (const endpoint of ["https://attacker.example", "http://attacker.example:80", "http://localhost:4566", "http://127.0.0.2:4566", "http://127.0.0.1", "http://127.0.0.1:4566/path", "http://127.0.0.1:4566/?q", "http://u:p@127.0.0.1:4566", "http://127.0.0.1:4566#x", "https://127.0.0.1:4566", "http://0x7f.1:4566", "http://2130706433:4566", "not a url"]) {
			expect(refused(endpoint), endpoint).toBe(true);
		}
	});

	it("recognises loopback origins exactly", () => {
		expect(loopbackOrigin("http://127.0.0.1:1")).toBe(true);
		expect(loopbackOrigin("http://127.0.0.1.attacker.example:1")).toBe(false);
	});
});
