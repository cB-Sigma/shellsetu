import { describe, expect, it } from "vitest";
import { KeychainError } from "../../errors";
import { endpointsOf, secretName } from "./endpoints";
import { FAKE_GCP } from "./fakeGcp";

const SHELL = "shell.example.com";
const TEST = "http://127.0.0.1:4566";

describe("the GCP keychain's endpoints", () => {
	it("are Google's global STS and Secret Manager, or the region's own Secret Manager, wherever the page is", () => {
		for (const host of [SHELL, "127.0.0.1", undefined]) {
			expect(endpointsOf(FAKE_GCP, host)).toEqual({ sts: "https://sts.googleapis.com/v1/token", secretManager: "https://secretmanager.googleapis.com/v1" });
		}
		expect(endpointsOf({ ...FAKE_GCP, location: "europe-west3" }, SHELL)).toEqual({ sts: "https://sts.googleapis.com/v1/token", secretManager: "https://secretmanager.europe-west3.rep.googleapis.com/v1" });
		expect(secretName(FAKE_GCP, "kc-1")).toBe("projects/shellsetu-test/secrets/kc-1");
		expect(secretName({ ...FAKE_GCP, location: "europe-west3" }, "kc-1")).toBe("projects/shellsetu-test/locations/europe-west3/secrets/kc-1");
	});

	it("are a loopback test endpoint only when the page is on loopback too, and none (never Google's instead) otherwise", () => {
		expect(endpointsOf({ ...FAKE_GCP, testEndpoint: TEST }, "127.0.0.1")).toEqual({ sts: "http://127.0.0.1:4566/sts/v1/token", secretManager: "http://127.0.0.1:4566/secretmanager/v1" });
		const refused = (testEndpoint: string, host: string) => {
			try {
				endpointsOf({ ...FAKE_GCP, testEndpoint }, host);
				return false;
			} catch (error) {
				return error instanceof KeychainError && error.reason === "refused";
			}
		};
		expect(refused(TEST, SHELL)).toBe(true);
		expect(refused(TEST, "localhost")).toBe(true);
		for (const endpoint of ["https://attacker.example", "http://localhost:4566", "http://127.0.0.1:4566/path", "http://2130706433:4566"]) expect(refused(endpoint, "127.0.0.1"), endpoint).toBe(true);
	});
});
