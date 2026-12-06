/**
 * Where the AWS keychain's requests go: the region's own STS and Secrets Manager endpoints, always, in production.
 *
 * The end-to-end suite's relay tells the page `testEndpoint` instead, the address of its fake AWS on the loopback
 * interface, which only a loopback page uses (cloud/endpoints.ts).
 */
import type { AwsKeychainConfig } from "../../../config";
import { testOrigin } from "../cloud/endpoints";

export interface AwsEndpoints {
	sts: string;
	secretsManager: string;
}

/** The two endpoints for these settings; a KeychainError "refused" for a test endpoint that may not be used here. */
export function endpointsOf(settings: AwsKeychainConfig, pageHost: string | undefined = globalThis.location?.hostname): AwsEndpoints {
	const { region, testEndpoint } = settings;
	if (testEndpoint === undefined || testEndpoint === "") return { sts: `https://sts.${region}.amazonaws.com/`, secretsManager: `https://secretsmanager.${region}.amazonaws.com/` };
	const origin = testOrigin(testEndpoint, pageHost);
	return { sts: `${origin}/sts/`, secretsManager: `${origin}/secretsmanager/` };
}
