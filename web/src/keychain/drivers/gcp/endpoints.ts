/**
 * Where the GCP keychain's requests go: Google's STS (global, as workforce pools are) and Secret Manager, the global
 * endpoint or, for regional secrets, the region's own (`secretmanager.<location>.rep.googleapis.com`), in production.
 * The end-to-end suite's relay tells the page `testEndpoint` instead, its fake Google on the loopback interface, which
 * only a loopback page uses (cloud/endpoints.ts).
 */
import type { GcpKeychainConfig } from "../../../config";
import { testOrigin } from "../cloud/endpoints";

export interface GcpEndpoints {
	/** STS's token exchange. */
	sts: string;
	/** Secret Manager's API root, ending in "/v1". */
	secretManager: string;
}

/** The two endpoints for these settings; a KeychainError "refused" for a test endpoint that may not be used here. */
export function endpointsOf(settings: GcpKeychainConfig, pageHost: string | undefined = globalThis.location?.hostname): GcpEndpoints {
	const { location, testEndpoint } = settings;
	if (testEndpoint) {
		const origin = testOrigin(testEndpoint, pageHost);
		return { sts: `${origin}/sts/v1/token`, secretManager: `${origin}/secretmanager/v1` };
	}
	const host = location ? `secretmanager.${location}.rep.googleapis.com` : "secretmanager.googleapis.com";
	return { sts: "https://sts.googleapis.com/v1/token", secretManager: `https://${host}/v1` };
}

/** The secret's resource name: projects/<project>/[locations/<location>/]secrets/<id>. */
export function secretName(settings: GcpKeychainConfig, secretId: string): string {
	const where = settings.location ? `/locations/${settings.location}` : "";
	return `projects/${settings.project}${where}/secrets/${secretId}`;
}
