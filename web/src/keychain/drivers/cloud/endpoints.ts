/**
 * The end-to-end suite's relay (scripts/e2e/server) tells the page a cloud keychain's `testEndpoint`, the address of
 * its fake AWS or Google on the loopback interface, in place of the real endpoints. The page takes it only when both
 * that address and the page itself are on loopback (http://127.0.0.1, http://[::1]): a page served under any other host
 * never sends an ID token or credentials to it, and a test endpoint anywhere else means no keychain at all, never the
 * real endpoints instead. The relay checks the same before it tells the page (internal/http, KeychainSettings), and no
 * setting of the production relay can set it.
 */
import { loopbackOrigin } from "../../../config";
import { KeychainError } from "../../errors";

const LOOPBACK: ReadonlySet<string> = new Set(["127.0.0.1", "[::1]"]);

/** The test endpoint's origin; a KeychainError "refused" when it may not be used by a page on `pageHost`. */
export function testOrigin(testEndpoint: string, pageHost: string | undefined): string {
	if (!loopbackOrigin(testEndpoint) || !pageHost || !LOOPBACK.has(pageHost)) throw new KeychainError("refused", "This service's keychain settings are not valid.");
	return new URL(testEndpoint).origin;
}
