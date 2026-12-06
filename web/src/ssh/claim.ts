/**
 * What a connection tells the relay about the certificate it logs in with (api.ts, CertificateClaim): the serial and
 * the fingerprint of the certificate's public key, taken from what the SSH client read out of the identity. Nothing
 * here touches the identity itself.
 */
import type { CertificateClaim } from "../api";
import type { IdentityInfo } from "./api";

/** The largest serial a certificate can have: an unsigned 64-bit number. */
const LARGEST_SERIAL = 18446744073709551615n;

/** A serial in canonical decimal ("0", or digits without a leading zero), as the SSH client gives it and the relay takes it. */
function isSerial(text: string): boolean {
	return /^(0|[1-9]\d{0,19})$/.test(text) && BigInt(text) <= LARGEST_SERIAL;
}

/** A fingerprint as OpenSSH prints it. */
function isFingerprint(text: string): boolean {
	return /^SHA256:[A-Za-z0-9+/]{43}$/.test(text);
}

/**
 * The claim for an identity: null for a key without a certificate (and when nothing is known of the identity). The
 * fingerprint is the identity's own: a certificate is issued for one key, and the SSH client refuses a certificate
 * that is not for the identity's key, so the key's fingerprint is the fingerprint of the certificate's public key.
 * Should the client ever describe a certificate in another form than the relay takes, nothing is claimed: a missing
 * claim costs a line in a record, a refused ticket would cost the connection.
 */
export function certificateClaim(info: IdentityInfo | null | undefined): CertificateClaim | null {
	if (!info?.certificate) return null;
	const { serial } = info.certificate;
	if (typeof serial !== "string" || !isSerial(serial) || !isFingerprint(info.fingerprint)) return null;
	return { certificateSerial: serial, certificateFingerprint: info.fingerprint };
}

/** Whether two claims say the same (two that say nothing do). */
export function sameClaim(a: CertificateClaim | null, b: CertificateClaim | null): boolean {
	return a?.certificateSerial === b?.certificateSerial && a?.certificateFingerprint === b?.certificateFingerprint;
}
