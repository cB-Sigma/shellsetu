package httpapi

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"

	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// certificateClaim is what the page said about the OpenSSH user certificate a session will log in with: the
// certificate's serial number and the fingerprint of its public key, the two things sshd's own log names at login.
// Empty fields mean nothing was said (a password login, a key without a certificate).
//
// It is a claim, not a finding. The SSH connection is encrypted between the browser and the server, so the relay
// cannot see which certificate, if any, is presented inside it: these are the browser's words, checked here for
// their shape only and passed on as such. Whoever reads them matches them against the server's own login record,
// which is the evidence; a claim that matches no login there says only that the browser said so.
type certificateClaim struct {
	// serial is the certificate's unsigned 64-bit serial number in canonical decimal: "0", or digits without a
	// leading zero. One form only, so that it can be compared as text with what a server's log says.
	serial string
	// fingerprint is the fingerprint of the certificate's public key as OpenSSH prints it: "SHA256:" and 43
	// characters of unpadded base64.
	fingerprint string
	// verified is true when this relay process issued the certificate the claim names (serial and fingerprint) to
	// the same person, and it was valid when the ticket was asked for (certificates.go). It says the certificate
	// exists and is theirs; that the session logs in with it is still the browser's word.
	verified bool
}

// The refusals of a ticket request whose certificate fields are not of the shape above.
const (
	codeCertificateSerialInvalid      = "certificate_serial_invalid"
	codeCertificateFingerprintInvalid = "certificate_fingerprint_invalid"

	messageCertificateSerialInvalid      = "certificateSerial must be the certificate's serial number as a string of decimal digits without leading zeros: 0 to 18446744073709551615"
	messageCertificateFingerprintInvalid = "certificateFingerprint must be the fingerprint of the certificate's public key as OpenSSH prints it: SHA256: followed by 43 base64 characters, without padding"
)

// The log keys under which the "relay opened" line carries a claim.
const (
	keyCertSerial      = "cert_serial"
	keyCertFingerprint = "cert_fingerprint"
	keyCertVerified    = "cert_verified"
)

var (
	certificateSerialShape      = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
	certificateFingerprintShape = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

// validCertificateSerial reports whether text is an unsigned 64-bit number in canonical decimal: "0", or 1 to 20
// digits that do not start with a zero and are at most 18446744073709551615.
func validCertificateSerial(text string) bool {
	if !certificateSerialShape.MatchString(text) {
		return false
	}
	_, err := strconv.ParseUint(text, 10, 64)
	return err == nil
}

// optionalText reads an optional JSON string: absent and null are "not given"; given is false with ok true then.
// Anything that is not a string (a number, say) is not ok.
func optionalText(raw json.RawMessage) (text string, given, ok bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false, true
	}
	if json.Unmarshal(raw, &text) != nil {
		return "", true, false
	}
	return text, true, true
}

// claimFrom reads the two optional certificate fields of a ticket request. Each is judged by itself; one that is
// given but not of its shape (the empty string included) is refused with 400, and false is reported: nothing is
// issued for a request the relay could not pass on as it stands.
func claimFrom(w http.ResponseWriter, serial, fingerprint json.RawMessage) (certificateClaim, bool) {
	var claim certificateClaim
	text, given, ok := optionalText(serial)
	if !ok || (given && !validCertificateSerial(text)) {
		respond.Refusal(w, http.StatusBadRequest, codeCertificateSerialInvalid, messageCertificateSerialInvalid)
		return certificateClaim{}, false
	}
	claim.serial = text
	text, given, ok = optionalText(fingerprint)
	if !ok || (given && !certificateFingerprintShape.MatchString(text)) {
		respond.Refusal(w, http.StatusBadRequest, codeCertificateFingerprintInvalid, messageCertificateFingerprintInvalid)
		return certificateClaim{}, false
	}
	claim.fingerprint = text
	return claim, true
}

// logFields are the claim as log fields; none for what was not said.
func (c certificateClaim) logFields() []any {
	var fields []any
	if c.serial != "" {
		fields = append(fields, keyCertSerial, c.serial)
	}
	if c.fingerprint != "" {
		fields = append(fields, keyCertFingerprint, c.fingerprint)
	}
	if c.verified {
		fields = append(fields, keyCertVerified, true)
	}
	return fields
}
