package accessapi_test

import (
	"context"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

const (
	sessionsPrefix = "/api/v1/web-ssh/sessions Bearer " + staticToken + " "
	// plainReport is the body of POST /sessions as it was before the certificate fields existed, byte for byte.
	plainReport = `{"sessionId":"` + sessionA + `","email":"` + ada + `","clientAddress":"` + device + `","targetId":"` + onlyPeer + `","relayInstance":"` + instance + `"`
	someSerial  = "18446744073709551615"
	someKey     = "SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE"
)

// field is one more string field of a JSON object, as it follows the others.
func field(name, value string) string {
	return `,"` + name + `":"` + value + `"`
}

// TestASessionReportCarriesTheCertificateOnlyWhenThereIsOne: without one the request is, byte for byte, the one a
// service has always been sent; with one, the two fields follow the others.
func TestASessionReportCarriesTheCertificateOnlyWhenThereIsOne(t *testing.T) {
	const serialField, fingerprintField = "certificateSerial", "certificateFingerprint"
	cases := []struct {
		name                string
		serial, fingerprint string
		want                string
	}{
		{"no certificate", "", "", ""},
		{"a certificate", someSerial, someKey, field(serialField, someSerial) + field(fingerprintField, someKey)},
		{"a serial of zero", "0", someKey, field(serialField, "0") + field(fingerprintField, someKey)},
		{"a serial alone", "7", "", field(serialField, "7")},
		{"a fingerprint alone", "", someKey, field(fingerprintField, someKey)},
	}
	for _, c := range cases {
		w := newStaticWorld(t)
		session := accessapi.Session{SessionID: sessionA, Person: who, TargetID: onlyPeer, RelayInstance: instance, CertificateSerial: c.serial, CertificateFingerprint: c.fingerprint}
		if err := w.client(t, staticToken).Open(context.Background(), session, onlyHost); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want := sessionsPrefix + plainReport + c.want + "}"
		if sent := w.requests.all(); len(sent) != 1 || sent[0] != want {
			t.Errorf("%s: sent %q, want %q", c.name, sent, want)
		}
		recorded := w.service.Sessions()
		if len(recorded) != 1 || recorded[0].CertificateSerial != c.serial || recorded[0].CertificateFingerprint != c.fingerprint {
			t.Errorf("%s: recorded %+v", c.name, recorded)
		}
	}
}
