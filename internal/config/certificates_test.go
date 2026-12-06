package config

import (
	"strings"
	"testing"
)

const (
	testStepURL         = "https://ca.example.com"
	testProvisioner     = "entra"
	testStepFingerprint = "8f2a3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809"
)

// signInOnly is the sign-in settings without any certificate issuer.
func signInOnly() map[string]string {
	return without(complete(), "VAULT_ADDR", "VAULT_JWT_ROLE", "VAULT_SSH_SIGN_PATH")
}

// withStep adds step-ca's settings.
func withStep(values map[string]string) map[string]string {
	values[keyStepURL] = testStepURL
	values[keyStepFingerprint] = testStepFingerprint
	return values
}

func withAll(values map[string]string, pairs ...string) map[string]string {
	for i := 0; i+1 < len(pairs); i += 2 {
		values[pairs[i]] = pairs[i+1]
	}
	return values
}

// TestCertificateIssuerInference covers every row of CERT_ISSUER's inference and its conflicts.
func TestCertificateIssuerInference(t *testing.T) {
	cases := []struct {
		name    string
		values  map[string]string
		issuer  string
		problem string
	}{
		{name: "neither configured: no issuer", values: signInOnly(), issuer: ""},
		{name: "Vault only: vault", values: complete(), issuer: IssuerVault},
		{name: "step-ca only: step-ca", values: withStep(signInOnly()), issuer: IssuerStepCA},
		{name: "both, no CERT_ISSUER: broken", values: withStep(complete()), problem: "VAULT_ADDR and STEP_CA_URL are both set: set CERT_ISSUER to vault or step-ca"},
		{name: "both, CERT_ISSUER=vault", values: with(withStep(complete()), keyCertIssuer, IssuerVault), issuer: IssuerVault},
		{name: "both, CERT_ISSUER=step-ca", values: with(withStep(complete()), keyCertIssuer, IssuerStepCA), issuer: IssuerStepCA},
		{name: "CERT_ISSUER in capitals", values: with(complete(), keyCertIssuer, "VAULT"), issuer: IssuerVault},
		{name: "CERT_ISSUER=vault without Vault", values: with(withStep(signInOnly()), keyCertIssuer, IssuerVault), problem: "CERT_ISSUER=vault but Vault is not configured"},
		{name: "CERT_ISSUER=step-ca without step-ca", values: with(complete(), keyCertIssuer, IssuerStepCA), problem: "CERT_ISSUER=step-ca but step-ca is not configured"},
		{name: "CERT_ISSUER=vault with nothing", values: with(signInOnly(), keyCertIssuer, IssuerVault), problem: "Vault is not configured"},
		{name: "CERT_ISSUER unknown", values: with(complete(), keyCertIssuer, "acme"), problem: `CERT_ISSUER="acme" is not vault, openbao, step-ca or local`},
		{name: "step-ca with access tokens", values: with(withStep(signInOnly()), "OIDC_TOKEN_USE", "access_token"), problem: "OIDC_TOKEN_USE must be id_token"},
		{name: "step-ca without sign-in", values: withStep(map[string]string{}), problem: "OIDC_ISSUER is not set"},
		{name: "CERT_ISSUER alone switches sign-in on", values: map[string]string{keyCertIssuer: "vault"}, problem: "OIDC_ISSUER is not set"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { checkIssuer(t, c.values, c.issuer, c.problem) })
	}
}

// checkIssuer loads values and checks the issuer chosen, or that the configuration is broken with problem.
func checkIssuer(t *testing.T, values map[string]string, issuer, problem string) {
	t.Helper()
	cfg, warnings := Load(env(values))
	access := cfg.Access
	if problem == "" {
		if access.Mode != AccessOn || access.CertIssuer != issuer || len(warnings) != 0 {
			t.Errorf("mode %v, issuer %q, warnings %q; want on with %q", access.Mode, access.CertIssuer, warnings, issuer)
		}
		return
	}
	if access.Mode != AccessBroken || !strings.Contains(strings.Join(access.Problems, "\n"), problem) {
		t.Errorf("mode %v, problems %q; want broken with %q", access.Mode, access.Problems, problem)
	}
}

// TestStepCASettings: what is read, and every value that is refused.
func TestStepCASettings(t *testing.T) {
	values := withAll(withStep(signInOnly()), keyStepProvisioner, testProvisioner, keyStepPrincipals, "root,deploy",
		keyStepURL, testStepURL+"/", keyStepFingerprint, strings.ToUpper(testStepFingerprint))
	cfg, warnings := Load(env(values))
	step := cfg.Access.StepCA
	if cfg.Access.Mode != AccessOn || len(warnings) != 0 || step == nil {
		t.Fatalf("mode %v, warnings %q, step %+v", cfg.Access.Mode, warnings, step)
	}
	if step.URL != testStepURL || step.RootFingerprint != testStepFingerprint || step.Provisioner != testProvisioner || strings.Join(step.Principals, ",") != "root,deploy" {
		t.Errorf("step-ca = %+v", step)
	}
	refused := []struct{ key, value, problem string }{
		{keyStepURL, "http://localhost:9000", "is not an https URL"},
		{keyStepURL, "https://ca.example.com/?x=1", "is not an https URL"},
		{keyStepFingerprint, "", "STEP_CA_ROOT_FINGERPRINT is not set"},
		{keyStepFingerprint, "abc", "is not the SHA-256 of a certificate"},
		{keyStepFingerprint, strings.Repeat("g", 64), "is not the SHA-256 of a certificate"},
		{keyStepProvisioner, "two words", "is not a provisioner name"},
		{keyStepPrincipals, "root,,deploy", "is not a comma-separated list"},
	}
	for _, r := range refused {
		checkIssuer(t, with(withStep(signInOnly()), r.key, r.value), "", r.problem)
	}
	// A provisioner name or principals alone switch step-ca on, and then its URL is missing.
	checkIssuer(t, with(signInOnly(), keyStepProvisioner, testProvisioner), "", "STEP_CA_URL is not set")
}
