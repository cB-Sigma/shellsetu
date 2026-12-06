package config

import (
	"net/url"
	"regexp"
	"strings"
)

// The certificate issuers the relay can sign with (CERT_ISSUER).
const (
	// IssuerVault signs with Vault's SSH secrets engine after a JWT login with the person's token (VAULT_*).
	IssuerVault = "vault"
	// IssuerOpenBao is IssuerVault against OpenBao, Vault's open-source fork: the same API and the same VAULT_*
	// settings, named "openbao" in the log and to the page. It is never inferred: CERT_ISSUER says it.
	IssuerOpenBao = "openbao"
	// IssuerStepCA signs with step-ca's OIDC provisioner, the person's ID token as the one-time token (STEP_CA_*).
	IssuerStepCA = "step-ca"
	// IssuerLocal signs with a CA key the relay holds itself (LOCAL_CA_*). It is never inferred: CERT_ISSUER says it.
	IssuerLocal = "local"
)

// StepCA is a step-ca the relay asks for certificates. The browser never talks to it: step-ca sends no CORS headers.
type StepCA struct {
	// URL is step-ca's address, https only (STEP_CA_URL).
	URL string
	// Provisioner names the OIDC provisioner, for logs and documentation (STEP_CA_PROVISIONER); step-ca itself picks
	// the provisioner from the token's issuer and audience.
	Provisioner string
	// RootFingerprint is the SHA-256 of step-ca's root certificate, in lowercase hex (STEP_CA_ROOT_FINGERPRINT). The
	// relay fetches the root once and trusts only it, as `step ca bootstrap` does.
	RootFingerprint string
	// Principals, when set, are asked for (STEP_CA_PRINCIPALS); empty leaves them to the provisioner.
	Principals []string
}

const (
	keyCertIssuer        = "CERT_ISSUER"
	keyStepURL           = "STEP_CA_URL"
	keyStepProvisioner   = "STEP_CA_PROVISIONER"
	keyStepFingerprint   = "STEP_CA_ROOT_FINGERPRINT"
	keyStepPrincipals    = "STEP_CA_PRINCIPALS"
	certIssuerChoiceHint = "set " + keyCertIssuer + " to " + IssuerVault + " or " + IssuerStepCA
)

// stepKeys are step-ca's settings and CERT_ISSUER: once any is set, sign-in is switched on like with VAULT_*.
var stepKeys = []string{keyCertIssuer, keyStepURL, keyStepProvisioner, keyStepFingerprint, keyStepPrincipals}

var rootFingerprintShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

// stepCA reads step-ca's settings; nil when none is set.
func (l *loader) stepCA(problems *problemList) *StepCA {
	if !l.anySet(stepKeys[1:]) {
		return nil
	}
	step := &StepCA{
		URL:             l.httpsURL(keyStepURL, problems),
		Provisioner:     l.text(keyStepProvisioner),
		RootFingerprint: strings.ToLower(strings.ReplaceAll(l.text(keyStepFingerprint), ":", "")),
	}
	switch {
	case step.RootFingerprint == "":
		problems.add(notSet, keyStepFingerprint)
	case !rootFingerprintShape.MatchString(step.RootFingerprint):
		problems.add("%s is not the SHA-256 of a certificate in hex (64 hex digits, as `step certificate fingerprint` prints it)", keyStepFingerprint)
		step.RootFingerprint = ""
	}
	if step.Provisioner != "" && !claimName.MatchString(step.Provisioner) {
		problems.add(keyStepProvisioner+"=%q is not a provisioner name", step.Provisioner)
	}
	if principals := l.text(keyStepPrincipals); principals != "" {
		if principalList.MatchString(principals) {
			step.Principals = strings.Split(principals, ",")
		} else {
			problems.add(keyStepPrincipals+"=%q is not a comma-separated list of names", principals)
		}
	}
	return step
}

// httpsURL reads a required https URL (never plain http, not even for localhost), without a trailing slash.
func (l *loader) httpsURL(key string, problems *problemList) string {
	value := l.required(key, problems)
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		problems.add("%s=%q is not an https URL (no query or fragment)", key, value)
		return ""
	}
	return strings.TrimRight(value, "/")
}

// certIssuer decides which issuer signs: CERT_ISSUER when set, else the one that is configured (Vault or step-ca;
// openbao and local are only ever chosen by name). Both configured
// without CERT_ISSUER, or CERT_ISSUER naming one that is not configured, is a broken configuration: the relay never
// guesses where certificates come from.
func (l *loader) certIssuer(vault *Vault, step *StepCA, tokenUse string, problems *problemList) string {
	chosen := strings.ToLower(l.text(keyCertIssuer))
	switch chosen {
	case "":
		chosen = inferIssuer(vault != nil, step != nil, problems)
	case IssuerVault, IssuerOpenBao:
		if vault == nil {
			problems.add("%s=%s but %s is not configured (%s)", keyCertIssuer, chosen, vaultProduct(chosen), keyVaultAddr)
		}
	case IssuerStepCA:
		if step == nil {
			problems.add("%s=%s but step-ca is not configured (%s)", keyCertIssuer, IssuerStepCA, keyStepURL)
		}
	case IssuerLocal:
	default:
		problems.add(keyCertIssuer+"=%q is not %s, %s, %s or %s", chosen, IssuerVault, IssuerOpenBao, IssuerStepCA, IssuerLocal)
		return ""
	}
	if chosen == IssuerStepCA && tokenUse != tokenUseID {
		problems.add("step-ca's OIDC provisioner takes the person's ID token: %s must be %s with %s", keyTokenUse, tokenUseID, IssuerStepCA)
	}
	return chosen
}

// vaultProduct is how a problem names the server behind VAULT_ADDR.
func vaultProduct(issuer string) string {
	if issuer == IssuerOpenBao {
		return "OpenBao"
	}
	return "Vault"
}

func inferIssuer(vault, step bool, problems *problemList) string {
	switch {
	case vault && step:
		problems.add("%s and %s are both set: %s", keyVaultAddr, keyStepURL, certIssuerChoiceHint)
		return ""
	case vault:
		return IssuerVault
	case step:
		return IssuerStepCA
	}
	return ""
}
