package config

import (
	"fmt"
	"regexp"
	"strings"
)

// GCPKeychain is where the GCP Secret Manager keychain is (KEYCHAIN_DRIVER=gcp; docs/KEYCHAIN.md, "GCP Secret
// Manager"). The page reaches Google itself: it exchanges the person's ID token at Google's STS through the workforce
// pool's provider for a short-lived access token, and keeps one secret, SecretPrefix + the hex SHA-256 of the
// subject, in Project. None of it is secret: the page is told all of it in /api/v1/config.
type GCPKeychain struct {
	// Project is the project ID that holds the secrets (KEYCHAIN_GCP_PROJECT).
	Project string
	// QuotaProject is the project the page's calls are billed to, an ID or a number (KEYCHAIN_GCP_QUOTA_PROJECT,
	// default Project).
	QuotaProject string
	// Pool and Provider are the workforce identity pool and its OIDC provider (KEYCHAIN_GCP_WORKFORCE_POOL,
	// KEYCHAIN_GCP_WORKFORCE_PROVIDER).
	Pool, Provider string
	// Location is the region of regional secrets (KEYCHAIN_GCP_LOCATION); empty for global secrets.
	Location string
	// SecretPrefix starts every person's secret ID (KEYCHAIN_GCP_SECRET_PREFIX, default "shellsetu-kc-").
	SecretPrefix string
	// SubjectClaim is the ID token claim that names the person, the one the provider maps to google.subject
	// (KEYCHAIN_GCP_SUBJECT_CLAIM, default "sub"; "oid" at Entra ID).
	SubjectClaim string
}

const (
	keyGCPProject      = "KEYCHAIN_GCP_PROJECT"
	keyGCPQuotaProject = "KEYCHAIN_GCP_QUOTA_PROJECT"
	keyGCPPool         = "KEYCHAIN_GCP_WORKFORCE_POOL"
	keyGCPProvider     = "KEYCHAIN_GCP_WORKFORCE_PROVIDER"
	keyGCPLocation     = "KEYCHAIN_GCP_LOCATION"
	keyGCPSecretPrefix = "KEYCHAIN_GCP_SECRET_PREFIX"
	keyGCPSubjectClaim = "KEYCHAIN_GCP_SUBJECT_CLAIM"
	// DefaultGCPSecretPrefix is KEYCHAIN_GCP_SECRET_PREFIX's default.
	DefaultGCPSecretPrefix = "shellsetu-kc-"
	// DefaultGCPSubjectClaim is KEYCHAIN_GCP_SUBJECT_CLAIM's default.
	DefaultGCPSubjectClaim = "sub"
	// gcpReserved starts the workforce pool and provider IDs Google keeps for itself.
	gcpReserved = "gcp-"
	gcpGlobal   = "global"
)

var (
	gcpKeys = []string{keyGCPProject, keyGCPQuotaProject, keyGCPPool, keyGCPProvider, keyGCPLocation, keyGCPSecretPrefix, keyGCPSubjectClaim}
	// A project ID: 6 to 30 lowercase letters, digits and hyphens, starting with a letter.
	gcpProject = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// A project number.
	gcpProjectNumber = regexp.MustCompile(`^[0-9]{1,20}$`)
	// Workforce pool and provider IDs, as Google allows them.
	gcpPool     = regexp.MustCompile(`^[a-z][a-z0-9-]{4,61}[a-z0-9]$`)
	gcpProvider = regexp.MustCompile(`^[a-z][a-z0-9-]{2,30}[a-z0-9]$`)
	// A region such as europe-west3: it becomes part of a host name (secretmanager.<region>.rep.googleapis.com).
	gcpLocation = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]{1,2}$`)
	// The start of a secret ID ([A-Za-z0-9_-]{1,255}), so that the ID with 64 hex digits is at most 128 characters.
	gcpSecretPrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	// A claim's name: the page reads it from the ID token.
	gcpClaim = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// keychainGCP reads the KEYCHAIN_GCP_* settings for KEYCHAIN_DRIVER=gcp. It returns nil, with a warning for each
// problem, when any of them is missing or invalid, or when the sign-in cannot give the page an ID token (no sign-in,
// or OIDC_TOKEN_USE=access_token): the page then has no keychain at all, never another one.
func (l *loader) keychainGCP(access Access) *GCPKeychain {
	settings := &GCPKeychain{
		Project: l.text(keyGCPProject), QuotaProject: l.text(keyGCPQuotaProject),
		Pool: l.text(keyGCPPool), Provider: l.text(keyGCPProvider), Location: l.text(keyGCPLocation),
		SecretPrefix: l.text(keyGCPSecretPrefix), SubjectClaim: l.text(keyGCPSubjectClaim),
	}
	settings.defaults()
	before := len(l.warnings)
	warn := func(format string, args ...any) {
		l.warnings = append(l.warnings, fmt.Sprintf(format, args...)+"; the page offers no keychain until it is fixed")
	}
	switch {
	case access.Mode != AccessOn:
		warn("%s=gcp needs sign-in (OIDC_ISSUER and the settings that go with it): the page exchanges the person's ID token at Google's STS", keyKeychainDriver)
	case access.SignIn.TokenUse != tokenUseID:
		warn("%s=gcp needs %s=%s: Google's STS takes the person's ID token", keyKeychainDriver, keyTokenUse, tokenUseID)
	}
	for _, problem := range settings.problems() {
		warn("%s", problem)
	}
	if len(l.warnings) != before {
		return nil
	}
	return settings
}

// defaults fills in what is left out: the quota project is the secrets' project, global is no location.
func (g *GCPKeychain) defaults() {
	if g.QuotaProject == "" {
		g.QuotaProject = g.Project
	}
	if g.Location == gcpGlobal {
		g.Location = ""
	}
	if g.SecretPrefix == "" {
		g.SecretPrefix = DefaultGCPSecretPrefix
	}
	if g.SubjectClaim == "" {
		g.SubjectClaim = DefaultGCPSubjectClaim
	}
}

// problems says what is wrong with each setting, one sentence each; none when all are valid.
func (g *GCPKeychain) problems() []string {
	checks := []struct {
		ok      bool
		key     string
		value   string
		meaning string
	}{
		{gcpProject.MatchString(g.Project), keyGCPProject, g.Project, "is not a project ID (6 to 30 lowercase letters, digits and hyphens, starting with a letter)"},
		{gcpProject.MatchString(g.QuotaProject) || gcpProjectNumber.MatchString(g.QuotaProject), keyGCPQuotaProject, g.QuotaProject, "is not a project ID or number"},
		{workforceID(gcpPool, g.Pool), keyGCPPool, g.Pool, "is not a workforce pool ID (6 to 63 lowercase letters, digits and hyphens; not gcp-…)"},
		{workforceID(gcpProvider, g.Provider), keyGCPProvider, g.Provider, "is not a workforce pool provider ID (4 to 32 lowercase letters, digits and hyphens; not gcp-…)"},
		{g.Location == "" || gcpLocation.MatchString(g.Location), keyGCPLocation, g.Location, "is not global or a region such as europe-west3"},
		{gcpSecretPrefix.MatchString(g.SecretPrefix), keyGCPSecretPrefix, g.SecretPrefix, "may hold only letters, digits, _ and - (at most 64, starting with a letter)"},
		{gcpClaim.MatchString(g.SubjectClaim), keyGCPSubjectClaim, g.SubjectClaim, "is not a claim name (letters, digits and _)"},
	}
	var problems []string
	for _, check := range checks {
		if !check.ok {
			problems = append(problems, fmt.Sprintf("%s=%q %s", check.key, check.value, check.meaning))
		}
	}
	return problems
}

// workforceID: a pool or provider ID in its pattern, and not one of Google's own (gcp-…).
func workforceID(pattern *regexp.Regexp, id string) bool {
	return pattern.MatchString(id) && !strings.HasPrefix(id, gcpReserved)
}

// ignoredGCP warns when KEYCHAIN_GCP_* settings are set but KEYCHAIN_DRIVER is not gcp: they switch nothing on.
func (l *loader) ignoredGCP() {
	for _, key := range gcpKeys {
		if l.text(key) != "" {
			l.warnings = append(l.warnings, fmt.Sprintf("%s is set but %s is not gcp; the KEYCHAIN_GCP_* settings are ignored", key, keyKeychainDriver))
			return
		}
	}
}
