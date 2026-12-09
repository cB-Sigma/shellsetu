package config

import (
	"net/url"
	"strings"
	"time"
)

// Policy is the external policy decision point (POLICY_*; docs/GUIDE.md, "External policy (AuthZEN / OPA)"): asked,
// after the relay's own rules have allowed it, whether an access token may be issued, a session started or a
// certificate signed. It can only narrow: anything but an explicit yes is a refusal.
type Policy struct {
	// Protocol is PolicyAuthZEN or PolicyOPA, from POLICY_DECISION_POINT's prefix.
	Protocol string
	// URL is where a decision is asked for: the AuthZEN evaluation endpoint (the PDP's URL with
	// /access/v1/evaluation), or OPA's /v1/data/<path> as given.
	URL string
	// Timeout bounds one decision (POLICY_TIMEOUT, default 2s, at most 10s).
	Timeout time.Duration
	// CacheTTL is how long a yes is remembered (POLICY_CACHE_TTL, default and at most 60s; 0 remembers nothing).
	CacheTTL time.Duration
	// Token, when set, is sent as a bearer token to the decision point (POLICY_TOKEN_FILE). Never logged.
	Token string
	// SubjectKey is the HMAC-SHA256 key people's subject IDs are made with (POLICY_SUBJECT_KEY); nil with plain
	// subjects. Never logged.
	SubjectKey []byte
	// PlainSubjects sends people's relay user IDs as they are (POLICY_SUBJECT=plain); PlainEmails lets an ID that
	// reads as an e-mail address be sent too (POLICY_SUBJECT_EMAILS=on, with plain only).
	PlainSubjects bool
	PlainEmails   bool
}

// The protocols a policy decision point speaks (POLICY_DECISION_POINT=<protocol>:<url>).
const (
	PolicyAuthZEN = "authzen"
	PolicyOPA     = "opa"
)

// The policy settings.
const (
	keyPolicyPoint         = "POLICY_DECISION_POINT"
	keyPolicyTimeout       = "POLICY_TIMEOUT"
	keyPolicyCacheTTL      = "POLICY_CACHE_TTL"
	keyPolicyTokenFile     = "POLICY_TOKEN_FILE"
	keyPolicySubject       = "POLICY_SUBJECT"
	keyPolicySubjectKey    = "POLICY_SUBJECT_KEY"
	keyPolicySubjectEmails = "POLICY_SUBJECT_EMAILS"
	policyOff              = ": the external policy is off until it is fixed"
	policySubjectPlain     = "plain"
	// AuthZENEvaluationPath is the AuthZEN 1.0 Access Evaluation endpoint's default path, under the PDP's URL.
	AuthZENEvaluationPath = "/access/v1/evaluation"
	// opaDataPath starts every OPA Data API URL.
	opaDataPath = "/v1/data/"
)

// Bounds of the policy settings.
const (
	DefaultPolicyTimeout  = 2 * time.Second
	MaxPolicyTimeout      = 10 * time.Second
	minPolicyTimeout      = 100 * time.Millisecond
	DefaultPolicyCacheTTL = time.Minute
	// MinPolicySubjectKey is the shortest key people's subject IDs are made with, in bytes.
	MinPolicySubjectKey = 32
	// policyFileLimit bounds the token and key files.
	policyFileLimit = 4 << 10
	// ownerOnlyForbidden are the permission bits a policy secret file must not have: any for its group or others.
	ownerOnlyForbidden = 0o077
)

// policyKeys mean nothing without POLICY_DECISION_POINT.
var policyKeys = []string{keyPolicyTimeout, keyPolicyCacheTTL, keyPolicyTokenFile, keyPolicySubject, keyPolicySubjectKey, keyPolicySubjectEmails}

// policy reads the external policy decision point for cfg, whose sign-in is read already: nil when unset, and nil
// with each problem warned about when it cannot be used.
func (l *loader) policy(cfg Config) *Policy {
	if l.text(keyPolicyPoint) == "" {
		if l.anySet(policyKeys) {
			l.warn("POLICY_* settings are set but " + keyPolicyPoint + " is not: they do nothing")
		}
		return nil
	}
	problems := &problemList{}
	if cfg.Access.Mode != AccessOn {
		problems.add("%s needs sign-in (OIDC_*): only signed-in people and agents are asked about", keyPolicyPoint)
	}
	p := &Policy{Timeout: l.duration(keyPolicyTimeout, DefaultPolicyTimeout, minPolicyTimeout, MaxPolicyTimeout, problems),
		CacheTTL: l.duration(keyPolicyCacheTTL, DefaultPolicyCacheTTL, 0, DefaultPolicyCacheTTL, problems)}
	p.Protocol, p.URL = l.policyPoint(problems)
	p.Token = l.policySecret(keyPolicyTokenFile, l.text(keyPolicyTokenFile), 1, problems)
	l.policySubjects(p, problems)
	if len(problems.found) > 0 {
		for _, problem := range problems.found {
			l.warn(problem + policyOff)
		}
		return nil
	}
	return p
}

// policyPoint reads POLICY_DECISION_POINT: authzen:<url> (the PDP's URL, under which the evaluation endpoint is) or
// opa:<url> (OPA's /v1/data/<path>). https, or http on loopback for development; no query or fragment.
func (l *loader) policyPoint(problems *problemList) (string, string) {
	value := l.text(keyPolicyPoint)
	protocol, address, _ := strings.Cut(value, ":")
	parsed, err := url.Parse(address)
	switch {
	case protocol != PolicyAuthZEN && protocol != PolicyOPA:
		problems.add("%s=%q is not authzen:<https URL> or opa:<https URL>", keyPolicyPoint, value)
	case err != nil || !validServiceURL(address):
		problems.add("%s=%q is not an https URL (http only on loopback), without query or fragment", keyPolicyPoint, value)
	case protocol == PolicyOPA && (!strings.HasPrefix(parsed.Path, opaDataPath) || len(parsed.Path) == len(opaDataPath) || strings.HasSuffix(parsed.Path, "/")):
		problems.add("%s=%q is not OPA's Data API: opa:<https URL>%s<path to a boolean rule>", keyPolicyPoint, value, opaDataPath)
	case protocol == PolicyAuthZEN:
		return protocol, strings.TrimRight(address, "/") + AuthZENEvaluationPath
	default:
		return protocol, address
	}
	return "", ""
}

// policySubjects reads how people are named to the decision point: by default an HMAC-SHA256 of their relay user ID
// under POLICY_SUBJECT_KEY; with POLICY_SUBJECT=plain the ID itself, an e-mail address only with
// POLICY_SUBJECT_EMAILS=on.
func (l *loader) policySubjects(p *Policy, problems *problemList) {
	switch subject := l.text(keyPolicySubject); subject {
	case "", "hmac":
		p.SubjectKey = []byte(l.policySecret(keyPolicySubjectKey, l.policyKeyFile(problems), MinPolicySubjectKey, problems))
		if len(p.SubjectKey) == 0 {
			p.SubjectKey = nil
		}
		if l.text(keyPolicySubjectEmails) != "" {
			l.warn(keyPolicySubjectEmails + " does nothing without " + keyPolicySubject + "=plain: HMACs are sent, never e-mail addresses")
		}
	case policySubjectPlain:
		p.PlainSubjects = true
		p.PlainEmails = l.policyEmails(problems)
		if l.text(keyPolicySubjectKey) != "" {
			l.warn(keyPolicySubjectKey + " does nothing with " + keyPolicySubject + "=plain")
		}
	default:
		problems.add("%s=%q is not hmac or plain", keyPolicySubject, subject)
	}
}

// policyEmails reads POLICY_SUBJECT_EMAILS: on or off (unset).
func (l *loader) policyEmails(problems *problemList) bool {
	switch value := l.text(keyPolicySubjectEmails); value {
	case "on":
		return true
	case "", "off":
		return false
	default:
		problems.add("%s=%q is not on or off", keyPolicySubjectEmails, value)
		return false
	}
}

// policyKeyFile is the path in POLICY_SUBJECT_KEY (file:<path>), required with HMAC subjects. A key service holds
// keys that sign, not keys the relay can compute an HMAC with on every request: only a file is read.
func (l *loader) policyKeyFile(problems *problemList) string {
	value := l.required(keyPolicySubjectKey, problems)
	if value == "" {
		return ""
	}
	source, path, _ := strings.Cut(value, ":")
	if source != KeySourceFile || path == "" {
		problems.add("%s is not file:<path>: the HMAC key is read from a file (mount it from your secret store), not a key service", keyPolicySubjectKey)
		return ""
	}
	return path
}

// policySecret reads a secret file of key's (owner-only, at most policyFileLimit bytes), trimmed of surrounding
// white space, of at least minimum bytes. Empty when path is; never logged.
func (l *loader) policySecret(key, path string, minimum int, problems *problemList) string {
	if path == "" {
		return ""
	}
	contents, problem := readRegularFileMode(path, policyFileLimit, ownerOnlyForbidden)
	secret := strings.TrimSpace(string(contents))
	switch {
	case problem != "":
		problems.add("%s %s", key, problem)
	case len(secret) < minimum:
		problems.add("%s holds less than %d bytes (white space around it is not counted)", key, minimum)
	default:
		return secret
	}
	return ""
}
