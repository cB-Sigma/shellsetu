package config

import (
	"bytes"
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
	// SubjectKey is the HMAC-SHA256 key people's subject IDs are made with (POLICY_SUBJECT_KEY): the file's bytes, less
	// one line end at their end; nil with plain subjects. Never logged.
	SubjectKey []byte
	// PlainSubjects sends people's relay user IDs as they are (POLICY_SUBJECT=plain); PlainEmails lets an ID that
	// reads as an e-mail address be sent too (POLICY_SUBJECT_EMAILS=on, with plain only).
	PlainSubjects bool
	PlainEmails   bool
	// Broken: POLICY_DECISION_POINT is set but the settings cannot be used. The policy then fails closed: every token,
	// session and certificate it would be asked about is refused, as with sign-in set incompletely. Problems say why.
	Broken   bool
	Problems []string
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
	policyBroken           = ": the external policy refuses every token, session and certificate until it is fixed"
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

// policy reads the external policy decision point for cfg, whose sign-in is read already: nil when unset, and Broken
// (each problem warned about) when it is set but cannot be used: it then fails closed, never off.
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
	p.Token = string(l.policySecret(keyPolicyTokenFile, l.text(keyPolicyTokenFile), 1, problems, bytes.TrimSpace))
	l.policySubjects(p, problems)
	if len(problems.found) > 0 {
		for _, problem := range problems.found {
			l.warn(problem + policyBroken)
		}
		return &Policy{Protocol: p.Protocol, URL: p.URL, Broken: true, Problems: problems.found}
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
	case protocol == PolicyAuthZEN && strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), AuthZENEvaluationPath):
		problems.add("%s=%q names the evaluation endpoint: give the PDP's URL, under which the relay posts to %s", keyPolicyPoint, value, AuthZENEvaluationPath)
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
		p.SubjectKey = l.policySecret(keyPolicySubjectKey, l.policyKeyFile(problems), MinPolicySubjectKey, problems, oneLineEnd)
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

// policySecret reads a secret file of key's (owner-only, at most policyFileLimit bytes) as trim leaves it, of at least
// minimum bytes. Nil when path is empty; never logged.
func (l *loader) policySecret(key, path string, minimum int, problems *problemList, trim func([]byte) []byte) []byte {
	if path == "" {
		return nil
	}
	contents, problem := readRegularFileMode(path, policyFileLimit, ownerOnlyForbidden)
	secret := trim(contents)
	switch {
	case problem != "":
		problems.add("%s %s", key, problem)
	case len(secret) < minimum:
		problems.add("%s holds less than %d bytes", key, minimum)
	default:
		return secret
	}
	return nil
}

// oneLineEnd is a key file's bytes without one line end at their end ("\n" or "\r\n"), if there is one: the key is
// the file's bytes, white space and all, as an editor or echo writes them.
func oneLineEnd(contents []byte) []byte {
	if trimmed, ok := bytes.CutSuffix(contents, []byte("\r\n")); ok {
		return trimmed
	}
	trimmed, _ := bytes.CutSuffix(contents, []byte("\n"))
	return trimmed
}
