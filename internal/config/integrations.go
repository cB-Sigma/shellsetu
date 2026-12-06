package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/cb-sigma/shellsetu/internal/privacy"
)

// The settings' names.
const (
	keyLogClientAddress = "LOG_CLIENT_ADDRESS"
	keyWebhookURL       = "EVENTS_WEBHOOK_URL"
	keyWebhookSecret    = "EVENTS_WEBHOOK_SECRET"
	keyLogSearchURL     = "LOG_SEARCH_URL"
)

// Webhook is where the relay sends its session events (docs/WEBHOOKS.md).
type Webhook struct {
	// URL receives every event as a POST (EVENTS_WEBHOOK_URL): https, or http for localhost and 127.0.0.1.
	URL string
	// Secret signs every request when set (EVENTS_WEBHOOK_SECRET); unset, requests are not signed.
	Secret Secret
}

// clientAddressLog reads LOG_CLIENT_ADDRESS: full (the default), truncated or off. It applies to every log line and
// session event that carries a client address, never to what the access service is told. A value that is none of
// the three is warned about and read as off: a mistyped privacy setting writes less, not more.
func (l *loader) clientAddressLog() privacy.ClientAddress {
	value := l.text(keyLogClientAddress)
	mode, ok := privacy.Parse(value)
	if !ok {
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not %s, %s or %s; client addresses are left out of the log until it is fixed",
			keyLogClientAddress, value, privacy.ValueFull, privacy.ValueTruncated, privacy.ValueOff))
	}
	return mode
}

// webhook reads EVENTS_WEBHOOK_URL and EVENTS_WEBHOOK_SECRET; nil when no events are to be sent. A secret shorter
// than 32 characters is warned about and no events are sent. A URL that is not
// https (http for localhost and 127.0.0.1 only), carries a user name or password, or has a fragment is warned about
// and no events are sent: the webhook is an addition, so it never stops the relay from working. A secret without a
// URL is warned about and unused. Surrounding white space is not part of the secret, which is never logged.
func (l *loader) webhook() *Webhook {
	address := l.text(keyWebhookURL)
	secret := l.text(keyWebhookSecret)
	if address == "" {
		if secret != "" {
			l.warnings = append(l.warnings, keyWebhookSecret+" is set without "+keyWebhookURL+"; no events are sent")
		}
		return nil
	}
	if !validWebhookURL(address) {
		l.warnings = append(l.warnings, fmt.Sprintf("%s is not an https URL (http only for localhost and 127.0.0.1; no user, password or fragment); no events are sent", keyWebhookURL))
		return nil
	}
	if secret != "" && len(secret) < minWebhookSecret {
		// Fails closed, like a URL that does not fit: events signed with a guessable key would be worse than none.
		l.warnings = append(l.warnings, fmt.Sprintf("%s is shorter than %d characters (openssl rand -hex 32); no events are sent", keyWebhookSecret, minWebhookSecret))
		return nil
	}
	return &Webhook{URL: address, Secret: NewSecret(secret)}
}

// minWebhookSecret is the shortest EVENTS_WEBHOOK_SECRET taken: 32 characters, as openssl rand -hex 16 gives.
const minWebhookSecret = 32

// validWebhookURL: https, or http to this machine. A query is allowed (some receivers take their own token there).
func validWebhookURL(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || strings.ContainsAny(address, " \t\r\n") {
		return false
	}
	return parsed.Scheme == "https" || (parsed.Scheme == "http" && isLocalHostName(parsed.Hostname()))
}

// isLocalHostName: the names plain http is accepted for.
func isLocalHostName(host string) bool {
	return host == "localhost" || host == "127.0.0.1"
}

// LogSearchPlaceholders are the only placeholders a LOG_SEARCH_URL may hold. The page fills them for a session tab:
// the certificate serial, the server's address, the signed-in person, the session, and the start and end of the
// time to search (RFC 3339), each URL-encoded.
var LogSearchPlaceholders = map[string]bool{"serial": true, "host": true, "user": true, "session": true, "start": true, "end": true}

// placeholder is one {name} of a template.
var placeholder = regexp.MustCompile(`\{([^{}]*)\}`)

// logSearchURLLimit bounds LOG_SEARCH_URL: it is sent to every page.
const logSearchURLLimit = 4096

// logSearchURL reads LOG_SEARCH_URL, the template of a link to the session's logs in the operator's log search
// (docs/LOGS.md). Empty: the page shows no such link. A template that is not https (http only for localhost and
// 127.0.0.1), holds a placeholder outside LogSearchPlaceholders or a stray brace, or is longer than 4096 characters
// is warned about and not used.
func (l *loader) logSearchURL() string {
	template := l.text(keyLogSearchURL)
	if template == "" {
		return ""
	}
	if problem := logSearchProblem(template); problem != "" {
		l.warnings = append(l.warnings, fmt.Sprintf("%s %s; the page shows no log link until it is fixed", keyLogSearchURL, problem))
		return ""
	}
	return template
}

// logSearchProblem says what is wrong with a LOG_SEARCH_URL template; "" when nothing is.
func logSearchProblem(template string) string {
	if len(template) > logSearchURLLimit {
		return "is longer than 4096 characters"
	}
	for _, match := range placeholder.FindAllStringSubmatch(template, -1) {
		if !LogSearchPlaceholders[match[1]] {
			return fmt.Sprintf("has the placeholder {%s}; only {serial}, {host}, {user}, {session}, {start} and {end} are filled (write a literal brace as %%7B or %%7D)", match[1])
		}
	}
	filled := placeholder.ReplaceAllString(template, "x")
	if strings.ContainsAny(filled, "{} \t\r\n") {
		return "has a brace that is not part of a placeholder, or white space (write a literal brace as %7B or %7D)"
	}
	parsed, err := url.Parse(filled)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "is not a URL (no user or password in it)"
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !isLocalHostName(parsed.Hostname())) {
		return "is not https (http only for localhost and 127.0.0.1)"
	}
	// Filled with something else, the link must still go to the same place: no placeholder in the scheme or host.
	other, err := url.Parse(placeholder.ReplaceAllString(template, "y"))
	if err != nil || other.Scheme != parsed.Scheme || other.Host != parsed.Host {
		return "has a placeholder in its scheme or host: where the link goes must not depend on the session"
	}
	return ""
}
