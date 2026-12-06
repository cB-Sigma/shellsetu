package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// The AI suggestion settings' names (docs/GUIDE.md, "AI suggestions").
const (
	keyAIProvider           = "AI_PROVIDER"
	keyAIURL                = "AI_API_URL"
	keyAIKey                = "AI_API_KEY"
	keyAIKeyFile            = "AI_API_KEY_FILE"
	keyAIModel              = "AI_MODEL"
	keyAIDisplayName        = "AI_DISPLAY_NAME"
	keyAIKinds              = "AI_KINDS"
	keyAITimeout            = "AI_TIMEOUT_S"
	keyAIEffort             = "AI_EFFORT"
	keyAIInferenceGeo       = "AI_INFERENCE_GEO"
	keyAIRefusalFallback    = "AI_REFUSAL_FALLBACK"
	keyAIRatePerHour        = "AI_RATE_PER_HOUR"
	keyAITokensPerDay       = "AI_TOKENS_PER_DAY"
	keyAITokensPerDayTotal  = "AI_TOKENS_PER_DAY_TOTAL"
	keyAIMaxInputBytes      = "AI_MAX_INPUT_BYTES"
	keyAIAllowWithoutSignIn = "AI_ALLOW_WITHOUT_SIGN_IN"
)

// aiSettings are the AI settings other than AI_PROVIDER: set without it, they are warned about and ignored.
var aiSettings = []string{
	keyAIURL, keyAIKey, keyAIKeyFile, keyAIModel, keyAIDisplayName, keyAIKinds, keyAITimeout, keyAIEffort, keyAIInferenceGeo,
	keyAIRefusalFallback, keyAIRatePerHour, keyAITokensPerDay, keyAITokensPerDayTotal, keyAIMaxInputBytes, keyAIAllowWithoutSignIn,
}

// The providers AI_PROVIDER names.
const (
	ProviderAnthropic = "anthropic"
	ProviderOpenAI    = "openai"
)

// The kinds of request a person can make (AI_KINDS).
const (
	AssistExplain = "explain"
	AssistCommand = "command"
)

// The defaults of the AI settings.
const (
	// DefaultAnthropicURL is the Anthropic API's base URL.
	DefaultAnthropicURL = "https://api.anthropic.com"
	// DefaultAnthropicModel is the model asked when AI_MODEL is not set with AI_PROVIDER=anthropic.
	DefaultAnthropicModel  = "claude-opus-5-5"
	defaultAITimeout       = 20
	maxAITimeout           = 60
	defaultAIEffort        = "low"
	defaultRatePerHour     = 30
	defaultTokensPerDay    = 200_000
	defaultTokensDayTotal  = 5_000_000
	defaultMaxInputBytes   = 8192
	maxMaxInputBytes       = 32768
	maxDisplayName         = 80
	aiOff                  = "AI suggestions are off: "
	aiMissingOrInvalid     = " is missing or invalid"
	anthropicFirstPartyAPI = "api.anthropic.com"
)

// Assist is the configuration of the AI suggestions (docs/GUIDE.md, "AI suggestions"): a provider the relay asks on a
// person's request. Config.Assist is nil when they are off, which is the default.
type Assist struct {
	// Provider is ProviderAnthropic or ProviderOpenAI (AI_PROVIDER).
	Provider string
	// URL is the provider's base URL without a trailing slash (AI_API_URL): the Anthropic API's by default; for
	// openai the part before /chat/completions (e.g. http://ollama:11434/v1).
	URL string
	// PlainHTTP is true when URL is http (only to a loopback or private address, or a cluster-internal name).
	PlainHTTP bool
	// Key is the provider's API key (AI_API_KEY or the file AI_API_KEY_FILE names); it may be empty for openai.
	Key Secret
	// Model is the model asked (AI_MODEL).
	Model string
	// DisplayName is what people are told the provider is, in the consent dialog (AI_DISPLAY_NAME).
	DisplayName string
	// Kinds are the kinds of request people may make, AssistExplain and AssistCommand (AI_KINDS).
	Kinds []string
	// Timeout bounds one request to the provider, its retry included (AI_TIMEOUT_S).
	Timeout time.Duration
	// Effort is the effort the anthropic provider is asked for (AI_EFFORT).
	Effort string
	// InferenceGeo is where anthropic runs inference (AI_INFERENCE_GEO); empty leaves it to the API.
	InferenceGeo string
	// RefusalFallback asks the anthropic API to serve a request its classifier declined with a fallback model
	// (AI_REFUSAL_FALLBACK; on by default for the first-party URL only).
	RefusalFallback bool
	// RatePerHour is how many requests one person may make in an hour on this instance (AI_RATE_PER_HOUR).
	RatePerHour int
	// TokensPerDay is how many tokens (input and output) one person may use in a day on this instance
	// (AI_TOKENS_PER_DAY); TokensPerDayTotal is the instance's cap for everyone together (AI_TOKENS_PER_DAY_TOTAL).
	TokensPerDay      int
	TokensPerDayTotal int
	// MaxInputBytes is the largest request taken; a larger one is refused, never cut (AI_MAX_INPUT_BYTES).
	MaxInputBytes int
	// AllowWithoutSignIn turns the suggestions on without a sign-in, with limits per client address
	// (AI_ALLOW_WITHOUT_SIGN_IN).
	AllowWithoutSignIn bool
}

var (
	aiModelName   = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,128}$`)
	inferenceGeo  = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	allowedEffort = map[string]bool{"low": true, "medium": true, "high": true, "xhigh": true, "max": true}
)

// assist reads the AI settings. Unset AI_PROVIDER: off, and nothing else is read. Set incompletely or wrongly: off,
// with a warning that names the variable; the rest of the service works as without it.
func (l *loader) assist() *Assist {
	provider := strings.ToLower(l.text(keyAIProvider))
	if provider == "" {
		if set := l.setOf(aiSettings); len(set) > 0 {
			l.warn(aiOff + keyAIProvider + " is not set; ignored: " + strings.Join(set, ", "))
		}
		return nil
	}
	if provider != ProviderAnthropic && provider != ProviderOpenAI {
		l.warn(aiOff + keyAIProvider + aiMissingOrInvalid + " (anthropic or openai)")
		return nil
	}
	a := &Assist{Provider: provider}
	if !l.assistEndpoint(a) || !l.assistKey(a) || !l.assistModel(a) || !l.assistKinds(a) {
		return nil
	}
	l.assistDisplayName(a)
	a.Timeout = time.Duration(l.ranged(keyAITimeout, defaultAITimeout, 1, maxAITimeout)) * time.Second
	a.RatePerHour = l.ranged(keyAIRatePerHour, defaultRatePerHour, 1, 1_000_000)
	a.TokensPerDay = l.ranged(keyAITokensPerDay, defaultTokensPerDay, 1, 1<<40)
	a.TokensPerDayTotal = l.ranged(keyAITokensPerDayTotal, defaultTokensDayTotal, 1, 1<<50)
	a.MaxInputBytes = l.ranged(keyAIMaxInputBytes, defaultMaxInputBytes, 256, maxMaxInputBytes)
	a.AllowWithoutSignIn = l.onOff(keyAIAllowWithoutSignIn, false)
	l.assistAnthropic(a)
	return a
}

// setOf is those of keys that are set, by name (never their values).
func (l *loader) setOf(keys []string) []string {
	var set []string
	for _, key := range keys {
		if l.text(key) != "" {
			set = append(set, key)
		}
	}
	return set
}

// assistEndpoint reads AI_API_URL: the Anthropic API by default, required for openai. https, or http to a loopback or
// private address or a name inside the cluster (an Ollama next to the relay), which is warned about.
func (l *loader) assistEndpoint(a *Assist) bool {
	value := strings.TrimRight(l.text(keyAIURL), "/")
	if value == "" && a.Provider == ProviderAnthropic {
		value = DefaultAnthropicURL
	}
	parsed, err := url.Parse(value)
	if value == "" || err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(value, " \t\r\n") {
		l.warn(aiOff + keyAIURL + aiMissingOrInvalid + " (an https URL without user, query or fragment)")
		return false
	}
	switch {
	case parsed.Scheme == "https":
	case parsed.Scheme == "http" && internalHost(parsed.Hostname()):
		a.PlainHTTP = true
		l.warn(keyAIURL + " is plain http: terminal text goes to the AI provider unencrypted; use it only on a network you trust")
	default:
		l.warn(aiOff + keyAIURL + aiMissingOrInvalid + " (https, or http only to a loopback or private address)")
		return false
	}
	a.URL = value
	return true
}

// internalHost: a loopback or private address, localhost, or a name that only resolves inside a cluster or network
// (no dot, or ending in .local, .internal or .svc and .cluster.local).
func internalHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsPrivate()
	}
	host = strings.ToLower(host)
	if host == "localhost" || (host != "" && !strings.Contains(host, ".") && net.ParseIP(host) == nil) {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".svc", ".cluster.local"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// assistKey reads AI_API_KEY or the file AI_API_KEY_FILE names (not both). It is required for anthropic and may be
// empty for openai (Ollama takes none). Neither the key nor the file's content is ever put into a warning.
func (l *loader) assistKey(a *Assist) bool {
	key := l.text(keyAIKey)
	file := l.text(keyAIKeyFile)
	switch {
	case key != "" && file != "":
		l.warn(aiOff + keyAIKey + " and " + keyAIKeyFile + " are both set; set one")
		return false
	case file != "":
		content, err := os.ReadFile(file)
		if err != nil {
			l.warn(aiOff + keyAIKeyFile + " can't be read")
			return false
		}
		key = strings.TrimSpace(string(content))
	}
	if strings.ContainsFunc(key, unicode.IsControl) || strings.ContainsAny(key, " ") {
		l.warn(aiOff + keyAIKey + aiMissingOrInvalid + " (it holds white space or a control character)")
		return false
	}
	if key == "" && a.Provider == ProviderAnthropic {
		l.warn(aiOff + keyAIKey + aiMissingOrInvalid + " (required for anthropic)")
		return false
	}
	a.Key = NewSecret(key)
	return true
}

func (l *loader) assistModel(a *Assist) bool {
	model := l.text(keyAIModel)
	if model == "" && a.Provider == ProviderAnthropic {
		model = DefaultAnthropicModel
	}
	if !aiModelName.MatchString(model) {
		l.warn(aiOff + keyAIModel + aiMissingOrInvalid)
		return false
	}
	a.Model = model
	return true
}

// assistKinds reads AI_KINDS: explain and command (the default is both). "fix" is not offered yet and is warned about.
func (l *loader) assistKinds(a *Assist) bool {
	value := strings.ToLower(l.text(keyAIKinds))
	if value == "" {
		value = AssistExplain + "," + AssistCommand
	}
	seen := map[string]bool{}
	for _, kind := range strings.Split(value, ",") {
		kind = strings.TrimSpace(kind)
		switch {
		case kind == "" || seen[kind]:
		case kind == AssistExplain || kind == AssistCommand:
			seen[kind] = true
			a.Kinds = append(a.Kinds, kind)
		default:
			l.warn(fmt.Sprintf("%s names %q, which is not offered (explain, command); left out", keyAIKinds, kind))
		}
	}
	if len(a.Kinds) == 0 {
		l.warn(aiOff + keyAIKinds + aiMissingOrInvalid + " (explain, command)")
		return false
	}
	return true
}

// assistDisplayName reads AI_DISPLAY_NAME, or makes one: "Anthropic (<model>)", "<host> (<model>)".
func (l *loader) assistDisplayName(a *Assist) {
	name := l.text(keyAIDisplayName)
	if name != "" && (len(name) > maxDisplayName || strings.ContainsFunc(name, unicode.IsControl)) {
		l.warn(keyAIDisplayName + " is longer than 80 characters or holds a control character; a name is made from the provider")
		name = ""
	}
	if name == "" {
		provider := "Anthropic"
		if a.Provider == ProviderOpenAI {
			parsed, _ := url.Parse(a.URL)
			provider = parsed.Hostname()
		}
		name = provider + " (" + a.Model + ")"
	}
	a.DisplayName = name
}

// assistAnthropic reads the settings that only the anthropic provider has, and warns about them for openai.
func (l *loader) assistAnthropic(a *Assist) {
	firstParty := false
	if parsed, err := url.Parse(a.URL); err == nil {
		firstParty = strings.EqualFold(parsed.Hostname(), anthropicFirstPartyAPI)
	}
	effort := strings.ToLower(l.text(keyAIEffort))
	geo := l.text(keyAIInferenceGeo)
	if a.Provider != ProviderAnthropic {
		for _, key := range []string{keyAIEffort, keyAIInferenceGeo, keyAIRefusalFallback} {
			if l.text(key) != "" {
				l.warn(key + " applies to AI_PROVIDER=anthropic only; ignored")
			}
		}
		return
	}
	if effort == "" {
		effort = defaultAIEffort
	}
	if !allowedEffort[effort] {
		l.warn(fmt.Sprintf("%s=%q is not low, medium, high, xhigh or max; using %s", keyAIEffort, effort, defaultAIEffort))
		effort = defaultAIEffort
	}
	a.Effort = effort
	if geo != "" && !inferenceGeo.MatchString(geo) {
		l.warn(keyAIInferenceGeo + " is not a region name (lowercase letters, digits, - and _); left to the API")
		geo = ""
	}
	a.InferenceGeo = geo
	a.RefusalFallback = l.onOff(keyAIRefusalFallback, firstParty)
}

// ranged reads a whole number between low and high; anything else is warned about and the fallback used.
func (l *loader) ranged(key string, fallback, low, high int) int {
	value := l.text(key)
	if value == "" {
		return fallback
	}
	n := l.int(key, fallback)
	if n < low || n > high {
		l.warn(fmt.Sprintf("%s=%q is not between %d and %d; using %d", key, value, low, high, fallback))
		return fallback
	}
	return n
}

// onOff reads on or off; anything else is warned about and the fallback used.
func (l *loader) onOff(key string, fallback bool) bool {
	switch value := strings.ToLower(l.text(key)); value {
	case "":
		return fallback
	case "on":
		return true
	case "off":
		return false
	default:
		l.warn(fmt.Sprintf("%s=%q is not on or off; using %s", key, value, map[bool]string{true: "on", false: "off"}[fallback]))
		return fallback
	}
}
