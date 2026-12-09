package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	wagconfig "github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"golang.org/x/crypto/ssh"
)

// WAG is the relay's own authorization server for AI agents that present a Workload Authorization Grant
// (docs/GUIDE.md, "AI agents with WAG"): it exchanges a grant from a registered issuer for a short-lived access token
// of the relay's. Off (nil) unless WAG_ACCESS=on with sign-in, PUBLIC_HOST, a usable WAG_CONFIG and a relay signing
// key; any WAG setting that cannot be used leaves it off, never wider.
type WAG struct {
	// Issuer is the relay's issuer identifier: https://PUBLIC_HOST. Grants must name it (or TokenEndpoint) as aud.
	Issuer string
	// TokenEndpoint is where agents exchange grants: Issuer + WAGTokenPath.
	TokenEndpoint string
	// Registrations are the trusted grant issuers (WAG_CONFIG's "registrations"), each in oauth-wag's shared JSON
	// shape: issuer, keys, tenant pin, profile and policy. Already checked: config.New accepted them.
	Registrations []json.RawMessage
	// RegistrationNames are the registrations' ids, for the log.
	RegistrationNames []string
	// ReplayRedis is where grant identifiers are remembered when several relays run (WAG_REPLAY_REDIS_URL); unset:
	// this relay's memory.
	ReplayRedis Secret
	// TokenLifetime is how long an access token lasts (WAG_TOKEN_LIFETIME, default 5m, 5m to 15m).
	TokenLifetime time.Duration
	// TokenRequestsPerMinute bounds the token requests from one client network (an IPv6 /64, an IPv4 address) in a
	// minute (WAG_TOKEN_REQUESTS_PER_MINUTE, default 120, 10 to 6000).
	TokenRequestsPerMinute int
	// SigningKey is the key the relay signs its access tokens with (RELAY_SIGNING_KEY).
	SigningKey RelaySigningKey
	// Agents map grants to the relay's agents (WAG_CONFIG's "agents"): a grant that matches none gets no token.
	Agents []WAGAgent
	// RelayResources are the resources whose access tokens the relay's own agent API takes (WAG_RELAY_RESOURCES):
	// those of services that front the relay (the remote MCP service). A token for any other resource is refused
	// there. Empty: the agent API takes none.
	RelayResources []string
	// Certificates is how agents' certificates are signed by Vault, OpenBao or step-ca (WAG_ISSUER_AUDIENCE,
	// WAG_VAULT_*); nil with the relay's own CA or without certificates.
	Certificates *WAGCertificates
}

// RelaySigningKey is the relay's own ES256 (P-256) key: a file read once and held in memory, or a key that stays in a
// cloud key service (Source awskms, gcpkms or azurekv, named by Ref).
type RelaySigningKey struct {
	Source string
	Ref    string
	// Private is the key read from a file (Source file); nil for a key service. It never prints.
	Private *SigningKey
}

// SigningKey holds a private key that must never be printed or logged.
type SigningKey struct{ key *ecdsa.PrivateKey }

// NewSigningKey wraps key (tests, and keys made by the caller).
func NewSigningKey(key *ecdsa.PrivateKey) *SigningKey { return &SigningKey{key: key} }

// Key is the private key.
func (k *SigningKey) Key() *ecdsa.PrivateKey { return k.key }

// String never shows the key.
func (k *SigningKey) String() string { return "[redacted signing key]" }

// GoString never shows the key.
func (k *SigningKey) GoString() string { return k.String() }

// MarshalText never writes the key.
func (k *SigningKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// WAGTokenPath is the token endpoint's path.
const WAGTokenPath = "/api/v1/oauth/token"

// The WAG settings' names.
const (
	keyWAGAccess        = "WAG_ACCESS"
	keyWAGConfig        = "WAG_CONFIG"
	keyWAGReplayRedis   = "WAG_REPLAY_REDIS_URL"
	keyWAGTokenLifetime = "WAG_TOKEN_LIFETIME"
	keyWAGTokenRequests = "WAG_TOKEN_REQUESTS_PER_MINUTE"
	keyRelaySigningKey  = "RELAY_SIGNING_KEY"
	keyRelayReplicas    = "RELAY_REPLICAS"
	// wagOff ends the warnings that leave WAG off.
	wagOff = ": WAG access is off until it is fixed"
)

// Bounds of the WAG settings.
const (
	DefaultWAGTokenLifetime = 5 * time.Minute
	minWAGTokenLifetime     = 5 * time.Minute
	maxWAGTokenLifetime     = 15 * time.Minute
	DefaultWAGTokenRequests = 120
	minWAGTokenRequests     = 10
	maxWAGTokenRequests     = 6000
	// wagConfigLimit bounds WAG_CONFIG's file.
	wagConfigLimit = 256 << 10
)

// wagKeys are the settings that mean nothing without WAG_ACCESS=on.
var wagKeys = []string{keyWAGConfig, keyWAGReplayRedis, keyWAGTokenLifetime, keyWAGTokenRequests, keyRelaySigningKey,
	keyWAGIssuerAudience, keyWAGVaultMount, keyWAGVaultRole, keyWAGVaultSignPath, keyWAGRelayResources}

// wag reads the WAG_* settings for cfg, whose sign-in and PUBLIC_HOST are read already.
func (l *loader) wag(cfg Config) *WAG {
	if !l.wagAsked() {
		return nil
	}
	problems := &problemList{}
	l.wagNeeds(cfg, problems)
	issuer := "https://" + cfg.PublicHost
	w := &WAG{
		Issuer:                 issuer,
		TokenEndpoint:          issuer + WAGTokenPath,
		ReplayRedis:            l.wagReplay(problems),
		TokenLifetime:          l.wagLifetime(problems),
		TokenRequestsPerMinute: l.wagTokenRequests(problems),
		SigningKey:             l.relaySigningKey(problems),
		Certificates:           l.wagCertificates(cfg.Access, problems),
	}
	if cfg.PublicHost != "" && cfg.Agents != nil {
		w.Registrations, w.RegistrationNames, w.Agents = l.wagRegistrations(w, cfg, problems)
	}
	if problem := issuerAudienceProblem(w, cfg); problem != "" {
		problems.add("%s", problem)
	}
	w.RelayResources = l.relayResources(w.Registrations, problems)
	if len(problems.found) > 0 {
		for _, problem := range problems.found {
			l.warn(problem + wagOff)
		}
		return nil
	}
	return w
}

// wagAsked reads WAG_ACCESS: true only for on. Anything else is off, warned about when it is not off or unset, and
// the other WAG settings are warned about when set without it.
func (l *loader) wagAsked() bool {
	switch value := strings.ToLower(l.text(keyWAGAccess)); value {
	case "on":
		return true
	case wagAccessGateway:
		// Gateway mode (gateway.go) reads its own settings and warns about these.
		return false
	case "", "off":
	default:
		l.warn(keyWAGAccess + "=" + value + " is not on, off or gateway: WAG access is off")
		return false
	}
	if l.anySet(wagKeys) {
		l.warn("WAG_* settings are set but " + keyWAGAccess + " is not on: they do nothing")
	}
	return false
}

// wagNeeds: sign-in to tell agents from people, PUBLIC_HOST for the issuer identifier, and one replay store for all
// relays.
func (l *loader) wagNeeds(cfg Config, problems *problemList) {
	if cfg.Access.Mode != AccessOn {
		problems.add("%s=on needs sign-in (OIDC_*)", keyWAGAccess)
	}
	if cfg.PublicHost == "" {
		problems.add("%s=on needs PUBLIC_HOST: it is the relay's issuer identifier (https://PUBLIC_HOST)", keyWAGAccess)
	}
	if cfg.Agents == nil {
		problems.add("%s=on needs %s=on: agents with a grant are held to the agent policy", keyWAGAccess, keyAgentAccess)
	}
	replicas := l.relayReplicas(problems)
	if replicas > 1 && l.text(keyWAGReplayRedis) == "" {
		problems.add("%s=%d needs %s: each relay's memory would accept a grant the others have already used", keyRelayReplicas, replicas, keyWAGReplayRedis)
	}
}

// relayReplicas reads RELAY_REPLICAS: a positive integer, 1 when unset. Anything else is a problem, never 1: a
// relay that cannot tell how many run beside it cannot tell whether its memory is enough to stop a replay.
func (l *loader) relayReplicas(problems *problemList) int {
	value := l.text(keyRelayReplicas)
	if value == "" {
		return 1
	}
	replicas, err := strconv.Atoi(value)
	if err != nil || replicas < 1 {
		problems.add("%s=%q is not a positive integer", keyRelayReplicas, value)
		return 0
	}
	return replicas
}

// wagReplay reads WAG_REPLAY_REDIS_URL: unset, or a redis:// or rediss:// URL.
func (l *loader) wagReplay(problems *problemList) Secret {
	value := l.text(keyWAGReplayRedis)
	if value == "" {
		return Secret{}
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "redis" && parsed.Scheme != "rediss") || parsed.Host == "" {
		problems.add("%s is not a redis:// or rediss:// URL", keyWAGReplayRedis)
		return Secret{}
	}
	return NewSecret(value)
}

// wagLifetime reads WAG_TOKEN_LIFETIME: a duration from 5m to 15m, 5m when unset.
func (l *loader) wagLifetime(problems *problemList) time.Duration {
	value := l.text(keyWAGTokenLifetime)
	if value == "" {
		return DefaultWAGTokenLifetime
	}
	lifetime, err := time.ParseDuration(value)
	if err != nil || lifetime < minWAGTokenLifetime || lifetime > maxWAGTokenLifetime {
		problems.add(keyWAGTokenLifetime+"=%q is not a duration from %s to %s", value, minWAGTokenLifetime, maxWAGTokenLifetime)
		return 0
	}
	return lifetime
}

// wagTokenRequests reads WAG_TOKEN_REQUESTS_PER_MINUTE: an integer from 10 to 6000, 120 when unset.
func (l *loader) wagTokenRequests(problems *problemList) int {
	value := l.text(keyWAGTokenRequests)
	if value == "" {
		return DefaultWAGTokenRequests
	}
	per, err := strconv.Atoi(value)
	if err != nil || per < minWAGTokenRequests || per > maxWAGTokenRequests {
		problems.add(keyWAGTokenRequests+"=%q is not an integer from %d to %d", value, minWAGTokenRequests, maxWAGTokenRequests)
		return 0
	}
	return per
}

// relaySigningKey reads RELAY_SIGNING_KEY: file:/path to a P-256 private key only its owner may read, or a key in a
// cloud key service (awskms:, gcpkms:, azurekv:), whose public half is read later, never at startup.
func (l *loader) relaySigningKey(problems *problemList) RelaySigningKey {
	return l.signingKeyFrom(keyRelaySigningKey, problems)
}

// signingKeyFrom reads a signing key setting as RELAY_SIGNING_KEY is read.
func (l *loader) signingKeyFrom(setting string, problems *problemList) RelaySigningKey {
	spec := l.text(setting)
	if spec == "" {
		problems.add("%s is not set (file:/path, awskms:<key ARN>, gcpkms:<key version> or azurekv:<key URL>)", setting)
		return RelaySigningKey{}
	}
	source, reference, _ := strings.Cut(spec, ":")
	if problem := keyReferenceProblem(source, reference); problem != "" {
		problems.add(setting+"=%q %s", spec, problem)
		return RelaySigningKey{}
	}
	key := RelaySigningKey{Source: source, Ref: reference}
	if source == KeySourceFile {
		key.Private = readSigningKey(setting, reference, problems)
	}
	return key
}

// readSigningKey reads a P-256 private key (PEM: EC, PKCS #8, or OpenSSH) from a file only its owner may read.
func readSigningKey(setting, path string, problems *problemList) *SigningKey {
	contents, problem := readPrivateFile(path)
	if problem != "" {
		problems.add("%s %s", setting, problem)
		return nil
	}
	defer clear(contents)
	raw, err := ssh.ParseRawPrivateKey(contents)
	if err != nil {
		problems.add("%s=file:%s is not an unencrypted private key", setting, path)
		return nil
	}
	key, ok := raw.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		problems.add("%s=file:%s is not a P-256 (ES256) key", setting, path)
		return nil
	}
	return &SigningKey{key: key}
}

// wagRegistrationsMember is WAG_CONFIG's one required member.
const wagRegistrationsMember = "registrations"

// wagFile is WAG_CONFIG's shape: the trusted issuers, nothing else (the relay sets the issuer and audiences itself).
type wagFile struct {
	Registrations []json.RawMessage `json:"registrations"`
	Agents        []json.RawMessage `json:"agents"`
}

// wagRegistrations reads WAG_CONFIG and has oauth-wag check it as the relay will use it. It fetches nothing: key
// sets are read when the first grant arrives.
func (l *loader) wagRegistrations(w *WAG, cfg Config, problems *problemList) ([]json.RawMessage, []string, []WAGAgent) {
	path := l.text(keyWAGConfig)
	if path == "" {
		problems.add("%s is not set: it names the JSON file of trusted grant issuers", keyWAGConfig)
		return nil, nil, nil
	}
	file, problem := readWAGFile(path)
	if problem == "" {
		problem = resourcesListed(file.Registrations)
	}
	var agents []WAGAgent
	if problem == "" {
		agents, problem = wagAgents(file.Agents, file.Registrations, cfg)
	}
	if problem != "" {
		problems.add("%s=%s %s", keyWAGConfig, path, problem)
		return nil, nil, nil
	}
	if _, err := wagconfig.New(VerifierJSON(w), file.Registrations, wagconfig.Options{Replay: replay.NewMemory(1)}); err != nil {
		problems.add("%s=%s is refused: %v", keyWAGConfig, path, err)
		return nil, nil, nil
	}
	return file.Registrations, registrationNames(file.Registrations), agents
}

// readWAGFile reads and decodes WAG_CONFIG: one JSON object with a non-empty "registrations" list and nothing else
// (no other member, no member twice, nothing after it).
func readWAGFile(path string) (wagFile, string) {
	contents, problem := readRegularFile(path, wagConfigLimit)
	if problem != "" {
		return wagFile{}, problem
	}
	const shape = "is not one JSON object with only \"registrations\" and \"agents\""
	if !exactMembers(contents, wagMembers) {
		return wagFile{}, shape
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var file wagFile
	if err := decoder.Decode(&file); err != nil || decoder.More() {
		return wagFile{}, shape
	}
	if _, err := decoder.Token(); err != io.EOF {
		return wagFile{}, shape
	}
	if len(file.Registrations) == 0 {
		return wagFile{}, "lists no registrations"
	}
	return file, ""
}

// readRegularFile reads a regular file of at most limit bytes. It opens without blocking, so that a FIFO in its place
// cannot hold startup, and refuses anything but a regular file by checking the open file (no Lstat first, which would
// let the path change in between).
func readRegularFile(path string, limit int64) ([]byte, string) {
	return readRegularFileMode(path, limit, 0)
}

// readRegularFileMode is readRegularFile for a file none of whose forbidden permission bits may be set.
func readRegularFileMode(path string, limit int64, forbidden os.FileMode) ([]byte, string) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "cannot be read"
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Sprintf("is not a regular file of at most %d bytes", limit)
	}
	if mode := info.Mode().Perm(); mode&forbidden != 0 {
		if forbidden&0o040 != 0 {
			return nil, fmt.Sprintf("may be used by its group or others (mode %04o); make it 0400 or 0600", mode)
		}
		return nil, fmt.Sprintf("may be read or written by others, or written by its group (mode %04o); make it 0400, 0440, 0600 or 0640", mode)
	}
	contents, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(contents)) > limit {
		return nil, fmt.Sprintf("is not a regular file of at most %d bytes", limit)
	}
	return contents, ""
}

// resourcesListed says which registration's policy lists no resources; empty when every one does. Without such a
// list oauth-wag would let a grant ask for any resource, and the access token would name it as its audience.
func resourcesListed(registrations []json.RawMessage) string {
	for _, raw := range registrations {
		var registration struct {
			ID     string `json:"id"`
			Policy struct {
				Resources []string `json:"resources"`
			} `json:"policy"`
		}
		if json.Unmarshal(raw, &registration) != nil || len(registration.Policy.Resources) == 0 {
			return fmt.Sprintf("has a registration (%q) whose policy lists no resources: list the resources its agents may ask for", registration.ID)
		}
	}
	return ""
}

// VerifierJSON is the verifier part of oauth-wag's configuration for w: the relay's issuer and token endpoint as
// audiences, and a resource required, as MCP requires.
func VerifierJSON(w *WAG) json.RawMessage {
	verifier, _ := json.Marshal(map[string]any{"issuer": w.Issuer, "token_endpoint": w.TokenEndpoint, "require_resource": true})
	return verifier
}

// registrationNames are the registrations' ids, as oauth-wag reads them.
func registrationNames(registrations []json.RawMessage) []string {
	names := make([]string, 0, len(registrations))
	for _, raw := range registrations {
		var named struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &named)
		names = append(names, named.ID)
	}
	return names
}
