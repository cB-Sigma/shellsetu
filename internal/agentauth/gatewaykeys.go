package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Timings of the gateway's key set, as the remote MCP service keeps the relay's: fetched at first use, when a token
// names a key not held (at most every gatewayRefreshEvery after a fetch that worked, gatewayFailureBackoff after one
// that did not), and when the keys are older than gatewayKeyMaxAge, so that a key the gateway dropped stops being
// trusted. One fetch at a time; keys held keep working while the gateway cannot be read.
const (
	gatewayKeyMaxAge      = 10 * time.Minute
	gatewayRefreshEvery   = 30 * time.Second
	gatewayFailureBackoff = 5 * time.Second
	gatewayFetchWait      = 10 * time.Second
	gatewayFetchLimit     = 64 << 10
	// logGatewayKeys is the warning of a key set that cannot be read.
	logGatewayKeys = "the gateway's keys cannot be read"
)

// gatewayKeys is the gateway's key set (WAG_GATEWAY_JWKS_URL).
type gatewayKeys struct {
	url     string
	client  *http.Client
	now     func() time.Time
	logger  *slog.Logger
	fetched func([]jose.JSONWebKey)

	mu       sync.Mutex
	keys     map[string]jose.JSONWebKey
	at       time.Time
	failed   time.Time
	inflight chan struct{}
}

func newGatewayKeys(url string, client *http.Client, now func() time.Time, logger *slog.Logger, fetched func([]jose.JSONWebKey)) *gatewayKeys {
	return &gatewayKeys{url: url, client: noRedirects(client), now: now, logger: logger, fetched: fetched}
}

// key is the key called kid: held, or fetched (once, for every caller waiting) when not held or the keys are old.
func (k *gatewayKeys) key(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	for {
		key, wait, err := k.decide(kid)
		if wait == nil {
			return key, err
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return jose.JSONWebKey{}, refuseGateway(gatewayKeysDown, "the gateway's keys did not come in time")
		}
	}
}

// decide answers from what is held, or starts a fetch (or joins the one running) and says what to wait for.
func (k *gatewayKeys) decide(kid string) (jose.JSONWebKey, chan struct{}, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	held, ok := k.keys[kid]
	fresh := !k.at.IsZero() && now.Sub(k.at) < gatewayKeyMaxAge
	switch {
	case ok && fresh:
		return held, nil, nil
	case k.inflight != nil:
		return jose.JSONWebKey{}, k.inflight, nil
	case !k.failed.IsZero() && now.Sub(k.failed) < gatewayFailureBackoff:
		// A key held and fresh was answered above: one past its maximum age is never used, so that a key the gateway
		// dropped stops working even while its key set cannot be read (fail closed).
		return jose.JSONWebKey{}, nil, refuseGateway(gatewayKeysDown, "the gateway's keys cannot be read now")
	case fresh && now.Sub(k.at) < gatewayRefreshEvery:
		return jose.JSONWebKey{}, nil, refuseGateway(gatewayKeyUnknown, "the gateway has no key "+kid)
	}
	k.inflight = make(chan struct{})
	go k.refresh(k.inflight)
	return jose.JSONWebKey{}, k.inflight, nil
}

// refresh fetches the key set on a context of its own and wakes those waiting on done.
func (k *gatewayKeys) refresh(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), gatewayFetchWait)
	defer cancel()
	keys, err := k.fetch(ctx)
	k.mu.Lock()
	if err != nil {
		k.failed = k.now()
	} else {
		k.keys, k.at, k.failed = keys, k.now(), time.Time{}
	}
	k.inflight = nil
	k.mu.Unlock()
	if err != nil {
		k.logger.Warn(logGatewayKeys, logCause, err.Error())
	} else if k.fetched != nil {
		k.fetched(k.current())
	}
	close(done)
}

// everFetched reports whether a key set was ever fetched.
func (k *gatewayKeys) everFetched() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.at.IsZero()
}

// current are the keys held now.
func (k *gatewayKeys) current() []jose.JSONWebKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	keys := make([]jose.JSONWebKey, 0, len(k.keys))
	for _, key := range k.keys {
		keys = append(keys, key)
	}
	return keys
}

// fetch reads the key set: its public ES256 (P-256) and EdDSA keys, each with a key ID; anything else is skipped.
func (k *gatewayKeys) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, http.NoBody)
	if err != nil {
		return nil, err
	}
	response, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the gateway's key set answered %d", response.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(response.Body, gatewayFetchLimit)).Decode(&set); err != nil {
		return nil, fmt.Errorf("the gateway's key set is not a JWK Set: %w", err)
	}
	keys := map[string]jose.JSONWebKey{}
	for _, key := range set.Keys {
		if key.KeyID != "" && key.IsPublic() && key.Valid() && usable(key) {
			keys[key.KeyID] = key
		}
	}
	return keys, nil
}

// gatewayRequestWait bounds one request to the gateway (its key set, its signing).
const gatewayRequestWait = 10 * time.Second

// errRedirected: the gateway answered with a redirect, which is never followed (to another scheme or host, or
// sending the signing request's body again).
var errRedirected = errors.New("the gateway answered with a redirect, which is not followed")

// noRedirects is client (nil: the default transport) that follows no redirect and gives up after gatewayRequestWait.
func noRedirects(client *http.Client) *http.Client {
	refusing := &http.Client{Timeout: gatewayRequestWait}
	if client != nil {
		copied := *client
		refusing = &copied
		if refusing.Timeout == 0 || refusing.Timeout > gatewayRequestWait {
			refusing.Timeout = gatewayRequestWait
		}
	}
	refusing.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirected }
	return refusing
}

// usable: an ES256 or EdDSA key, as the gateway's own.
func usable(key jose.JSONWebKey) bool {
	return key.Algorithm == string(jose.ES256) || key.Algorithm == string(jose.EdDSA)
}

// prefetch reads the key set once (at startup), so that a clash with the login key is seen before any token.
func (k *gatewayKeys) prefetch() {
	_, wait, _ := k.decide("")
	if wait != nil {
		<-wait
	}
}
