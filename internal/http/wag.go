package httpapi

import (
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// wagTokensPerMinute bounds the grants one client address may present in a minute. An agent asks for a token per
// resource and then reuses it for its lifetime (5 minutes or more), so a busy platform's egress stays far below it.
const wagTokensPerMinute = 60

// wagFormLimit bounds the token request's body: the largest grant oauth-wag reads, and room for the other fields.
const wagFormLimit = wag.MaxAssertionBytes + 8<<10

// errorInvalidRequest is the OAuth error for a token request that is not well formed.
const errorInvalidRequest = "invalid_request"

// wagEndpoints serve the relay's authorization server for agents (internal/agentauth): the token endpoint, its RFC
// 8414 metadata and the key set its access tokens verify with. They exist only when WAG is on.
type wagEndpoints struct {
	authority *agentauth.Authority
	trusted   []netip.Prefix
	limit     tokenLimiter
}

// oauthError is an OAuth error response (RFC 6749, section 5.2).
type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// tokenResponse is a successful token response: no refresh token, ever.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope,omitempty"`
}

// register adds the routes to mux.
func (e *wagEndpoints) register(mux *http.ServeMux) {
	mux.HandleFunc(post+config.WAGTokenPath, e.token)
	mux.HandleFunc("GET "+agentauth.MetadataPath, e.metadata)
	mux.HandleFunc("GET "+agentauth.JWKSPath, e.jwks)
}

// token exchanges a Workload Authorization Grant for an access token (RFC 7523 JWT bearer, no client
// authentication).
func (e *wagEndpoints) token(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if !e.limit.allow(limitKey(clientAddress(req, e.trusted)), time.Now()) {
		w.Header().Set("Retry-After", strconv.Itoa(int(signingWindow.Seconds())))
		respond.JSON(w, http.StatusTooManyRequests, oauthError{agentauth.ErrorTemporarilyUnavailable, "too many token requests from this network; try again in a minute"})
		return
	}
	form, refusal := tokenForm(w, req)
	if refusal != nil {
		e.authority.RefuseRequest(refusal.Error, refusal.Description)
		respond.JSON(w, http.StatusBadRequest, refusal)
		return
	}
	token, err := e.authority.Exchange(req.Context(), form.assertion, form.resource, form.scope)
	if err != nil {
		writeWAGRefusal(w, err)
		return
	}
	respond.JSON(w, http.StatusOK, tokenResponse{AccessToken: token.AccessToken, TokenType: "Bearer", ExpiresIn: token.ExpiresIn, Scope: token.Scope})
}

// tokenRequest is what a token request asks for.
type tokenRequest struct {
	assertion string
	resource  string
	scope     *string
}

// tokenForm reads the token request: a form in the body (never a query string, so that no grant sits in an address
// or an access log), each field at most once, the JWT bearer grant type, and a grant of at most
// wag.MaxAssertionBytes.
func tokenForm(w http.ResponseWriter, req *http.Request) (tokenRequest, *oauthError) {
	form, refusal := postedForm(w, req)
	if refusal != nil {
		return tokenRequest{}, refusal
	}
	switch {
	case !form.Has("grant_type"):
		return tokenRequest{}, &oauthError{errorInvalidRequest, "grant_type is missing"}
	case form.Get("grant_type") != agentauth.GrantTypeJWTBearer:
		return tokenRequest{}, &oauthError{"unsupported_grant_type", "only " + agentauth.GrantTypeJWTBearer + " is accepted"}
	case form.Get("assertion") == "":
		return tokenRequest{}, &oauthError{errorInvalidRequest, "assertion is missing"}
	case len(form.Get("assertion")) > wag.MaxAssertionBytes:
		return tokenRequest{}, &oauthError{errorInvalidRequest, "assertion is too large"}
	}
	request := tokenRequest{assertion: form.Get("assertion"), resource: form.Get("resource")}
	if form.Has("scope") {
		scope := form.Get("scope")
		request.scope = &scope
	}
	return request, nil
}

// postedForm is the form in the request's body, refused when the request has a query string, is not a form, or
// repeats a parameter (a repeated resource is invalid_target: one token names one resource).
func postedForm(w http.ResponseWriter, req *http.Request) (url.Values, *oauthError) {
	if req.URL.RawQuery != "" {
		return nil, &oauthError{errorInvalidRequest, "the request must not have a query string: send its parameters in the body"}
	}
	if media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type")); err != nil || media != "application/x-www-form-urlencoded" {
		return nil, &oauthError{errorInvalidRequest, "the request must be application/x-www-form-urlencoded"}
	}
	req.Body = http.MaxBytesReader(w, req.Body, wagFormLimit)
	if err := req.ParseForm(); err != nil {
		return nil, &oauthError{errorInvalidRequest, "the request body cannot be read"}
	}
	if len(req.PostForm["resource"]) > 1 {
		return nil, &oauthError{"invalid_target", "a token is for one resource"}
	}
	for _, values := range req.PostForm {
		if len(values) > 1 {
			return nil, &oauthError{errorInvalidRequest, "a parameter is repeated"}
		}
	}
	return req.PostForm, nil
}

// writeWAGRefusal answers a refused grant with its OAuth error: 503 temporarily_unavailable when an issuer's keys,
// the replay store or the relay's signing key could not be used (the caller may try again), 500 server_error when
// the relay failed otherwise, 400 for anything about the request or the grant.
func writeWAGRefusal(w http.ResponseWriter, err error) {
	refusal := wag.AsError(err)
	status := http.StatusBadRequest
	switch refusal.Code {
	case wag.CodeTemporarilyUnavailable:
		status = http.StatusServiceUnavailable
	case wag.CodeServerError:
		status = http.StatusInternalServerError
	}
	respond.JSON(w, status, oauthError{refusal.Code, refusal.ErrorDescription()})
}

// tokenLimiter counts token requests per client network in a sliding minute: an IPv6 /64 (what one host or one
// customer is given) or an IPv4 address. When it remembers maxTokenNetworks, the networks with nothing in the last
// minute are forgotten, then the one that asked longest ago: a newcomer is never refused for room.
type tokenLimiter struct {
	per    int
	mu     sync.Mutex
	recent map[string][]time.Time
}

// maxTokenNetworks bounds the networks the token endpoint's limit remembers.
const maxTokenNetworks = 16384

// allow reports whether key may have one more token request now, and counts it.
func (l *tokenLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recent == nil {
		l.recent = map[string][]time.Time{}
	}
	kept, known := l.recent[key]
	kept = inWindow(kept, now)
	if len(kept) >= l.per {
		l.recent[key] = kept
		return false
	}
	if !known && len(l.recent) >= maxTokenNetworks {
		l.makeRoomLocked(now)
	}
	l.recent[key] = append(kept, now)
	return true
}

// makeRoomLocked forgets the networks with nothing in the last minute and, when that is not enough, the one whose
// last request is the oldest.
func (l *tokenLimiter) makeRoomLocked(now time.Time) {
	oldestKey, oldest := "", now
	for key, times := range l.recent {
		kept := inWindow(times, now)
		if len(kept) == 0 {
			delete(l.recent, key)
			continue
		}
		if last := kept[len(kept)-1]; oldestKey == "" || last.Before(oldest) {
			oldestKey, oldest = key, last
		}
	}
	if len(l.recent) >= maxTokenNetworks {
		delete(l.recent, oldestKey)
	}
}

// limitKey is the network a client address is counted under: its /64 for IPv6, the address itself for IPv4. An
// address that cannot be read is counted as itself.
func limitKey(address string) string {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	parsed = parsed.Unmap()
	if parsed.Is4() {
		return parsed.String()
	}
	prefix, _ := parsed.WithZone("").Prefix(64)
	return prefix.String()
}

// metadata is the RFC 8414 authorization server metadata.
func (e *wagEndpoints) metadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	respond.JSON(w, http.StatusOK, e.authority.Metadata())
}

// jwks is the key set the relay's access tokens verify with; 503 until a key service has answered.
func (e *wagEndpoints) jwks(w http.ResponseWriter, _ *http.Request) {
	keys, ok := e.authority.JWKS()
	if !ok {
		respond.JSON(w, http.StatusServiceUnavailable, oauthError{agentauth.ErrorTemporarilyUnavailable, "the signing key is not ready"})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	respond.JSON(w, http.StatusOK, keys)
}
