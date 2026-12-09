package httpapi

import (
	"container/list"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/wag"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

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
	if !e.authority.Gateway() || e.authority.HasLoginKey() {
		// In gateway mode only for a login key: without one, no key set or discovery document is advertised at all.
		mux.HandleFunc(methodGet+agentauth.JWKSPath, e.jwks)
		mux.HandleFunc(methodGet+agentauth.OpenIDConfigurationPath, e.openIDConfiguration)
	}
	if e.authority.Gateway() {
		// Gateway mode: the gateway is the authorization server. The relay has no token endpoint and no metadata of its
		// own; its key set and discovery document are its login key's, for the certificate issuers.
		return
	}
	mux.HandleFunc(post+config.WAGTokenPath, e.token)
	mux.HandleFunc(methodGet+agentauth.MetadataPath, e.metadata)
}

// token exchanges a Workload Authorization Grant for an access token (RFC 7523 JWT bearer, no client
// authentication).
func (e *wagEndpoints) token(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	w.Header().Set("Pragma", "no-cache")
	if !e.limit.allow(limitKey(clientAddress(req, e.trusted)), time.Now()) {
		w.Header().Set(headerRetryAfter, strconv.Itoa(int(signingWindow.Seconds())))
		respond.JSON(w, http.StatusTooManyRequests, oauthError{agentauth.ErrorTemporarilyUnavailable, "too many token requests from this network; try again in a minute"})
		return
	}
	form, refusal := tokenForm(w, req)
	if refusal != nil {
		e.authority.RefuseRequest(refusal.Error, refusal.Description)
		respond.JSON(w, http.StatusBadRequest, refusal)
		return
	}
	// The grant's type alone decides which path takes it, never a fallback: an ID-JAG on the people's path, a WAG
	// (or anything else, which the WAG path refuses as malformed) on the agents'.
	if idjag.Dispatch(form.assertion) == "idjag" {
		e.personToken(w, req, form)
		return
	}
	token, err := e.authority.Exchange(req.Context(), form.assertion, form.resource, form.scope)
	if err != nil {
		writeWAGRefusal(w, err, "")
		return
	}
	writeToken(w, token)
}

// writeToken answers an issued access token: never a refresh token.
func writeToken(w http.ResponseWriter, token agentauth.Token) {
	respond.JSON(w, http.StatusOK, tokenResponse{AccessToken: token.AccessToken, TokenType: "Bearer", ExpiresIn: token.ExpiresIn, Scope: token.Scope})
}

// personToken exchanges an ID-JAG, presented by an authenticated client, for an access token for its person via
// that client.
func (e *wagEndpoints) personToken(w http.ResponseWriter, req *http.Request, form tokenRequest) {
	request := agentauth.PersonRequest{Assertion: form.assertion, Form: form.values, Authorization: req.Header.Get("Authorization"),
		Resource: form.resource, Scope: form.scope, DPoP: req.Header.Get("DPoP") != ""}
	request.BasicUser, request.BasicSecret, request.BasicGiven = basicClient(req)
	token, err := e.authority.ExchangeForPerson(req.Context(), request)
	if err != nil {
		challenge, _ := agentauth.ClientRefusal(err, request)
		writeWAGRefusal(w, err, challenge)
		return
	}
	writeToken(w, token)
}

// basicClient is the client and secret of an Authorization: Basic header, each form-urlencoded as RFC 6749 §2.3.1
// says; given reports whether the header was Basic at all.
func basicClient(req *http.Request) (string, string, bool) {
	user, secret, ok := req.BasicAuth()
	if !ok {
		return "", "", false
	}
	decodedUser, errUser := url.QueryUnescape(user)
	decodedSecret, errSecret := url.QueryUnescape(secret)
	if errUser != nil || errSecret != nil {
		return user, "", true
	}
	return decodedUser, decodedSecret, true
}

// tokenRequest is what a token request asks for, and the whole form (client authentication reads it).
type tokenRequest struct {
	assertion string
	resource  string
	scope     *string
	values    url.Values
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
	case form.Get("grant_type") == "":
		return tokenRequest{}, &oauthError{errorInvalidRequest, "grant_type is missing"}
	case form.Get("grant_type") != agentauth.GrantTypeJWTBearer:
		return tokenRequest{}, &oauthError{"unsupported_grant_type", "only " + agentauth.GrantTypeJWTBearer + " is accepted"}
	case form.Get(formAssertion) == "":
		return tokenRequest{}, &oauthError{errorInvalidRequest, "assertion is missing"}
	case len(form.Get(formAssertion)) > wag.MaxAssertionBytes:
		return tokenRequest{}, &oauthError{errorInvalidRequest, "assertion is too large"}
	}
	request := tokenRequest{assertion: form.Get(formAssertion), resource: form.Get("resource"), values: form}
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
// the relay failed otherwise, 401 invalid_client (with challenge, when Basic was tried) for a client that is not
// authenticated, 400 for anything else about the request or the grant.
func writeWAGRefusal(w http.ResponseWriter, err error, challenge string) {
	refusal := wag.AsError(err)
	status := refusal.StatusCode()
	switch {
	case refusal.Code == wag.CodeServerError:
		status = http.StatusInternalServerError
	case refusal.Code == wag.CodeInvalidClient && status == http.StatusBadRequest:
		status = http.StatusUnauthorized
	}
	if challenge != "" && status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set(headerRetryAfter, retryShortly)
	}
	respond.JSON(w, status, oauthError{refusal.Code, refusal.ErrorDescription()})
}

// tokenLimiter counts token requests per client network (limitKey): an IPv6 /64, what one host or one customer is
// given, or an IPv4 address. Each network has a sliding-window counter (this minute's count and the last minute's,
// weighted by how much of it the window still covers), so a network costs the same whatever its limit. The networks
// are kept in least-recently-used order: when maxTokenNetworks are remembered, a newcomer takes the place of the one
// that asked longest ago, at constant cost, and is never refused for room.
type tokenLimiter struct {
	per     int
	mu      sync.Mutex
	order   *list.List
	entries map[string]*list.Element
}

// tokenWindow is one network's sliding-window counter.
type tokenWindow struct {
	key      string
	start    time.Time
	current  int
	previous int
}

// maxTokenNetworks bounds the networks the token endpoint's limit remembers.
const maxTokenNetworks = 16384

// allow reports whether key may have one more token request now, and counts it when so.
func (l *tokenLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	window := l.windowLocked(key, now)
	window.roll(now)
	if window.estimate(now) >= float64(l.per) {
		return false
	}
	window.current++
	return true
}

// windowLocked is key's window, now the most recently used; a new one, in place of the least recently used when the
// limiter is full, for a key it does not know.
func (l *tokenLimiter) windowLocked(key string, now time.Time) *tokenWindow {
	if l.entries == nil {
		l.order, l.entries = list.New(), map[string]*list.Element{}
	}
	if element, ok := l.entries[key]; ok {
		l.order.MoveToFront(element)
		return element.Value.(*tokenWindow)
	}
	if l.order.Len() >= maxTokenNetworks {
		oldest := l.order.Back()
		l.order.Remove(oldest)
		delete(l.entries, oldest.Value.(*tokenWindow).key)
	}
	window := &tokenWindow{key: key, start: now}
	l.entries[key] = l.order.PushFront(window)
	return window
}

// roll moves the window on to the minute that holds now: this minute's count becomes the last one's after a minute,
// and both are forgotten after two.
func (w *tokenWindow) roll(now time.Time) {
	switch elapsed := now.Sub(w.start); {
	case elapsed >= 2*signingWindow:
		w.start, w.current, w.previous = now, 0, 0
	case elapsed >= signingWindow:
		w.start, w.current, w.previous = w.start.Add(signingWindow), 0, w.current
	}
}

// estimate is how many requests the minute before now holds: this minute's, and the share of the last minute's that
// the sliding window still covers.
func (w *tokenWindow) estimate(now time.Time) float64 {
	covered := 1 - float64(now.Sub(w.start))/float64(signingWindow)
	return float64(w.previous)*max(covered, 0) + float64(w.current)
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
	w.Header().Set(headerCacheControl, cachedPublicly)
	respond.JSON(w, http.StatusOK, e.authority.Metadata())
}

// openIDConfiguration is the discovery document certificate issuers read the relay's keys through.
func (e *wagEndpoints) openIDConfiguration(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(headerCacheControl, cachedPublicly)
	respond.JSON(w, http.StatusOK, e.authority.OpenIDConfiguration())
}

// jwks is the key set the relay's access tokens verify with; 503 until a key service has answered.
func (e *wagEndpoints) jwks(w http.ResponseWriter, _ *http.Request) {
	keys, ok := e.authority.JWKS()
	if !ok {
		w.Header().Set(headerRetryAfter, retryShortly)
		respond.JSON(w, http.StatusServiceUnavailable, oauthError{agentauth.ErrorTemporarilyUnavailable, "the signing key is not ready"})
		return
	}
	w.Header().Set(headerCacheControl, cachedPublicly)
	respond.JSON(w, http.StatusOK, keys)
}

// cachedPublicly is the Cache-Control of the metadata and keys: anyone may keep them for five minutes.
const cachedPublicly = "public, max-age=300"

// formAssertion is the token request's grant; methodGet starts the discovery routes' patterns.
const (
	formAssertion = "assertion"
	methodGet     = "GET "
)

// headerRetryAfter and retryShortly: every 503 of the token endpoint and the key set says to try again in a second
// (a key or replay store that cannot be reached, the signing key not ready, client secret checks all busy), so that
// a well-behaved client backs off instead of asking in a loop.
const (
	headerRetryAfter = "Retry-After"
	retryShortly     = "1"
)
