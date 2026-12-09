package httpapi

import (
	"mime"
	"net/http"
	"net/netip"
	"strconv"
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
	limit     signingLimit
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
	if !e.limit.allow(clientAddress(req, e.trusted), time.Now()) {
		w.Header().Set("Retry-After", strconv.Itoa(int(signingWindow.Seconds())))
		respond.JSON(w, http.StatusTooManyRequests, oauthError{agentauth.ErrorTemporarilyUnavailable, "too many token requests from this address; try again in a minute"})
		return
	}
	form, refusal := tokenForm(w, req)
	if refusal != nil {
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

// tokenForm reads the token request: a form in the body (never the query), each field at most once, the JWT bearer
// grant type, and a grant of at most wag.MaxAssertionBytes.
func tokenForm(w http.ResponseWriter, req *http.Request) (tokenRequest, *oauthError) {
	if media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type")); err != nil || media != "application/x-www-form-urlencoded" {
		return tokenRequest{}, &oauthError{errorInvalidRequest, "the request must be application/x-www-form-urlencoded"}
	}
	req.Body = http.MaxBytesReader(w, req.Body, wagFormLimit)
	if err := req.ParseForm(); err != nil {
		return tokenRequest{}, &oauthError{errorInvalidRequest, "the request body cannot be read"}
	}
	for _, values := range req.PostForm {
		if len(values) > 1 {
			return tokenRequest{}, &oauthError{errorInvalidRequest, "a parameter is repeated"}
		}
	}
	form := req.PostForm
	switch {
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

// writeWAGRefusal answers a refused grant with its OAuth error: 503 when the relay, an issuer's keys or the replay
// store could not be used (the caller may try again), 400 otherwise.
func writeWAGRefusal(w http.ResponseWriter, err error) {
	refusal := wag.AsError(err)
	if refusal == nil {
		respond.JSON(w, http.StatusServiceUnavailable, oauthError{agentauth.ErrorTemporarilyUnavailable, "the grant could not be checked"})
		return
	}
	status := http.StatusBadRequest
	if refusal.Code == agentauth.ErrorTemporarilyUnavailable || unavailable(refusal.Reason) {
		status = http.StatusServiceUnavailable
	}
	respond.JSON(w, status, oauthError{refusal.Code, refusal.ErrorDescription()})
}

// unavailable: refusals that say nothing about the grant, only that something it is checked with did not answer.
func unavailable(reason wag.Reason) bool {
	return reason == wag.ReasonKeysUnavailable || reason == wag.ReasonReplayUnavailable || reason == wag.ReasonInternal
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
