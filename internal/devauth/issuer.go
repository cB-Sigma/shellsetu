// Package devauth holds stand-ins for the three services the signed-in flow talks to: an OpenID Connect issuer (in
// place of Entra ID), Vault's JWT login and SSH signing, and an access service's endpoints
// (docs/access-service.openapi.yaml). The tests and the end-to-end suite run against them, so nothing ever contacts the real services.
// Development only: nothing in cmd/server imports this package, so it is not in the image.
package devauth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Issuer is an OpenID Connect issuer that signs everyone in as User without asking: the authorization endpoint
// redirects straight back with a code. It checks what a real issuer checks of a single-page app (the redirect URI,
// PKCE with S256, a code works once) and also grants client-credentials tokens to one confidential client.
type Issuer struct {
	// URL is the issuer's own address, as it appears in "iss"; set it before the first request.
	URL string
	// User is who signs in (the preferred_username claim).
	User string
	// UserCookie, when set, names a cookie on the issuer's origin that picks who signs in instead of User, for that
	// browser only: the end-to-end suite signs a second person in from a second browser context with it.
	UserCookie string
	// ClientID is the page's client ID and RedirectURI the one redirect it accepts ("" accepts any).
	ClientID    string
	RedirectURI string
	// Lifetime is how long the tokens last (default one hour).
	Lifetime time.Duration
	// Groups, when set, are the person's tokens' "groups" claim.
	Groups []string
	// RelayID and RelayCredential are the confidential client that may ask for client-credentials tokens; they get
	// the roles in RelayRoles.
	RelayID         string
	RelayCredential string
	RelayRoles      []string
	// AllowOrigin is the page origin the token endpoint answers cross-origin ("*" when empty).
	AllowOrigin string
	// CLIClientID is the command-line client's client ID (empty: there is none). It signs in with a loopback
	// redirect or the device grant and names a resource (RFC 8707): its access tokens are for that resource ("aud")
	// and name it as the authorized party ("azp").
	CLIClientID string
	// AgentClientID is the agent app's client ID (empty: there is none). It signs in as the command-line client does,
	// and its access tokens carry AgentRoles in "roles".
	AgentClientID string
	AgentRoles    []string
	// Shape is how the command-line and agent clients' access tokens are written: the issuer families the relay
	// tells apart (ShapeStandard, the default, and the others below).
	Shape TokenShape
	// EntraAPI is the relay API's application ID (a GUID), the "aud" of ShapeEntra tokens.
	EntraAPI string
	// Opaque makes every access token for the command-line and agent clients an opaque string, not a JWT.
	Opaque bool
	// RefreshAudience, when set, is the "aud" of every access token issued on a refresh to the command-line and agent
	// clients: a token right at login and wrong afterwards.
	RefreshAudience string
	// Extra claims are added to every token for a person (an "email" for the mesh access check, say).
	Extra map[string]any

	key   *rsa.PrivateKey
	keyID string

	mu sync.Mutex
	// fixedAudience: see IgnoreResource.
	fixedAudience string
	codes         map[string]pendingCode
	refresh       map[string]grant
	counters      map[string]int
	// devices are the device authorizations (RFC 8628) not yet redeemed, by device code.
	devices map[string]*deviceGrant
}

// The form and query fields used more than once.
const (
	fieldRedirect = "redirect_uri"
	fieldClientID = "client_id"
	fieldRefresh  = "refresh_token"
	fieldState    = "state"
)

type pendingCode struct {
	challenge, redirect, nonce string
	grant
}

// grant is who tokens are issued to: the client, and the resource it asked for (empty: none); and who signed in
// (empty: User).
type grant struct {
	client, resource, user string
	// scope is what was asked for; authTime when the person signed in (Unix seconds).
	scope    string
	authTime int64
}

// fieldResource names the resource a token is asked for (RFC 8707).
const fieldResource = "resource"

// fieldScope names the scopes asked for.
const fieldScope = "scope"

// TokenShape is a family of access tokens, as issuers write them for a client that asked for an API.
type TokenShape string

const (
	// ShapeStandard: "aud" the resource asked for (RFC 8707), "azp" the client, no "ver" (Keycloak, this issuer).
	ShapeStandard TokenShape = ""
	// ShapeRFC9068: "aud" the resource, "client_id" the client, no "azp".
	ShapeRFC9068 TokenShape = "rfc9068"
	// ShapeOkta: "aud" the resource, "cid" the client, "ver" 1.
	ShapeOkta TokenShape = "okta"
	// ShapeEntra: Entra ID version 2.0. The resource is ignored; "aud" is EntraAPI, "azp" the client, "ver" "2.0",
	// "scp" the scope names asked for after "<origin>/", "oid" the user's object ID, "tid" the tenant and "acct" 0
	// (a member; the optional claim the relay requires at Entra).
	ShapeEntra TokenShape = "entra"
)

// NewIssuer makes an issuer with a fresh signing key.
func NewIssuer() (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Issuer{
		User: "ada@example.test", ClientID: "web-ssh-page", key: key, keyID: "dev-" + randomText(4),
		codes: map[string]pendingCode{}, refresh: map[string]grant{}, counters: map[string]int{},
		devices: map[string]*deviceGrant{},
	}, nil
}

func randomText(bytes int) string {
	raw := make([]byte, bytes)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// Count says how many times an endpoint was used ("authorize", "code", "refresh", "client_credentials", "keys").
func (i *Issuer) Count(what string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.counters[what]
}

func (i *Issuer) counted(what string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.counters[what]++
}

// Sign returns a token with exactly these claims, signed with the issuer's key (RS256).
func (i *Issuer) Sign(claims map[string]any) string {
	return SignWith(i.key, i.keyID, claims)
}

// SignWith signs claims with any RSA key: tests use it for tokens the issuer never issued.
func SignWith(key *rsa.PrivateKey, keyID string, claims map[string]any) string {
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": keyID})
	body, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signed))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// KeyID is the ID of the issuer's signing key.
func (i *Issuer) KeyID() string { return i.keyID }

// Claims are the claims of a token for user and audience that is valid for lifetime from now.
func (i *Issuer) Claims(user, audience string, lifetime time.Duration) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss": i.URL, "aud": audience, "sub": "sub-" + user, "preferred_username": user, "name": "Ada Lovelace",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(lifetime).Unix(),
		// A unique token identifier, as Entra's "uti": two tokens issued in the same second are still two tokens.
		"uti": randomText(12),
	}
	for name, value := range i.Extra {
		claims[name] = value
	}
	if len(i.Groups) > 0 {
		claims["groups"] = i.Groups
	}
	return claims
}

// UserToken is a valid token for User and the page's client ID.
func (i *Issuer) UserToken() string {
	return i.Sign(i.Claims(i.User, i.ClientID, i.lifetime()))
}

func (i *Issuer) lifetime() time.Duration {
	if i.Lifetime > 0 {
		return i.Lifetime
	}
	return time.Hour
}

// Handler serves the issuer.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("GET /keys", i.keys)
	mux.HandleFunc("GET /authorize", i.authorize)
	mux.HandleFunc("POST /token", i.token)
	mux.HandleFunc("POST /devicecode", i.deviceCode)
	mux.HandleFunc("GET /logout", i.logout)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (i *Issuer) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"issuer": i.URL, "authorization_endpoint": i.URL + "/authorize", "token_endpoint": i.URL + "/token",
		"end_session_endpoint": i.URL + "/logout", "jwks_uri": i.URL + "/keys",
		"device_authorization_endpoint": i.URL + "/devicecode",
	})
}

func (i *Issuer) keys(w http.ResponseWriter, _ *http.Request) {
	i.counted("keys")
	public := i.key.PublicKey
	exponent := []byte{byte(public.E >> 16), byte(public.E >> 8), byte(public.E)}
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "kid": i.keyID,
		"n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(exponent),
	}}})
}

// authorize is the sign-in page of a real issuer, without the page: it checks the request and redirects back.
func (i *Issuer) authorize(w http.ResponseWriter, req *http.Request) {
	i.counted("authorize")
	query := req.URL.Query()
	redirect := query.Get(fieldRedirect)
	problem := i.authorizeProblem(query)
	back, ok := i.redirectTarget(query.Get(fieldClientID), redirect)
	if problem == "" && !ok {
		problem = "redirect_uri is not a URL"
	}
	if problem != "" {
		http.Error(w, "the fake issuer refuses this request: "+problem, http.StatusBadRequest)
		return
	}
	code := randomText(24)
	i.mu.Lock()
	i.codes[code] = pendingCode{
		challenge: query.Get("code_challenge"), redirect: redirect, nonce: query.Get("nonce"),
		grant: grant{
			client: query.Get(fieldClientID), resource: query.Get(fieldResource), user: i.cookieUser(req),
			scope: query.Get(fieldScope), authTime: time.Now().Unix(),
		},
	}
	i.mu.Unlock()
	answer := back.Query()
	answer.Set("code", code)
	answer.Set(fieldState, query.Get(fieldState))
	back.RawQuery = answer.Encode()
	http.Redirect(w, req, back.String(), http.StatusFound)
}

// cookieUser is who the browser's UserCookie names, when that is a plain user name; empty otherwise.
func (i *Issuer) cookieUser(req *http.Request) string {
	if i.UserCookie == "" {
		return ""
	}
	cookie, err := req.Cookie(i.UserCookie)
	if err != nil || !plainUser.MatchString(cookie.Value) {
		return ""
	}
	return cookie.Value
}

// plainUser is a user name the fake issuer takes from a cookie.
var plainUser = regexp.MustCompile(`^[a-z0-9._-]{1,64}@[a-z0-9.-]{1,64}$`)

// knownClient: the page's client, or the command-line client's or the agent app's where there is one.
func (i *Issuer) knownClient(client string) bool {
	return client != "" && (client == i.ClientID || i.nativeClient(client))
}

// nativeClient: the command-line client or the agent app, the clients that sign in with a loopback redirect.
func (i *Issuer) nativeClient(client string) bool {
	return client != "" && (client == i.CLIClientID || client == i.AgentClientID)
}

// redirectTarget is where authorize sends the browser back to: a native client's loopback address, rebuilt from the
// parts loopbackRedirect checked; the page's registered redirect where there is one (authorizeProblem has checked the
// request names it), and the address the request names where none is registered (RedirectURI "" accepts any).
func (i *Issuer) redirectTarget(client, redirect string) (*url.URL, bool) {
	if i.nativeClient(client) {
		return loopbackRedirect(redirect)
	}
	if i.RedirectURI != "" {
		redirect = i.RedirectURI
	}
	back, err := url.Parse(redirect)
	return back, err == nil
}

// loopbackRedirect is a native client's redirect, http on 127.0.0.1 and a port (RFC 8252, section 7.3), rebuilt from
// its scheme, port, path and query only: no user information ("http://127.0.0.1:@elsewhere/") and no fragment.
func loopbackRedirect(redirect string) (*url.URL, bool) {
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Hostname() != "127.0.0.1" {
		return nil, false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return nil, false
	}
	return &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.FormatUint(port, 10), Path: u.Path, RawQuery: u.RawQuery}, true
}

func isLoopbackRedirect(redirect string) bool {
	_, ok := loopbackRedirect(redirect)
	return ok
}

func (i *Issuer) authorizeProblem(query url.Values) string {
	redirect := query.Get(fieldRedirect)
	client := query.Get(fieldClientID)
	switch {
	case !i.knownClient(client):
		return "unknown client_id"
	case i.nativeClient(client) && !isLoopbackRedirect(redirect):
		return "the command-line client's redirect_uri must be a loopback address"
	case client == i.ClientID && (redirect == "" || (i.RedirectURI != "" && redirect != i.RedirectURI)):
		return "redirect_uri is not registered"
	case query.Get("response_type") != "code":
		return "response_type must be code"
	case query.Get("code_challenge_method") != "S256" || len(query.Get("code_challenge")) != 43:
		return "PKCE with S256 is required"
	case !strings.Contains(" "+query.Get(fieldScope)+" ", " openid "):
		return "scope must include openid"
	case query.Get(fieldState) == "":
		return "state is missing"
	}
	return ""
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func (i *Issuer) token(w http.ResponseWriter, req *http.Request) {
	origin := i.AllowOrigin
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Cache-Control", "no-store")
	if err := req.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	switch req.PostForm.Get("grant_type") {
	case "authorization_code":
		i.redeemCode(w, req.PostForm)
	case fieldRefresh:
		i.redeemRefresh(w, req.PostForm)
	case "client_credentials":
		i.clientCredentials(w, req.PostForm)
	case grantDeviceCode:
		i.redeemDevice(w, req.PostForm)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

func (i *Issuer) redeemCode(w http.ResponseWriter, form url.Values) {
	i.counted("code")
	i.mu.Lock()
	pending, ok := i.codes[form.Get("code")]
	delete(i.codes, form.Get("code"))
	i.mu.Unlock()
	digest := sha256.Sum256([]byte(form.Get("code_verifier")))
	verified := base64.RawURLEncoding.EncodeToString(digest[:]) == pending.challenge
	if !ok || !verified || form.Get(fieldRedirect) != pending.redirect || form.Get(fieldClientID) != pending.client {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	i.grantUser(w, pending.nonce, pending.grant, false)
}

func (i *Issuer) redeemRefresh(w http.ResponseWriter, form url.Values) {
	i.counted("refresh")
	i.mu.Lock()
	held, ok := i.refresh[form.Get(fieldRefresh)]
	delete(i.refresh, form.Get(fieldRefresh))
	i.mu.Unlock()
	if !ok || form.Get(fieldClientID) != held.client || (form.Has(fieldResource) && form.Get(fieldResource) != held.resource) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	// A refreshed ID token carries no nonce: there was no authorization request for it to answer. (Whether a given
	// real issuer does the same is that issuer's business; step-ca keys its "token already used" check on the nonce.)
	i.grantUser(w, "", held, true)
}

// grantUser answers a token request: an ID token, an access token and a refresh token that works once. The ID token
// is for the client; the access token too, unless a resource was asked for: then it is for the resource, with the
// client as its authorized party, written as Shape says for the command-line and agent clients.
func (i *Issuer) grantUser(w http.ResponseWriter, nonce string, to grant, refreshed bool) {
	user := i.User
	if to.user != "" {
		user = to.user
	}
	claims := i.Claims(user, to.client, i.lifetime())
	if to.authTime != 0 {
		claims["auth_time"] = to.authTime
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	access := i.Sign(claims)
	if i.nativeClient(to.client) || i.audienceFor(to) != "" {
		access = i.nativeAccess(user, to, refreshed)
	}
	refresh := randomText(24)
	i.mu.Lock()
	i.refresh[refresh] = to
	i.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"token_type": "Bearer", "expires_in": int(i.lifetime().Seconds()),
		"id_token": i.Sign(claims), "access_token": access, fieldRefresh: refresh,
	})
}

// nativeAccess is the access token of the command-line client or the agent app (or of a client that named a
// resource): for the resource, or as Shape writes it.
func (i *Issuer) nativeAccess(user string, to grant, refreshed bool) string {
	if i.Opaque && i.nativeClient(to.client) {
		return "opaque-" + randomText(24)
	}
	audience := i.audienceFor(to)
	if i.Shape == ShapeEntra && i.nativeClient(to.client) {
		audience = i.EntraAPI
	}
	if refreshed && i.RefreshAudience != "" && i.nativeClient(to.client) {
		audience = i.RefreshAudience
	}
	if audience == "" {
		audience = to.client
	}
	access := i.Claims(user, audience, i.lifetime())
	if to.authTime != 0 {
		access["auth_time"] = to.authTime
	}
	if to.client == i.AgentClientID && len(i.AgentRoles) > 0 {
		access["roles"] = i.AgentRoles
	}
	i.writeParty(access, to)
	return i.Sign(access)
}

// writeParty names the client in the claim Shape uses, and adds what that family adds.
func (i *Issuer) writeParty(access map[string]any, to grant) {
	switch {
	case !i.nativeClient(to.client) || i.Shape == ShapeStandard:
		access["azp"] = to.client
	case i.Shape == ShapeRFC9068:
		access["client_id"] = to.client
	case i.Shape == ShapeOkta:
		access["cid"], access["ver"] = to.client, 1
	case i.Shape == ShapeEntra:
		access["azp"], access["ver"], access["oid"] = to.client, "2.0", "oid-"+access["sub"].(string)
		access["acct"], access["tid"] = 0, "devauth-tenant"
		access["scp"] = entraScopes(to.scope)
	}
}

// entraScopes are the scope names of an API's scopes asked for ("https://host/Ssh.Session" gives "Ssh.Session"), as
// Entra writes them in "scp".
func entraScopes(asked string) string {
	var names []string
	for _, scope := range strings.Fields(asked) {
		if at := strings.LastIndex(scope, "/"); at > 0 {
			names = append(names, scope[at+1:])
		}
	}
	return strings.Join(names, " ")
}

// IgnoreResource makes the issuer write audience as the "aud" of every access token it issues to the command-line
// client from now on, whatever resource it asked for, as an issuer that ignores RFC 8707 does ("": stop).
func (i *Issuer) IgnoreResource(audience string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.fixedAudience = audience
}

// audienceFor is the audience of a grant's access token when it is not the client: the resource asked for, or the
// fixed audience of IgnoreResource for the command-line client.
func (i *Issuer) audienceFor(to grant) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.fixedAudience != "" && i.nativeClient(to.client) {
		return i.fixedAudience
	}
	return to.resource
}

func (i *Issuer) clientCredentials(w http.ResponseWriter, form url.Values) {
	i.counted("client_credentials")
	if i.RelayID == "" || form.Get(fieldClientID) != i.RelayID || form.Get("client_secret") != i.RelayCredential {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	audience := strings.TrimSuffix(form.Get(fieldScope), "/.default")
	claims := i.Claims("relay", audience, i.lifetime())
	delete(claims, "preferred_username")
	claims["azp"], claims["idtyp"], claims["roles"] = i.RelayID, "app", i.RelayRoles
	writeJSON(w, http.StatusOK, map[string]any{"token_type": "Bearer", "expires_in": int(i.lifetime().Seconds()), "access_token": i.Sign(claims)})
}

func (i *Issuer) logout(w http.ResponseWriter, req *http.Request) {
	i.counted("logout")
	// Back to the page's registered address only, never to one the request alone names.
	if i.RedirectURI == "" || req.URL.Query().Get("post_logout_redirect_uri") != i.RedirectURI {
		_, _ = w.Write([]byte("signed out"))
		return
	}
	http.Redirect(w, req, i.RedirectURI, http.StatusFound)
}

// Verify checks a token this issuer signed and returns its claims; ok is false for anything else, or expired.
func (i *Issuer) Verify(token string) (map[string]any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&i.key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil, false
	}
	expires, _ := claims["exp"].(float64)
	return claims, claims["iss"] == i.URL && time.Now().Unix() < int64(expires)
}
