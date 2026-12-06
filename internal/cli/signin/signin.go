// Package signin is the command-line client's sign-in (cmd/shellsetu): the same OpenID Connect issuer and client ID
// as the page, read from the relay's /api/v1/config, with the two flows a native application uses. The
// authorization code flow with PKCE and a loopback redirect (RFC 8252) opens the system browser; the device
// authorization grant (RFC 8628) is for machines without one. The tokens are kept by Store (the OS keychain, or a
// file only the user can read) and renewed with the refresh token.
//
// Nothing here prints or logs a token. The relay verifies every token it is shown; this package reads claims (who,
// until when) only to know what to show and when to renew.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Settings is the sign-in part of the relay's /api/v1/config: the page's own settings, which the command-line client
// uses as they are (no configuration of its own).
type Settings struct {
	// State is "off" (the relay asks for no sign-in), "on", "misconfigured" or "unavailable".
	State     string `json:"state"`
	Issuer    string `json:"issuer"`
	ClientID  string `json:"clientId"`
	Scopes    string `json:"scopes"`
	TokenUse  string `json:"tokenUse"`
	UserClaim string `json:"userClaim"`
	// Resource is what the token is asked for (RFC 8707): the relay's origin. Empty for the page's settings.
	Resource string `json:"-"`
	// MaxAuthAge is the oldest sign-in the relay takes, in seconds (OIDC_MAX_AUTH_AGE; 0: none). A sign-in then asks
	// the issuer for one no older (max_age) and for the person to sign in again (prompt=login).
	MaxAuthAge int64 `json:"maxAuthAge,omitempty"`
}

// The values of Settings.TokenUse: which token is shown to the relay.
const (
	UseIDToken     = "id_token"
	UseAccessToken = "access_token"
)

// Endpoints are the issuer's, from its discovery document.
type Endpoints struct {
	Issuer              string `json:"issuer"`
	Authorization       string `json:"authorization_endpoint"`
	Token               string `json:"token_endpoint"`
	DeviceAuthorization string `json:"device_authorization_endpoint"`
}

// answerLimit bounds what is read of an issuer's answer.
const answerLimit = 1 << 20

// Discover reads the issuer's discovery document and checks it is the issuer's own, and that the issuer and every
// endpoint in it are https (http only for an issuer on this machine, and then only endpoints on this machine): a code,
// a verifier or a token never travels in clear, and nothing but a web address reaches the browser.
func Discover(ctx context.Context, client *http.Client, issuer string) (Endpoints, error) {
	if err := SecureAddress(issuer, issuer); err != nil {
		return Endpoints{}, fmt.Errorf("the sign-in issuer %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, requestWait)
	defer cancel()
	address := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return Endpoints{}, fmt.Errorf("the sign-in issuer's address %q cannot be used: %w", issuer, err)
	}
	var endpoints Endpoints
	if err := exchange(client, req, &endpoints); err != nil {
		return Endpoints{}, fmt.Errorf("the sign-in issuer's discovery document could not be read: %w", err)
	}
	if strings.TrimSuffix(endpoints.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
		return Endpoints{}, fmt.Errorf("the discovery document at %s names another issuer (%q)", address, endpoints.Issuer)
	}
	if endpoints.Token == "" {
		return Endpoints{}, errors.New("the sign-in issuer's discovery document names no token endpoint")
	}
	for _, endpoint := range []string{endpoints.Authorization, endpoints.Token, endpoints.DeviceAuthorization} {
		if endpoint == "" {
			continue
		}
		if err := SecureAddress(endpoint, issuer); err != nil {
			return Endpoints{}, fmt.Errorf("the issuer's discovery document names an endpoint that cannot be used: %w", err)
		}
	}
	return endpoints, nil
}

// requestWait bounds one request to the issuer.
const requestWait = 30 * time.Second

// SecureAddress says why address may not be used with the issuer at issuer: it must be https, or http on this
// machine (127.0.0.1, ::1, localhost) when the issuer itself is on this machine (development and tests).
func SecureAddress(address, issuer string) error {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("%q is not a web address", address)
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(parsed) && isLoopbackAddress(issuer) {
			return nil
		}
	}
	return fmt.Errorf("%q is not https", address)
}

func isLoopbackAddress(address string) bool {
	parsed, err := url.Parse(address)
	return err == nil && isLoopback(parsed)
}

func isLoopback(address *url.URL) bool {
	host := address.Hostname()
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// OAuthError is an issuer's refusal: its error code and, when it gave one, the first line of its description.
type OAuthError struct {
	Code        string
	Description string
	Status      int
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("the sign-in service refused: %s (%s)", e.Description, e.Code)
	}
	return "the sign-in service refused: " + e.Code
}

// exchange sends req and decodes a 2xx JSON answer into out. A 4xx with an OAuth error body is an *OAuthError.
func exchange(client *http.Client, req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach %s: %w", req.URL.Host, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, answerLimit))
	if err != nil {
		return err
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("%s answered something that is not JSON", req.URL.Host)
		}
		return nil
	}
	var refusal struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &refusal) == nil && refusal.Error != "" {
		line, _, _ := strings.Cut(strings.TrimSpace(refusal.Description), "\n")
		return &OAuthError{Code: refusal.Error, Description: strings.TrimSpace(line), Status: response.StatusCode}
	}
	return fmt.Errorf("%s answered HTTP status %d", req.URL.Host, response.StatusCode)
}

// postForm sends form to the token (or device) endpoint and decodes the answer.
func postForm(ctx context.Context, client *http.Client, endpoint string, form url.Values, out any) error {
	ctx, cancel := context.WithTimeout(ctx, requestWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return exchange(client, req, out)
}

// randomValue is n random bytes, base64url without padding.
func randomValue(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// NewVerifier is a PKCE code verifier (RFC 7636): 64 characters from the unreserved set.
func NewVerifier() string { return randomValue(48) }

// Challenge is the S256 code challenge of a verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// claims decodes a JWT's payload without verifying it: the relay verifies; this only reads what to show and when
// the token expires. Nil for anything that is not a JWT.
func claims(token string) map[string]any {
	var decoded map[string]any
	if !payload(token, &decoded) {
		return nil
	}
	return decoded
}

// rawClaims is a JWT's payload, its claims undecoded; nil for anything that is not a JWT with a JSON payload.
func rawClaims(token string) map[string]json.RawMessage {
	var decoded map[string]json.RawMessage
	if !payload(token, &decoded) {
		return nil
	}
	return decoded
}

// payload decodes the payload of a three-part JWT into out, without verifying it.
func payload(token string, out any) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	return err == nil && json.Unmarshal(raw, out) == nil
}

func textClaim(decoded map[string]any, name string) string {
	text, _ := decoded[name].(string)
	return text
}

// expiryOf is when a JWT expires; zero when it says nothing.
func expiryOf(token string) time.Time {
	seconds, ok := claims(token)["exp"].(float64)
	if !ok {
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0)
}
