package signin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// Session is a person's sign-in at one relay: what is needed to present a token and to renew it. It is what Store
// keeps; it holds credentials and is never printed.
type Session struct {
	// Server is the relay's address (https://ssh.example.com), the key the session is kept under.
	Server string `json:"server"`
	// The relay's sign-in settings at the time of the sign-in, and the issuer's token endpoint.
	Issuer        string `json:"issuer"`
	ClientID      string `json:"clientId"`
	Scopes        string `json:"scopes"`
	TokenUse      string `json:"tokenUse"`
	UserClaim     string `json:"userClaim"`
	TokenEndpoint string `json:"tokenEndpoint"`
	// Resource is what the tokens are for: the relay's origin (RFC 8707).
	Resource string `json:"resource,omitempty"`
	// User is who signed in (the user claim), for showing.
	User string `json:"user"`

	IDToken      string `json:"idToken,omitempty"`
	AccessToken  string `json:"accessToken,omitempty"`
	RefreshToken string `json:"refreshToken,omitempty"`
	// Expiry is when the token shown to the relay expires.
	Expiry time.Time `json:"expiry"`
}

// renewMargin: a token with less than this left is renewed before it is shown, so that it is still valid when the
// relay checks it.
const renewMargin = 2 * time.Minute

// ErrSignedOut means there is no usable sign-in: the person has to run `shellsetu login`.
var ErrSignedOut = errors.New("you are not signed in to this server (or your sign-in has expired); run `shellsetu login` first")

// tokenAnswer is a token endpoint's answer.
type tokenAnswer struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

// newSession builds a session from a token answer. nonce, when not empty, must be the ID token's: an ID token for
// another sign-in is refused.
func newSession(server string, settings Settings, endpoints Endpoints, answer tokenAnswer, nonce string, now time.Time) (*Session, error) {
	session := &Session{
		Server: server, Issuer: settings.Issuer, ClientID: settings.ClientID, Scopes: settings.Scopes,
		TokenUse: settings.TokenUse, UserClaim: settings.UserClaim, TokenEndpoint: endpoints.Token, Resource: settings.Resource,
	}
	if nonce != "" && answer.IDToken != "" && textClaim(claims(answer.IDToken), "nonce") != nonce {
		return nil, errors.New("the sign-in answer does not belong to this sign-in (its nonce differs); try again")
	}
	if err := session.take(answer, now); err != nil {
		return nil, err
	}
	return session, nil
}

// take keeps the tokens of an answer. What a renewal does not send again (a refresh token, the user) is kept. An
// answer whose access token is not bound to this relay changes nothing: the session keeps the tokens it had, and a
// rotated refresh token in that answer is dropped with it (where the issuer rotates them, the person signs in again).
func (s *Session) take(answer tokenAnswer, now time.Time) error {
	next := *s
	if answer.IDToken != "" {
		next.IDToken = answer.IDToken
	}
	if answer.AccessToken != "" {
		next.AccessToken = answer.AccessToken
	}
	if answer.RefreshToken != "" {
		next.RefreshToken = answer.RefreshToken
	}
	bearer := next.Bearer()
	if bearer == "" {
		return fmt.Errorf("the sign-in service sent no %s, which this server's relay is set to take", s.TokenUse)
	}
	if err := next.checkBinding(); err != nil {
		return err
	}
	next.Expiry = expiryOf(bearer)
	if next.Expiry.IsZero() {
		next.Expiry = now.Add(time.Duration(max(answer.ExpiresIn, 60)) * time.Second)
	}
	if user := firstText(textClaim(claims(next.IDToken), next.UserClaim), textClaim(claims(bearer), next.UserClaim)); user != "" {
		next.User = user
	}
	*s = next
	return nil
}

// checkBinding refuses a token that is not an access token bound to this relay, before it is kept or shown to anyone:
// the relay checks the same (oidc.CLIBinding), but a token for another relay must not even reach this one. A session
// set to show the relay anything but an access token is refused too: an ID token is bound to no relay. The token came
// from the issuer over TLS, so its claims are read without verifying the signature. At Entra ID "aud" is the API's
// application ID, which the client cannot know; there the scope it asked for, its own, binds the token.
func (s *Session) checkBinding() error {
	if s.TokenUse != UseAccessToken {
		return fmt.Errorf("the command-line client shows the relay only an access token bound to %s, not the %s", s.Resource, s.TokenUse)
	}
	entra := oidc.IsEntra(s.Issuer)
	binding := oidc.CLIBinding{Entra: entra, ClientID: s.ClientID}
	if !entra {
		binding.Audience = s.Resource
	}
	why := "opaque or for another audience"
	if decoded := rawClaims(s.AccessToken); decoded != nil {
		problem := binding.Problem(decoded)
		if problem == "" {
			return nil
		}
		if problem != oidc.ProblemAudience {
			why = problem
		}
	}
	return fmt.Errorf("the sign-in service issued a token that is not bound to %s (%s); the administrator must configure a JWT access token for this server, see docs/GUIDE.md", s.Resource, why)
}

func firstText(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// Bearer is the token shown to the relay: the ID token or the access token, as the relay's settings say.
func (s *Session) Bearer() string {
	if s.TokenUse == UseAccessToken {
		return s.AccessToken
	}
	return s.IDToken
}

// Usable reports whether the token can be shown as it is at now.
func (s *Session) Usable(now time.Time) bool {
	return s.Bearer() != "" && s.Expiry.Sub(now) > renewMargin
}

// Refresh renews the tokens with the refresh token. Without one, or when the issuer refuses it, the sign-in is over
// (ErrSignedOut); an issuer that cannot be asked is another error, and the tokens are left as they were.
func (s *Session) Refresh(ctx context.Context, client *http.Client, now time.Time) error {
	if s.RefreshToken == "" {
		return ErrSignedOut
	}
	form := url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {s.RefreshToken}, fieldClientID: {s.ClientID}, "scope": {s.Scopes},
	}
	withResource(form, s.Issuer, s.Resource)
	var answer tokenAnswer
	err := postForm(ctx, client, s.TokenEndpoint, form, &answer)
	var refused *OAuthError
	if errors.As(err, &refused) {
		return fmt.Errorf("%w (%s)", ErrSignedOut, refused.Code)
	}
	if err != nil {
		return fmt.Errorf("the sign-in could not be renewed: %w", err)
	}
	return s.take(answer, now)
}
