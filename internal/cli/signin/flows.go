package signin

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/cb-sigma/shellsetu/internal/cli/clitext"
	"github.com/cb-sigma/shellsetu/internal/oidc"
)

// Flow signs a person in at the issuer the relay names.
type Flow struct {
	// Server is the relay's address; the session is kept under it.
	Server    string
	Settings  Settings
	Endpoints Endpoints
	HTTP      *http.Client
	// OpenBrowser opens an address in the system browser. An error is not fatal: the address is also printed.
	OpenBrowser func(address string) error
	// Say tells the person something (on standard error). It is never given a token.
	Say func(text string)
	// Timeout bounds the browser sign-in; zero is DefaultTimeout.
	Timeout time.Duration
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
}

// DefaultTimeout is how long the browser sign-in waits for the issuer to send the person back.
const DefaultTimeout = 5 * time.Minute

// callbackPath is the loopback redirect's path.
const callbackPath = "/callback"

func (f *Flow) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// callback is what the issuer sent the browser back with.
type callback struct {
	code string
	err  error
}

// Loopback runs the authorization code flow with PKCE through the system browser, with the redirect to a listener
// on 127.0.0.1 and a port the system chose (RFC 8252, section 7.3). Only a redirect that carries this sign-in's
// state is taken; the code is redeemed with this sign-in's verifier, and the ID token must carry its nonce.
func (f *Flow) Loopback(ctx context.Context) (*Session, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("could not listen on 127.0.0.1 for the sign-in's answer: %w", err)
	}
	redirect := "http://" + listener.Addr().String() + callbackPath
	verifier, state, nonce := NewVerifier(), randomValue(24), randomValue(24)
	address, err := authorizationURL(f.Endpoints.Authorization, f.Settings, redirect, state, nonce, Challenge(verifier))
	if err == nil {
		// Only a web address is handed to the system's opener (never file:, smb: or another handler's scheme).
		err = SecureAddress(address, f.Settings.Issuer)
	}
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	answers := make(chan callback, 1)
	server := &http.Server{Handler: callbackHandler(state, answers, f.say), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()

	f.say("Opening the sign-in page in your browser. If it does not open, visit:\n  " + clitext.Printable(address))
	if f.OpenBrowser != nil {
		if err := f.OpenBrowser(address); err != nil {
			f.say("The browser could not be opened (" + err.Error() + "); open the address above yourself.")
		}
	}
	code, err := f.waitForCode(ctx, answers)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		fieldClientID: {f.Settings.ClientID}, "code_verifier": {verifier},
	}
	withResource(form, f.Settings.Issuer, f.Settings.Resource)
	var answer tokenAnswer
	if err := postForm(ctx, f.HTTP, f.Endpoints.Token, form, &answer); err != nil {
		return nil, fmt.Errorf("the sign-in code could not be redeemed: %w", err)
	}
	return newSession(f.Server, f.Settings, f.Endpoints, answer, nonce, f.now())
}

// waitForCode waits for the redirect, at most Timeout.
func (f *Flow) waitForCode(ctx context.Context, answers <-chan callback) (string, error) {
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case answer := <-answers:
		return answer.code, answer.err
	case <-timer.C:
		return "", fmt.Errorf("no answer from the sign-in page within %s; run `shellsetu login` again", timeout)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// authorizationURL is the issuer's authorization endpoint with the request's parameters.
func authorizationURL(endpoint string, settings Settings, redirect, state, nonce, challenge string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("the issuer's authorization endpoint %q cannot be used", endpoint)
	}
	query := parsed.Query()
	query.Set("response_type", "code")
	query.Set("client_id", settings.ClientID)
	query.Set("redirect_uri", redirect)
	query.Set("scope", settings.Scopes)
	query.Set("state", state)
	query.Set("nonce", nonce)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	withResource(query, settings.Issuer, settings.Resource)
	if settings.MaxAuthAge > 0 {
		query.Set("max_age", strconv.FormatInt(settings.MaxAuthAge, 10))
		query.Set("prompt", "login")
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

// fieldResource names the resource a token is asked for (RFC 8707): the relay's origin, so that the token is for that
// relay alone.
const fieldResource = "resource"

// withResource adds the resource to a request, where there is one, except at Entra ID: its version 2.0 endpoints
// refuse the parameter (AADSTS901002), and the scope names the relay there (oidc.EntraCLIScopes).
func withResource(values url.Values, issuer, resource string) {
	if resource != "" && !oidc.IsEntra(issuer) {
		values.Set(fieldResource, resource)
	}
}

// callbackHandler answers the browser's return to the loopback listener. A request without this sign-in's state is
// refused and the sign-in goes on waiting: it was not sent by the issuer for this sign-in.
func callbackHandler(state string, answers chan<- callback, say func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != callbackPath || req.Method != http.MethodGet {
			http.NotFound(w, req)
			return
		}
		query := req.URL.Query()
		if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(state)) != 1 {
			say("A sign-in answer arrived that does not belong to this sign-in (its state differs); it was ignored.")
			page(w, http.StatusBadRequest, "This answer does not belong to the sign-in that is waiting. Close this tab.")
			return
		}
		answer := callback{code: query.Get("code")}
		switch {
		case query.Get("error") != "":
			answer.err = &OAuthError{Code: query.Get("error"), Description: query.Get("error_description")}
		case answer.code == "":
			answer.err = errors.New("the sign-in page sent no code back")
		}
		if answer.err != nil {
			page(w, http.StatusOK, "The sign-in did not succeed. Close this tab and look at the terminal.")
		} else {
			page(w, http.StatusOK, "You are signed in to shellsetu. You can close this tab.")
		}
		select {
		case answers <- answer:
		default:
		}
	})
}

// page answers the browser with a sentence.
func page(w http.ResponseWriter, status int, sentence string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><title>shellsetu</title><p>%s</p>", html.EscapeString(sentence))
}

func (f *Flow) say(text string) {
	if f.Say != nil {
		f.Say(text)
	}
}

// fieldClientID is the form field that names the client.
const fieldClientID = "client_id"

// errDeviceExpired: the person did not finish in time.
var errDeviceExpired = errors.New("the device code expired before the sign-in was finished; run `shellsetu login --device` again")

// deviceGrantType is the device flow's grant type (RFC 8628, section 3.4).
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// deviceAnswer is the device authorization endpoint's answer. verification_url is the name some issuers used
// before the RFC.
type deviceAnswer struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURL         string `json:"verification_url"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	Message                 string `json:"message"`
}

// The device flow's timing when the issuer says nothing (RFC 8628: 5 seconds), and its bounds.
const (
	defaultDeviceInterval = 5 * time.Second
	slowDownStep          = 5 * time.Second
	maxDeviceWait         = 15 * time.Minute
)

// Device runs the device authorization grant (RFC 8628): it prints an address and a code for the person to enter on
// any device with a browser, and polls the token endpoint until they have.
func (f *Flow) Device(ctx context.Context) (*Session, error) {
	if f.Endpoints.DeviceAuthorization == "" {
		return nil, errors.New("the sign-in issuer offers no device sign-in (its discovery document names no device_authorization_endpoint); sign in without --device")
	}
	var device deviceAnswer
	form := url.Values{fieldClientID: {f.Settings.ClientID}, "scope": {f.Settings.Scopes}}
	withResource(form, f.Settings.Issuer, f.Settings.Resource)
	if err := postForm(ctx, f.HTTP, f.Endpoints.DeviceAuthorization, form, &device); err != nil {
		return nil, fmt.Errorf("the device sign-in could not be started: %w", err)
	}
	if device.DeviceCode == "" || device.UserCode == "" {
		return nil, errors.New("the sign-in issuer's device answer has no device code or user code")
	}
	if err := f.checkVerification(device); err != nil {
		return nil, err
	}
	f.say(deviceInstructions(device))
	answer, err := f.pollDevice(ctx, device)
	if err != nil {
		return nil, err
	}
	return newSession(f.Server, f.Settings, f.Endpoints, answer, "", f.now())
}

// checkVerification refuses a device answer whose verification addresses are not https: the person is sent there to
// sign in.
func (f *Flow) checkVerification(device deviceAnswer) error {
	addresses := []string{firstText(device.VerificationURI, device.VerificationURL)}
	if device.VerificationURIComplete != "" {
		addresses = append(addresses, device.VerificationURIComplete)
	}
	for _, address := range addresses {
		if err := SecureAddress(address, f.Settings.Issuer); err != nil {
			return fmt.Errorf("the issuer's device answer names a verification address that cannot be used: %w", err)
		}
	}
	return nil
}

// deviceInstructions is what the person is told to do.
func deviceInstructions(device deviceAnswer) string {
	text := "To sign in, open " + firstText(device.VerificationURI, device.VerificationURL) + " on any device and enter the code " + device.UserCode + "."
	if device.VerificationURIComplete != "" {
		text += "\nOr open " + device.VerificationURIComplete
	}
	return clitext.Printable(text)
}

// pollDevice asks the token endpoint until the person has approved, declined or the code expired.
func (f *Flow) pollDevice(ctx context.Context, device deviceAnswer) (tokenAnswer, error) {
	interval := defaultDeviceInterval
	if device.Interval > 0 {
		interval = time.Duration(device.Interval) * time.Second
	}
	wait := maxDeviceWait
	if device.ExpiresIn > 0 {
		wait = min(wait, time.Duration(device.ExpiresIn)*time.Second)
	}
	deadline := f.now().Add(wait)
	form := url.Values{"grant_type": {deviceGrantType}, "device_code": {device.DeviceCode}, fieldClientID: {f.Settings.ClientID}}
	withResource(form, f.Settings.Issuer, f.Settings.Resource)
	unreachable := 0
	for f.now().Before(deadline) {
		if err := sleep(ctx, interval); err != nil {
			return tokenAnswer{}, err
		}
		var answer tokenAnswer
		err := postForm(ctx, f.HTTP, f.Endpoints.Token, form, &answer)
		next, done, failure := devicePollOutcome(err, interval)
		// A poll that did not reach the issuer is tried again, a few times in a row.
		if unreachable, done = transient(err, unreachable, done); done {
			return answer, failure
		}
		interval = next
	}
	return tokenAnswer{}, errDeviceExpired
}

// maxUnreachable is how many polls in a row may fail to reach the issuer before the device sign-in gives up.
const maxUnreachable = 3

// transient counts polls in a row that did not reach the issuer (an error that is not the issuer's answer), and keeps
// polling through up to maxUnreachable of them.
func transient(err error, unreachable int, done bool) (int, bool) {
	var refused *OAuthError
	if err == nil || errors.As(err, &refused) {
		return 0, done
	}
	unreachable++
	return unreachable, unreachable > maxUnreachable
}

// devicePollOutcome reads one poll's error: keep polling (at the interval returned), or done with failure (nil:
// the tokens arrived).
func devicePollOutcome(err error, interval time.Duration) (time.Duration, bool, error) {
	var refused *OAuthError
	if err == nil {
		return interval, true, nil
	}
	if !errors.As(err, &refused) {
		return interval, true, fmt.Errorf("the device sign-in failed: %w", err)
	}
	switch refused.Code {
	case "authorization_pending":
		return interval, false, nil
	case "slow_down":
		return interval + slowDownStep, false, nil
	case "access_denied":
		return interval, true, errors.New("the sign-in was declined at the issuer")
	case "expired_token":
		return interval, true, errDeviceExpired
	}
	return interval, true, fmt.Errorf("the device sign-in failed: %w", err)
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
