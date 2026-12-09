package devauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// signInWith goes through the authorization endpoint with the cookie (empty: none) and redeems the code; it returns
// who the ID token, and the one refreshed from it, are for.
func signInWith(t *testing.T, issuer *Issuer, server *httptest.Server, cookie string) (string, string) {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{"client_id": {issuer.ClientID}, "redirect_uri": {"http://page.example/"}, "response_type": {"code"}, "scope": {"openid"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"}, "state": {"s"}, "nonce": {"n"}}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/authorize?"+query.Encode(), nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "devauth_user", Value: cookie})
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil || response.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %v %v", response, err)
	}
	back, _ := url.Parse(response.Header.Get("Location"))
	tokens := redeem(t, server, url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {"http://page.example/"}, "client_id": {issuer.ClientID}})
	refreshed := redeem(t, server, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"]}, "client_id": {issuer.ClientID}})
	return userOf(t, issuer, tokens["id_token"]), userOf(t, issuer, refreshed["id_token"])
}

func redeem(t *testing.T, server *httptest.Server, form url.Values) map[string]string {
	t.Helper()
	response, err := http.PostForm(server.URL+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	tokens := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&tokens)
	out := map[string]string{}
	for key, value := range tokens {
		if text, ok := value.(string); ok {
			out[key] = text
		}
	}
	return out
}

func userOf(t *testing.T, issuer *Issuer, token string) string {
	t.Helper()
	claims, ok := issuer.Verify(token)
	if !ok {
		t.Fatalf("not a token of the issuer: %q", token)
	}
	return claims["preferred_username"].(string) + " " + claims["sub"].(string)
}

// TestTheUserCookieSignsInAnotherPerson: with UserCookie, a browser that carries it signs in as the person it names,
// for that sign-in and its refreshes; without it, or with a value that is not a plain user name, as User.
func TestTheUserCookieSignsInAnotherPerson(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(issuer.Handler())
	t.Cleanup(server.Close)
	issuer.URL, issuer.RedirectURI = server.URL, "http://page.example/"
	ada := "ada@example.test sub-ada@example.test"
	if first, refreshed := signInWith(t, issuer, server, "grace@example.test"); first != ada || refreshed != ada {
		t.Errorf("without UserCookie: %q, %q", first, refreshed)
	}
	issuer.UserCookie = "devauth_user"
	grace := "grace@example.test sub-grace@example.test"
	if first, refreshed := signInWith(t, issuer, server, "grace@example.test"); first != grace || refreshed != grace {
		t.Errorf("with the cookie: %q, %q", first, refreshed)
	}
	for _, value := range []string{"", "Grace Hopper", "grace@example.test/x"} {
		if first, _ := signInWith(t, issuer, server, value); first != ada {
			t.Errorf("cookie %q: %q", value, first)
		}
	}
}

// redirectServer is an issuer on a test server with the page's registered redirect and a command-line client.
func redirectServer(t *testing.T) (*Issuer, *httptest.Server) {
	t.Helper()
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(issuer.Handler())
	t.Cleanup(server.Close)
	issuer.URL, issuer.RedirectURI, issuer.CLIClientID = server.URL, "http://page.example/", "cli"
	return issuer, server
}

// getWithoutFollowing is the status and Location of a GET to path on server, its redirect not followed.
func getWithoutFollowing(t *testing.T, server *httptest.Server, path string) (int, string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get(server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode, response.Header.Get("Location")
}

// authorizePath is a well-formed authorization request for the client and redirect.
func authorizePath(clientID, redirect string) string {
	return "/authorize?" + url.Values{"client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"openid"}, "code_challenge": {strings.Repeat("c", 43)}, "code_challenge_method": {"S256"}, "state": {"s"}}.Encode()
}

// TestNativeRedirectsStayOnLoopback: a native client's redirect must be http on 127.0.0.1 and a port, with nothing
// that moves it to another host, and is answered on that address with its path and query kept.
func TestNativeRedirectsStayOnLoopback(t *testing.T) {
	_, server := redirectServer(t)
	for _, redirect := range []string{"http://127.0.0.1:@elsewhere.example/", "http://127.0.0.1:1@elsewhere.example/",
		"http://127.0.0.1:/x", "http://127.0.0.1:0/x", "http://127.0.0.1:65536/x", "https://127.0.0.1:8000/x",
		"http://127.0.0.1.elsewhere.example:80/", "http://127.0.0.1:8000/x#f", "http://localhost:8000/x"} {
		if status, location := getWithoutFollowing(t, server, authorizePath("cli", redirect)); status != http.StatusBadRequest {
			t.Errorf("native redirect %q: %d %q", redirect, status, location)
		}
	}
	status, location := getWithoutFollowing(t, server, authorizePath("cli", "http://127.0.0.1:8000/call%2Fback?keep=1"))
	back, _ := url.Parse(location)
	if status != http.StatusFound || back.Host != "127.0.0.1:8000" || back.EscapedPath() != "/call%2Fback" || back.Query().Get("keep") != "1" || back.Query().Get("code") == "" {
		t.Errorf("native sign-in: %d %q", status, location)
	}
}

// TestThePageIsSentOnlyToItsRegisteredAddress: the page's sign-in and sign-out go back to RedirectURI only, and
// without one the page cannot sign in.
func TestThePageIsSentOnlyToItsRegisteredAddress(t *testing.T) {
	issuer, server := redirectServer(t)
	status, location := getWithoutFollowing(t, server, authorizePath(issuer.ClientID, "http://page.example/"))
	if back, _ := url.Parse(location); status != http.StatusFound || back.Host != "page.example" || back.Query().Get("code") == "" {
		t.Errorf("page sign-in: %d %q", status, location)
	}
	if status, location := getWithoutFollowing(t, server, "/logout?post_logout_redirect_uri="+url.QueryEscape("http://page.example/")); status != http.StatusFound || location != "http://page.example/" {
		t.Errorf("sign-out to the page: %d %q", status, location)
	}
	for _, back := range []string{"https://elsewhere.example/", "//elsewhere.example/", ""} {
		if status, location := getWithoutFollowing(t, server, "/logout?post_logout_redirect_uri="+url.QueryEscape(back)); status != http.StatusOK || location != "" {
			t.Errorf("sign-out to %q: %d %q", back, status, location)
		}
	}
	issuer.RedirectURI = ""
	if status, location := getWithoutFollowing(t, server, authorizePath(issuer.ClientID, "https://elsewhere.example/")); status != http.StatusBadRequest {
		t.Errorf("page sign-in without a registered redirect: %d %q", status, location)
	}
}
