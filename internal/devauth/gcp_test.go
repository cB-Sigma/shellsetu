package devauth

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	gcpTestProject = "shellsetu-test"
	gcpTestPrefix  = "shellsetu-kc-"
)

func newTestGCP(t *testing.T, location string) (*GCP, *Issuer, *httptest.Server) {
	t.Helper()
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.URL = "https://issuer.example"
	fake := NewGCP(issuer, issuer.ClientID, gcpTestProject, "shellsetu-people", "entra", location, gcpTestPrefix)
	server := httptest.NewServer(fake.Handler())
	t.Cleanup(server.Close)
	return fake, issuer, server
}

func exchangeForm(fake *GCP, token string) url.Values {
	form := url.Values{"subject_token": {token}, "options": {`{"userProject":"` + fake.QuotaProject + `"}`},
		"audience": {fmt.Sprintf("//iam.googleapis.com/locations/global/workforcePools/%s/providers/%s", fake.Pool, fake.Provider)}}
	for name, value := range gcpExchange {
		form.Set(name, value)
	}
	return form
}

func exchange(t *testing.T, server *httptest.Server, form url.Values) (int, map[string]any) {
	t.Helper()
	response, err := http.Post(server.URL+"/sts/v1/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer map[string]any
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

// accessTokenOf exchanges user's ID token and returns the access token.
func accessTokenOf(t *testing.T, fake *GCP, issuer *Issuer, server *httptest.Server, user string) string {
	t.Helper()
	status, answer := exchange(t, server, exchangeForm(fake, idToken(issuer, user, issuer.ClientID)))
	token, _ := answer["access_token"].(string)
	if status != http.StatusOK || token == "" || answer["expires_in"] != float64(900) {
		t.Fatalf("exchange: %d %v", status, answer)
	}
	return token
}

// secretCall calls Secret Manager as the page does; path is after /secretmanager/v1/.
func secretCall(t *testing.T, server *httptest.Server, method, path, token, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, server.URL+"/secretmanager/v1/"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Goog-User-Project", gcpTestProject)
	if body != "" {
		req.Header.Set("Content-Type", gcpJSON)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer map[string]any
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

func provision(t *testing.T, server *httptest.Server, sub string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, server.URL+"/_admin/provision?sub="+url.QueryEscape(sub), nil)
	response, err := http.DefaultClient.Do(req)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("provision: %v %v", response, err)
	}
	response.Body.Close()
	return GCPSecretID(gcpTestPrefix, sub)
}

func payloadOf(text string) string {
	body, _ := json.Marshal(map[string]any{"payload": map[string]string{
		"data": base64.StdEncoding.EncodeToString([]byte(text)), "dataCrc32c": fmt.Sprint(crc32.Checksum([]byte(text), gcpCastagnol)),
	}})
	return string(body)
}

func dataOf(answer map[string]any) string {
	payload, _ := answer["payload"].(map[string]any)
	data, _ := base64.StdEncoding.DecodeString(fmt.Sprint(payload["data"]))
	return string(data)
}

func TestGCPSecretID(t *testing.T) {
	if got := GCPSecretID(gcpTestPrefix, "abc"); got != "shellsetu-kc-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("GCPSecretID = %s", got)
	}
}

// TestGCPExchange: only this pool's exchange of a valid ID token for the page is answered.
func TestGCPExchange(t *testing.T) {
	fake, issuer, server := newTestGCP(t, "")
	accessTokenOf(t, fake, issuer, server, "ada")
	other, _ := NewIssuer()
	other.URL = issuer.URL
	cases := map[string]func(url.Values){
		"another audience": func(f url.Values) {
			f.Set("audience", "//iam.googleapis.com/locations/global/workforcePools/x/providers/entra")
		},
		"another client":   func(f url.Values) { f.Set("subject_token", idToken(issuer, "ada", "other-client")) },
		"another issuer":   func(f url.Values) { f.Set("subject_token", idToken(other, "ada", issuer.ClientID)) },
		"no quota project": func(f url.Values) { f.Del("options") },
		"an access token":  func(f url.Values) { f.Set("subject_token_type", "urn:ietf:params:oauth:token-type:access_token") },
	}
	for name, change := range cases {
		form := exchangeForm(fake, idToken(issuer, "ada", issuer.ClientID))
		change(form)
		if status, answer := exchange(t, server, form); status != http.StatusBadRequest || answer["access_token"] != nil {
			t.Errorf("%s: %d %v", name, status, answer)
		}
	}
}

// TestGCPIsolation: a person reaches their own secret only, and is told nothing of anyone else's.
func TestGCPIsolation(t *testing.T) {
	fake, issuer, server := newTestGCP(t, "")
	ada, grace := provision(t, server, "sub-ada"), provision(t, server, "sub-grace")
	adaToken := accessTokenOf(t, fake, issuer, server, "ada")
	own := "projects/" + gcpTestProject + "/secrets/" + ada
	status, answer := secretCall(t, server, http.MethodGet, own+"/versions/latest:access", adaToken, "")
	if status != http.StatusOK || dataOf(answer) != gcpEmptyKeychain || answer["name"] != "projects/123456789012/secrets/"+ada+"/versions/1" {
		t.Fatalf("own secret: %d %v", status, answer)
	}
	for _, path := range []string{
		"projects/" + gcpTestProject + "/secrets/" + grace + "/versions/latest:access",
		"projects/" + gcpTestProject + "/secrets/" + gcpTestPrefix + "nobody/versions/1:access",
		"projects/other-project/secrets/" + ada + "/versions/1:access",
		"projects/" + gcpTestProject + "/locations/europe-west3/secrets/" + ada + "/versions/1:access",
		"projects/" + gcpTestProject + "/secrets",
		own + "/versions",
	} {
		if status, _ := secretCall(t, server, http.MethodGet, path, adaToken, ""); status != http.StatusForbidden {
			t.Errorf("%s: %d", path, status)
		}
	}
	if status, _ := secretCall(t, server, http.MethodPost, "projects/"+gcpTestProject+"/secrets/"+grace+":addVersion", adaToken, payloadOf("x")); status != http.StatusForbidden {
		t.Errorf("add to another's secret: %d", status)
	}
	if status, _ := secretCall(t, server, http.MethodGet, own+"/versions/1:access", "ya29.unknown", ""); status != http.StatusUnauthorized {
		t.Errorf("an unknown token: %d", status)
	}
	if fake.Count(gcpCountDenied) != 7 {
		t.Errorf("denied %d times", fake.Count(gcpCountDenied))
	}
}

// TestGCPVersions: versions are numbered; latest can lag, by number never does; payloads are checked.
func TestGCPVersions(t *testing.T) {
	fake, issuer, server := newTestGCP(t, "europe-west3")
	id := provision(t, server, "sub-ada")
	token := accessTokenOf(t, fake, issuer, server, "ada")
	secret := "projects/" + gcpTestProject + "/locations/europe-west3/secrets/" + id
	if status, answer := secretCall(t, server, http.MethodPost, secret+":addVersion", token, payloadOf("two")); status != http.StatusOK || answer["name"] != "projects/123456789012/locations/europe-west3/secrets/"+id+"/versions/2" {
		t.Fatalf("add: %d %v", status, answer)
	}
	http.Post(server.URL+"/_admin/lag?versions=1", "", nil)
	if _, answer := secretCall(t, server, http.MethodGet, secret+"/versions/latest:access", token, ""); dataOf(answer) != gcpEmptyKeychain {
		t.Errorf("a lagging latest: %v", answer)
	}
	if _, answer := secretCall(t, server, http.MethodGet, secret+"/versions/2:access", token, ""); dataOf(answer) != "two" {
		t.Errorf("by number: %v", answer)
	}
	if status, _ := secretCall(t, server, http.MethodGet, secret+"/versions/3:access", token, ""); status != http.StatusNotFound {
		t.Errorf("past the newest: %d", status)
	}
	bad := strings.Replace(payloadOf("three"), `"dataCrc32c":"`, `"dataCrc32c":"1`, 1)
	for name, body := range map[string]string{"too large": payloadOf(strings.Repeat("x", gcpMaxPayload+1)), "checksum": bad, "not JSON": "{"} {
		if status, _ := secretCall(t, server, http.MethodPost, secret+":addVersion", token, body); status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, status)
		}
	}
	if status, _ := secretCall(t, server, http.MethodPost, secret+":addVersion", token, payloadOf(strings.Repeat("x", gcpMaxPayload))); status != http.StatusOK {
		t.Errorf("64 KiB exactly: %d", status)
	}
}

// TestGCPHold: a held addVersion waits for the other device's, and takes the number after it.
func TestGCPHold(t *testing.T) {
	fake, issuer, server := newTestGCP(t, "")
	id := provision(t, server, "sub-ada")
	token := accessTokenOf(t, fake, issuer, server, "ada")
	add := "projects/" + gcpTestProject + "/secrets/" + id + ":addVersion"
	if response, err := http.Post(server.URL+"/_admin/hold?sub=sub-ada", "", nil); err != nil || response.StatusCode != http.StatusNoContent {
		t.Fatalf("hold: %v %v", response, err)
	}
	var wg sync.WaitGroup
	var heldName any
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, answer := secretCall(t, server, http.MethodPost, add, token, payloadOf("held"))
		heldName = answer["name"]
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !fake.isWaiting(id) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, answer := secretCall(t, server, http.MethodPost, add, token, payloadOf("other")); answer["name"] != "projects/123456789012/secrets/"+id+"/versions/2" {
		t.Errorf("the other device's save: %v", answer)
	}
	wg.Wait()
	if heldName != "projects/123456789012/secrets/"+id+"/versions/3" {
		t.Errorf("the held save: %v", heldName)
	}
	response, _ := http.Get(server.URL + "/_admin/secrets")
	text, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if !strings.Contains(string(text), `"versions":3`) || strings.Contains(string(text), "held") {
		t.Errorf("secrets: %s", text)
	}
}

func (g *GCP) isWaiting(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, waiting := g.waiting[id]
	return waiting
}

// TestGCPDisable: an administrator's disabled newest version answers FAILED_PRECONDITION, until enabled again.
func TestGCPDisable(t *testing.T) {
	fake, issuer, server := newTestGCP(t, "")
	id := provision(t, server, "sub-ada")
	token := accessTokenOf(t, fake, issuer, server, "ada")
	latest := "projects/" + gcpTestProject + "/secrets/" + id + "/versions/latest:access"
	for _, step := range []struct {
		query  string
		status int
	}{{"", http.StatusBadRequest}, {"&enabled=1", http.StatusOK}} {
		if response, err := http.Post(server.URL+"/_admin/disable?sub=sub-ada"+step.query, "", nil); err != nil || response.StatusCode != http.StatusNoContent {
			t.Fatalf("disable: %v %v", response, err)
		}
		if status, answer := secretCall(t, server, http.MethodGet, latest, token, ""); status != step.status {
			t.Errorf("%q: %d %v", step.query, status, answer)
		}
	}
}
