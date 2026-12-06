package devauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	testRegion = "eu-central-1"
	testRole   = "arn:aws:iam::123456789012:role/kc"
	testPrefix = "shellsetu/kc/"
)

type testCredentials struct{ keyID, secret, token string }

func newTestAWS(t *testing.T) (*AWS, *Issuer, *httptest.Server) {
	t.Helper()
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.URL = "https://issuer.example"
	fake := NewAWS(issuer, issuer.ClientID, testRegion, testRole, testPrefix)
	server := httptest.NewServer(fake.Handler())
	t.Cleanup(server.Close)
	return fake, issuer, server
}

func idToken(issuer *Issuer, user, audience string) string {
	return issuer.Sign(issuer.Claims(user, audience, time.Hour))
}

func assumeRole(t *testing.T, server *httptest.Server, form url.Values) (*http.Response, string) {
	t.Helper()
	response, err := http.Post(server.URL+"/sts/", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text, _ := io.ReadAll(response.Body)
	return response, string(text)
}

func stsForm(token string) url.Values {
	return url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {testRole}, "RoleSessionName": {"shellsetu-test"}, "WebIdentityToken": {token}, "DurationSeconds": {"900"}}
}

func credentialsFor(t *testing.T, server *httptest.Server, token string) testCredentials {
	t.Helper()
	response, text := assumeRole(t, server, stsForm(token))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("STS answered %d: %s", response.StatusCode, text)
	}
	element := func(name string) string {
		match := regexp.MustCompile("<" + name + ">([^<]+)</" + name + ">").FindStringSubmatch(text)
		if match == nil {
			t.Fatalf("no %s in %s", name, text)
		}
		return match[1]
	}
	return testCredentials{keyID: element("AccessKeyId"), secret: element("SecretAccessKey"), token: element("SessionToken")}
}

// signedCall makes a Secrets Manager request signed as the page's signer does; change edits it after signing.
func signedCall(t *testing.T, server *httptest.Server, creds testCredentials, operation string, input map[string]any, change func(*http.Request)) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(input)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/secretsmanager/", strings.NewReader(string(body)))
	stamp := time.Now().UTC().Format(awsDateFormat)
	req.Header.Set("Content-Type", awsJSON)
	req.Header.Set("X-Amz-Target", "secretsmanager."+operation)
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Security-Token", creds.token)
	host := strings.TrimPrefix(server.URL, "http://")
	signed := "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
	headers := "content-type:" + awsJSON + "\nhost:" + host + "\nx-amz-date:" + stamp + "\nx-amz-security-token:" + creds.token + "\nx-amz-target:secretsmanager." + operation + "\n"
	payload := sha256.Sum256(body)
	canonical := "POST\n/secretsmanager/\n\n" + headers + "\n" + signed + "\n" + hex.EncodeToString(payload[:])
	digest := sha256.Sum256([]byte(canonical))
	scope := stamp[:8] + "/" + testRegion + "/secretsmanager/aws4_request"
	key := []byte("AWS4" + creds.secret)
	for _, part := range []string{stamp[:8], testRegion, "secretsmanager", "aws4_request"} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(digest[:])))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.keyID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac.Sum(nil)))
	if change != nil {
		change(req)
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

func errorOf(answer map[string]any) string {
	errorType, _ := answer["__type"].(string)
	return errorType
}

// TestTheAWSStandInExchangesOnlyGoodIDTokens: STS answers credentials only for an ID token of this issuer for the
// page's client, for the role, unsigned, for 900 seconds.
func TestTheAWSStandInExchangesOnlyGoodIDTokens(t *testing.T) {
	fake, issuer, server := newTestAWS(t)
	good := idToken(issuer, "ada@example.test", issuer.ClientID)
	credentialsFor(t, server, good)
	other, _ := NewIssuer()
	other.URL = issuer.URL
	cases := map[string]url.Values{
		"another audience": stsForm(idToken(issuer, "ada@example.test", "someone-else")),
		"another issuer":   stsForm(idToken(other, "ada@example.test", issuer.ClientID)),
		"not a token":      stsForm("not-a-token"),
		"another role": func() url.Values {
			f := stsForm(good)
			f.Set("RoleArn", "arn:aws:iam::123456789012:role/admin")
			return f
		}(),
		"longer session":    func() url.Values { f := stsForm(good); f.Set("DurationSeconds", "3600"); return f }(),
		"another action":    func() url.Values { f := stsForm(good); f.Set("Action", "AssumeRole"); return f }(),
		"bad session name":  func() url.Values { f := stsForm(good); f.Set("RoleSessionName", "a b"); return f }(),
		"no role session":   func() url.Values { f := stsForm(good); f.Del("RoleSessionName"); return f }(),
		"no duration given": func() url.Values { f := stsForm(good); f.Del("DurationSeconds"); return f }(),
	}
	for name, form := range cases {
		if response, text := assumeRole(t, server, form); response.StatusCode == http.StatusOK || !strings.Contains(text, "<Code>") {
			t.Errorf("%s: %d %s", name, response.StatusCode, text)
		}
	}
	signedSTS, _ := http.NewRequest(http.MethodPost, server.URL+"/sts/", strings.NewReader(stsForm(good).Encode()))
	signedSTS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	signedSTS.Header.Set("Authorization", "AWS4-HMAC-SHA256 anything")
	if response, err := http.DefaultClient.Do(signedSTS); err != nil || response.StatusCode != http.StatusBadRequest {
		t.Errorf("a signed STS request was taken: %v %v", response, err)
	}
	if fake.Count("AssumeRoleWithWebIdentity") != 1 || fake.Count(awsCountBadIdentity) != 3 {
		t.Errorf("counts: %d exchanged, %d refused", fake.Count("AssumeRoleWithWebIdentity"), fake.Count(awsCountBadIdentity))
	}
}

// TestTheAWSStandInKeepsEachPersonsOwnSecret: create, read and update one's own secret (TestTheAWSStandInRefusesOtherSecrets:
// nothing else).
func TestTheAWSStandInKeepsEachPersonsOwnSecret(t *testing.T) {
	_, issuer, server := newTestAWS(t)
	ada := credentialsFor(t, server, idToken(issuer, "ada@example.test", issuer.ClientID))
	adaName := testPrefix + "sub-ada@example.test/keychain"

	if status, answer := signedCall(t, server, ada, "GetSecretValue", map[string]any{"SecretId": adaName}, nil); status != http.StatusBadRequest || errorOf(answer) != awsNotFound {
		t.Fatalf("read before create: %d %v", status, answer)
	}
	if status, answer := signedCall(t, server, ada, "PutSecretValue", map[string]any{"SecretId": adaName, "SecretString": "{}", "ClientRequestToken": "t0"}, nil); errorOf(answer) != awsNotFound {
		t.Fatalf("put before create: %d %v", status, answer)
	}
	if status, answer := signedCall(t, server, ada, "CreateSecret", map[string]any{"Name": adaName, "SecretString": `{"v":1}`, "ClientRequestToken": "t1"}, nil); status != http.StatusOK {
		t.Fatalf("create: %d %v", status, answer)
	}
	if _, answer := signedCall(t, server, ada, "CreateSecret", map[string]any{"Name": adaName, "SecretString": `{"v":1}`, "ClientRequestToken": "t1"}, nil); errorOf(answer) != awsExists {
		t.Errorf("second create: %v", answer)
	}
	for range 2 {
		if status, answer := signedCall(t, server, ada, "PutSecretValue", map[string]any{"SecretId": adaName, "SecretString": `{"v":2}`, "ClientRequestToken": "t2"}, nil); status != http.StatusOK || answer["VersionId"] != "t2" {
			t.Errorf("put (and its retry): %d %v", status, answer)
		}
	}
	if status, answer := signedCall(t, server, ada, "GetSecretValue", map[string]any{"SecretId": adaName}, nil); status != http.StatusOK || answer["SecretString"] != `{"v":2}` {
		t.Errorf("read: %d %v", status, answer)
	}
}

// TestTheAWSStandInRefusesOtherSecrets: another person's name, a name of one's own choosing, any other operation and
// an oversized value are refused.
func TestTheAWSStandInRefusesOtherSecrets(t *testing.T) {
	fake, issuer, server := newTestAWS(t)
	ada := credentialsFor(t, server, idToken(issuer, "ada@example.test", issuer.ClientID))
	grace := credentialsFor(t, server, idToken(issuer, "grace@example.test", issuer.ClientID))
	adaName := testPrefix + "sub-ada@example.test/keychain"
	if status, answer := signedCall(t, server, ada, "CreateSecret", map[string]any{"Name": adaName, "SecretString": `{"v":1}`, "ClientRequestToken": "t1"}, nil); status != http.StatusOK {
		t.Fatalf("create: %d %v", status, answer)
	}
	refusals := []struct {
		name      string
		creds     testCredentials
		operation string
		input     map[string]any
		want      string
	}{
		{"another person's secret", grace, "GetSecretValue", map[string]any{"SecretId": adaName}, awsAccessDenied},
		{"another person's secret, written", grace, "PutSecretValue", map[string]any{"SecretId": adaName, "SecretString": "{}", "ClientRequestToken": "x"}, awsAccessDenied},
		{"a name of one's own choosing", ada, "CreateSecret", map[string]any{"Name": testPrefix + "sub-ada@example.test/other", "SecretString": "{}", "ClientRequestToken": "x"}, awsAccessDenied},
		{"another operation", ada, "DeleteSecret", map[string]any{"SecretId": adaName}, awsAccessDenied},
		{"more than 64 KiB", ada, "PutSecretValue", map[string]any{"SecretId": adaName, "SecretString": strings.Repeat("a", awsMaxSecret+1), "ClientRequestToken": "big"}, awsBadParameter},
		{"no request token", ada, "PutSecretValue", map[string]any{"SecretId": adaName, "SecretString": "{}"}, awsBadParameter},
	}
	for _, tc := range refusals {
		if status, answer := signedCall(t, server, tc.creds, tc.operation, tc.input, nil); status == http.StatusOK || errorOf(answer) != tc.want {
			t.Errorf("%s: %d %v", tc.name, status, answer)
		}
	}
	// The three requests for a name that is not the person's own (another operation on one's own is refused too).
	if fake.Count(awsCountDenied) != 3 {
		t.Errorf("denied %d times", fake.Count(awsCountDenied))
	}
}

// TestTheAWSStandInChecksTheSignature: a request whose signature, scope, session token or signed headers are not
// what AWS requires is refused before anything is read.
func TestTheAWSStandInChecksTheSignature(t *testing.T) {
	fake, issuer, server := newTestAWS(t)
	ada := credentialsFor(t, server, idToken(issuer, "ada@example.test", issuer.ClientID))
	input := map[string]any{"SecretId": testPrefix + "sub-ada@example.test/keychain"}
	replace := func(header, value string) func(*http.Request) {
		return func(req *http.Request) { req.Header.Set(header, value) }
	}
	edit := func(from, to string) func(*http.Request) {
		return func(req *http.Request) {
			req.Header.Set("Authorization", strings.Replace(req.Header.Get("Authorization"), from, to, 1))
		}
	}
	wrongSecret := ada
	wrongSecret.secret = "not-the-secret"
	cases := []struct {
		name   string
		creds  testCredentials
		change func(*http.Request)
		want   string
	}{
		{"no signature", ada, replace("Authorization", ""), awsIncomplete},
		{"signed with another key", wrongSecret, nil, awsBadSignature},
		{"another target after signing", ada, replace("X-Amz-Target", "secretsmanager.ListSecrets"), awsBadSignature},
		{"another session token", ada, replace("X-Amz-Security-Token", "forged"), awsUnknownClient},
		{"another region", ada, edit("/"+testRegion+"/", "/us-east-1/"), awsIncomplete},
		{"another service", ada, edit("/secretsmanager/", "/s3/"), awsIncomplete},
		{"session token not signed", ada, edit("x-amz-security-token;", ""), awsIncomplete},
		{"an old date", ada, replace("X-Amz-Date", time.Now().Add(-time.Hour).UTC().Format(awsDateFormat)), ""},
		{"an unknown key", testCredentials{keyID: "ASIAE2E0000000000099", secret: ada.secret, token: ada.token}, nil, awsUnknownClient},
	}
	for _, tc := range cases {
		// An old date is refused whichever way: the scope's day or the clock.
		if status, answer := signedCall(t, server, tc.creds, "GetSecretValue", input, tc.change); status == http.StatusOK || (tc.want != "" && errorOf(answer) != tc.want) {
			t.Errorf("%s: %d %v, want %s", tc.name, status, answer, tc.want)
		}
	}
	if fake.Count(awsCountBadSigned) != len(cases) {
		t.Errorf("%d signature refusals counted", fake.Count(awsCountBadSigned))
	}
	// Expired credentials.
	fake.mu.Lock()
	session := fake.sessions[ada.keyID]
	session.expires = time.Now().Add(-time.Second)
	fake.sessions[ada.keyID] = session
	fake.mu.Unlock()
	if _, answer := signedCall(t, server, ada, "GetSecretValue", input, nil); errorOf(answer) != awsExpired {
		t.Errorf("expired: %v", answer)
	}
}

// TestTheAWSStandInsControls: the browser's preflight, a seeded secret, and the lists the suite reads (never a value).
func TestTheAWSStandInsControls(t *testing.T) {
	fake, issuer, server := newTestAWS(t)
	preflight, _ := http.NewRequest(http.MethodOptions, server.URL+"/secretsmanager/", nil)
	response, err := http.DefaultClient.Do(preflight)
	if err != nil || response.StatusCode != http.StatusNoContent || response.Header.Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(response.Header.Get("Access-Control-Allow-Headers"), "x-amz-security-token") {
		t.Fatalf("preflight: %v %v", response, err)
	}
	seed, _ := http.NewRequest(http.MethodPut, server.URL+"/_admin/secret?sub=sub-ada@example.test", strings.NewReader(`{"v":1,"hidden":"value"}`))
	if response, err := http.DefaultClient.Do(seed); err != nil || response.StatusCode != http.StatusNoContent {
		t.Fatalf("seed: %v %v", response, err)
	}
	tooBig, _ := http.NewRequest(http.MethodPut, server.URL+"/_admin/secret?sub=x", strings.NewReader(strings.Repeat("a", awsMaxSecret+1)))
	if response, err := http.DefaultClient.Do(tooBig); err != nil || response.StatusCode != http.StatusBadRequest {
		t.Errorf("an oversized seed: %v %v", response, err)
	}
	ada := credentialsFor(t, server, idToken(issuer, "ada@example.test", issuer.ClientID))
	if _, answer := signedCall(t, server, ada, "GetSecretValue", map[string]any{"SecretId": testPrefix + "sub-ada@example.test/keychain"}, nil); answer["SecretString"] != `{"v":1,"hidden":"value"}` {
		t.Errorf("seeded secret read as %v", answer)
	}
	for route, want := range map[string]string{"/_admin/secrets": `[{"name":"shellsetu/kc/sub-ada@example.test/keychain","bytes":24,"version":1}]`, "/_admin/counts": `"GetSecretValue":1`} {
		response, err := http.Get(server.URL + route)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if !strings.Contains(string(text), want) || strings.Contains(string(text), "hidden") {
			t.Errorf("%s: %s", route, text)
		}
	}
	if fake.Count("GetSecretValue") != 1 {
		t.Errorf("counted %d reads", fake.Count("GetSecretValue"))
	}
}
