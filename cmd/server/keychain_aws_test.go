package main

import (
	"net/http"
	"strings"
	"testing"
)

// awsKeychainEnvironment is a sign-in with the AWS keychain; `more` is added last.
func awsKeychainEnvironment(more ...string) []string {
	return append([]string{
		"OIDC_ISSUER=http://127.0.0.1:1/tenant/v2.0", "OIDC_CLIENT_ID=page",
		"KEYCHAIN_DRIVER=aws", "KEYCHAIN_AWS_REGION=eu-west-1", "KEYCHAIN_AWS_ROLE_ARN=arn:aws:iam::123456789012:role/kc",
	}, more...)
}

func pagePolicy(t *testing.T, base string) string {
	t.Helper()
	response, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.Header.Get("Content-Security-Policy")
}

// TestAWSKeychainStarts: the AWS keychain is told to the page, its two endpoints join the page's policy, and the
// log says once where keychains are kept.
func TestAWSKeychainStarts(t *testing.T) {
	base, logs := startUntilCleanup(t, awsKeychainEnvironment()...)
	if _, text := get(t, base+"/api/v1/config"); !strings.Contains(text, `"driver":"aws"`) || !strings.Contains(text, `"region":"eu-west-1"`) || !strings.Contains(text, `"secretPrefix":"shellsetu/kc/"`) {
		t.Errorf("config = %s", text)
	}
	if policy := pagePolicy(t, base); !strings.Contains(policy, " https://sts.eu-west-1.amazonaws.com https://secretsmanager.eu-west-1.amazonaws.com") {
		t.Errorf("policy = %s", policy)
	}
	if !strings.Contains(logs.String(), "keychains are kept in AWS Secrets Manager") || !strings.Contains(logs.String(), `"level":"WARN","msg":"experimental: not yet tested against real AWS`) {
		t.Errorf("log:\n%s", logs)
	}
}

// TestAWSKeychainMisconfiguredIsOff: an AWS keychain that cannot work (here: the page would present an access token)
// still starts, warns, offers no keychain and opens nothing to AWS.
func TestAWSKeychainMisconfiguredIsOff(t *testing.T) {
	base, logs := startUntilCleanup(t, awsKeychainEnvironment("OIDC_TOKEN_USE=access_token")...)
	if _, text := get(t, base+"/api/v1/config"); !strings.Contains(text, `"driver":"off"`) || strings.Contains(text, "amazonaws") || strings.Contains(text, `"aws"`) {
		t.Errorf("config = %s", text)
	}
	if policy := pagePolicy(t, base); strings.Contains(policy, "amazonaws") {
		t.Errorf("policy = %s", policy)
	}
	if output := logs.String(); !strings.Contains(output, "KEYCHAIN_DRIVER=aws needs OIDC_TOKEN_USE=id_token") || strings.Contains(output, "keychains are kept in AWS") || strings.Contains(output, "experimental") {
		t.Errorf("log:\n%s", output)
	}
}

// TestAWSKeychainHasNoEndpointSetting: no setting of the production relay points the page's AWS keychain anywhere but
// the region's own endpoints. Variables that would look like one are not read: the page is told no test endpoint and
// the policy names AWS's two origins only.
func TestAWSKeychainHasNoEndpointSetting(t *testing.T) {
	base, _ := startUntilCleanup(t, awsKeychainEnvironment(
		"KEYCHAIN_AWS_ENDPOINT=http://127.0.0.1:4566", "KEYCHAIN_AWS_TEST_ENDPOINT=http://127.0.0.1:4566", "AWS_ENDPOINT_URL=http://127.0.0.1:4566",
		"AWS_ENDPOINT_URL_STS=http://127.0.0.1:4566", "AWS_ENDPOINT_URL_SECRETS_MANAGER=http://127.0.0.1:4566",
	)...)
	if _, text := get(t, base+"/api/v1/config"); !strings.Contains(text, `"driver":"aws"`) || strings.Contains(text, "testEndpoint") || strings.Contains(text, "4566") {
		t.Errorf("config = %s", text)
	}
	if policy := pagePolicy(t, base); strings.Contains(policy, "4566") || !strings.Contains(policy, "https://sts.eu-west-1.amazonaws.com") {
		t.Errorf("policy = %s", policy)
	}
}
