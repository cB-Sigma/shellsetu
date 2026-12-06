package devauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// AWS stands in for STS and Secrets Manager as far as the page's AWS keychain uses them
// (web/src/keychain/drivers/aws), under the IAM set-up docs/KEYCHAIN.md describes. It serves both on one address:
// STS at /sts/, Secrets Manager at /secretsmanager/.
//
//   - STS: AssumeRoleWithWebIdentity only, unsigned, with an ID token this Issuer signed for Audience (the IAM OIDC
//     provider's check), for RoleARN, for 900 seconds; it answers 15-minute credentials of that role session.
//   - Secrets Manager: GetSecretValue, CreateSecret and PutSecretValue, each checked as AWS does: a Signature Version 4
//     Authorization header that verifies with the credentials' secret key, for this region and service, over the
//     request's own host, target, date and session token; the session token that goes with the access key; and
//     credentials that have not expired. A request is then allowed on exactly one secret, SecretPrefix + the token's
//     sub + "/keychain" (the permissions policy's ${issuer:sub}); every other name, and every other operation, is
//     AccessDeniedException. A value larger than 64 KiB is refused.
//
// Answers carry Access-Control-Allow-Origin "*", as AWS's do. The suite's controls are under /_admin/. Development
// only, like the rest of this package.
type AWS struct {
	// Issuer verifies the ID tokens, as the account's IAM OIDC provider would.
	Issuer *Issuer
	// Audience is the IAM OIDC provider's client ID: the page's.
	Audience string
	Region   string
	RoleARN  string
	// SecretPrefix is KEYCHAIN_AWS_SECRET_PREFIX.
	SecretPrefix string

	mu       sync.Mutex
	sessions map[string]awsSession
	secrets  map[string]*awsSecret
	counts   map[string]int
	serial   int
}

type awsSession struct {
	sub, secretKey, token string
	expires               time.Time
}

type awsSecret struct {
	text    string
	version int
	// versionID is the ClientRequestToken that wrote the current version, which AWS answers as its VersionId.
	versionID string
	tokens    map[string]bool
}

const (
	awsMaxSecret     = 64 * 1024
	awsSessionLength = 15 * time.Minute
	awsDateFormat    = "20060102T150405Z"
	awsJSON          = "application/x-amz-json-1.1"
	// The secret's name after the prefix and the person's subject.
	awsSecretSuffix = "/keychain"
	// The field of a JSON error answer that holds its type.
	awsTypeField      = "__type"
	awsCreate         = "CreateSecret"
	headerAllowOrigin = "Access-Control-Allow-Origin"
	headerContentType = "Content-Type"
	awsService        = "secretsmanager"
	// The error types the page reads.
	awsAccessDenied     = "AccessDeniedException"
	awsNotFound         = "ResourceNotFoundException"
	awsBadParameter     = "InvalidParameterException"
	awsBadSignature     = "InvalidSignatureException"
	awsIncomplete       = "IncompleteSignatureException"
	awsUnknownClient    = "UnrecognizedClientException"
	awsExpired          = "ExpiredTokenException"
	awsExists           = "ResourceExistsException"
	awsCountDenied      = "denied"
	awsCountBadSigned   = "signature_refused"
	awsCountBadIdentity = "identity_refused"
)

var (
	awsAuthorization = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([A-Z0-9]{16,128})/(\d{8})/([a-z0-9-]+)/([a-z0-9]+)/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})$`)
	awsSessionName   = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
	// The headers every signed request must sign, besides what else it signs: the host, and every x-amz-* header the
	// page sends. (Content-Type is not among them: the page's signer leaves it unsigned, as AWS allows.)
	awsMustSign = []string{"host", "x-amz-date", "x-amz-security-token", "x-amz-target"}
)

// NewAWS makes the stand-in. issuer verifies ID tokens for audience.
func NewAWS(issuer *Issuer, audience, region, roleARN, secretPrefix string) *AWS {
	return &AWS{
		Issuer: issuer, Audience: audience, Region: region, RoleARN: roleARN, SecretPrefix: secretPrefix,
		sessions: map[string]awsSession{}, secrets: map[string]*awsSecret{}, counts: map[string]int{},
	}
}

// Handler serves STS, Secrets Manager and the suite's controls.
func (a *AWS) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("OPTIONS /", a.preflight)
	mux.HandleFunc("POST /sts/", a.sts)
	mux.HandleFunc("POST /secretsmanager/", a.secretsManager)
	mux.HandleFunc("GET /_admin/counts", a.adminCounts)
	mux.HandleFunc("GET /_admin/secrets", a.adminSecrets)
	mux.HandleFunc("PUT /_admin/secret", a.adminSeed)
	return mux
}

// preflight answers the browser's CORS question for the signed Secrets Manager requests, naming exactly the headers
// the page sends: one it does not expect fails the request in the browser, as a test should see.
func (a *AWS) preflight(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set(headerAllowOrigin, "*")
	h.Set("Access-Control-Allow-Methods", "POST")
	h.Set("Access-Control-Allow-Headers", "authorization, content-type, x-amz-date, x-amz-security-token, x-amz-target")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

func (a *AWS) count(what string) {
	a.mu.Lock()
	a.counts[what]++
	a.mu.Unlock()
}

// Count is how often an operation was answered, or a refusal ("denied", "signature_refused", "identity_refused") given.
func (a *AWS) Count(what string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.counts[what]
}

func (a *AWS) stsError(w http.ResponseWriter, status int, code string) {
	a.count("sts:" + code)
	w.Header().Set(headerContentType, "text/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>refused by the stand-in</Message></Error></ErrorResponse>`, code)
}

// sts answers AssumeRoleWithWebIdentity.
func (a *AWS) sts(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerAllowOrigin, "*")
	if req.Header.Get("Authorization") != "" || !strings.HasPrefix(req.Header.Get(headerContentType), "application/x-www-form-urlencoded") {
		a.stsError(w, http.StatusBadRequest, "InvalidParameterValue")
		return
	}
	if err := req.ParseForm(); err != nil || req.URL.RawQuery != "" {
		a.stsError(w, http.StatusBadRequest, "InvalidParameterValue")
		return
	}
	form := req.PostForm
	switch {
	case form.Get("Action") != "AssumeRoleWithWebIdentity" || form.Get("Version") != "2011-06-15":
		a.stsError(w, http.StatusBadRequest, "InvalidAction")
		return
	case form.Get("DurationSeconds") != "900" || !awsSessionName.MatchString(form.Get("RoleSessionName")):
		a.stsError(w, http.StatusBadRequest, "ValidationError")
		return
	}
	sub, ok := a.subjectOf(form.Get("WebIdentityToken"))
	if !ok {
		a.count(awsCountBadIdentity)
		a.stsError(w, http.StatusBadRequest, "InvalidIdentityToken")
		return
	}
	if form.Get("RoleArn") != a.RoleARN {
		a.stsError(w, http.StatusForbidden, "AccessDenied")
		return
	}
	a.mu.Lock()
	a.serial++
	keyID := fmt.Sprintf("ASIAE2E%013d", a.serial)
	session := awsSession{sub: sub, secretKey: randomBase64(30), token: randomBase64(90), expires: time.Now().Add(awsSessionLength)}
	a.sessions[keyID] = session
	a.counts["AssumeRoleWithWebIdentity"]++
	a.mu.Unlock()
	w.Header().Set(headerContentType, "text/xml")
	_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>`+
		`<Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials>`+
		`<SubjectFromWebIdentityToken>%s</SubjectFromWebIdentityToken></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
		keyID, session.secretKey, session.token, session.expires.UTC().Format(time.RFC3339), sub)
}

// subjectOf is the sub of an ID token the issuer signed for the audience and that has not expired.
func (a *AWS) subjectOf(token string) (string, bool) {
	claims, ok := a.Issuer.Verify(token)
	if !ok || claims["aud"] != a.Audience {
		return "", false
	}
	sub, _ := claims["sub"].(string)
	return sub, sub != ""
}

// randomBase64 is n random bytes in standard base64 without padding: what AWS's keys and tokens look like.
func randomBase64(n int) string {
	return strings.NewReplacer("-", "+", "_", "/").Replace(randomText(n))
}

func (a *AWS) awsError(w http.ResponseWriter, status int, errorType string) {
	a.count("error:" + errorType)
	writeAWSJSON(w, status, map[string]string{awsTypeField: errorType, "message": "refused by the stand-in"})
}

func writeAWSJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set(headerContentType, awsJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// secretsManager answers the three operations, signed.
func (a *AWS) secretsManager(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerAllowOrigin, "*")
	body, err := io.ReadAll(io.LimitReader(req.Body, 4*awsMaxSecret))
	if err != nil || req.Header.Get(headerContentType) != awsJSON {
		a.awsError(w, http.StatusBadRequest, "SerializationException")
		return
	}
	session, errorType := a.verify(req, body)
	if errorType != "" {
		a.count(awsCountBadSigned)
		a.awsError(w, http.StatusBadRequest, errorType)
		return
	}
	var input map[string]any
	if json.Unmarshal(body, &input) != nil {
		a.awsError(w, http.StatusBadRequest, "SerializationException")
		return
	}
	operation := strings.TrimPrefix(req.Header.Get("X-Amz-Target"), "secretsmanager.")
	name, _ := input["SecretId"].(string)
	if operation == awsCreate {
		name, _ = input["Name"].(string)
	}
	// The permissions policy: <prefix>${sub}/keychain, and nothing else.
	if name != a.SecretPrefix+session.sub+awsSecretSuffix {
		a.count(awsCountDenied)
		a.awsError(w, http.StatusBadRequest, awsAccessDenied)
		return
	}
	status, answer := a.operate(operation, name, input)
	if status != http.StatusOK {
		a.awsError(w, status, answer[awsTypeField].(string))
		return
	}
	a.count(operation)
	writeAWSJSON(w, status, answer)
}

// operate runs one operation on the person's own secret.
func (a *AWS) operate(operation, name string, input map[string]any) (int, map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	secret := a.secrets[name]
	answer := map[string]any{"ARN": fmt.Sprintf("arn:aws:secretsmanager:%s:123456789012:secret:%s-AbCdEf", a.Region, name), "Name": name}
	errorType := ""
	switch operation {
	case "GetSecretValue":
		errorType = a.read(secret, answer)
	case awsCreate, "PutSecretValue":
		errorType = a.write(operation, name, secret, input, answer)
	default:
		// ListSecrets, BatchGetSecretValue, DeleteSecret...: the policy grants none of them.
		errorType = awsAccessDenied
	}
	if errorType != "" {
		return http.StatusBadRequest, map[string]any{awsTypeField: errorType}
	}
	return http.StatusOK, answer
}

// read fills answer with the secret's value; the error type when there is none.
func (a *AWS) read(secret *awsSecret, answer map[string]any) string {
	if secret == nil {
		return awsNotFound
	}
	answer["SecretString"], answer["VersionId"] = secret.text, secret.versionID
	return ""
}

// write creates the secret or adds a version to it, as AWS does: a create meets no secret, a put meets one, the value
// is text of at most 64 KiB with a ClientRequestToken, and the same token again is the same version (a retry).
func (a *AWS) write(operation, name string, secret *awsSecret, input map[string]any, answer map[string]any) string {
	text, textOK := input["SecretString"].(string)
	requestToken, _ := input["ClientRequestToken"].(string)
	switch {
	case operation == awsCreate && secret != nil:
		return awsExists
	case operation == "PutSecretValue" && secret == nil:
		return awsNotFound
	case !textOK || len(text) > awsMaxSecret || requestToken == "":
		return awsBadParameter
	case secret == nil:
		secret = &awsSecret{tokens: map[string]bool{}}
		a.secrets[name] = secret
	}
	if !secret.tokens[requestToken] {
		secret.tokens[requestToken] = true
		secret.text = text
		secret.version++
		secret.versionID = requestToken
	}
	answer["VersionId"] = requestToken
	return ""
}

// verify checks a request's Signature Version 4 as AWS does, and returns the session that signed it, or the error
// type to answer.
func (a *AWS) verify(req *http.Request, body []byte) (awsSession, string) {
	match := awsAuthorization.FindStringSubmatch(req.Header.Get("Authorization"))
	if match == nil {
		return awsSession{}, awsIncomplete
	}
	keyID, day, region, service, signedHeaders, signature := match[1], match[2], match[3], match[4], match[5], match[6]
	stamp := req.Header.Get("X-Amz-Date")
	signedAt, err := time.Parse(awsDateFormat, stamp)
	if err != nil || region != a.Region || service != awsService || !strings.HasPrefix(stamp, day) || !signsAll(signedHeaders) {
		return awsSession{}, awsIncomplete
	}
	if skew := time.Since(signedAt); skew > 5*time.Minute || skew < -5*time.Minute {
		// What AWS's JSON services answer for a signature more than five minutes off their clock.
		return awsSession{}, awsBadSignature
	}
	a.mu.Lock()
	session, known := a.sessions[keyID]
	a.mu.Unlock()
	if !known || req.Header.Get("X-Amz-Security-Token") != session.token {
		return awsSession{}, awsUnknownClient
	}
	if !time.Now().Before(session.expires) {
		return awsSession{}, awsExpired
	}
	scope := strings.Join([]string{day, region, service, "aws4_request"}, "/")
	digest := sha256.Sum256([]byte(canonicalRequest(req, signedHeaders, body)))
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, hex.EncodeToString(digest[:])}, "\n")
	key := []byte("AWS4" + session.secretKey)
	for _, part := range []string{day, region, service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	if !hmac.Equal([]byte(hex.EncodeToString(hmacSHA256(key, toSign))), []byte(signature)) {
		return awsSession{}, awsBadSignature
	}
	return session, ""
}

// signsAll: the signed headers are sorted, and include every one a Secrets Manager request must sign.
func signsAll(signedHeaders string) bool {
	names := strings.Split(signedHeaders, ";")
	if !sort.StringsAreSorted(names) {
		return false
	}
	for _, must := range awsMustSign {
		if i := sort.SearchStrings(names, must); i >= len(names) || names[i] != must {
			return false
		}
	}
	return true
}

// canonicalRequest is Signature Version 4's canonical request for a request with no query, as the signer built it.
func canonicalRequest(req *http.Request, signedHeaders string, body []byte) string {
	var headers strings.Builder
	for _, name := range strings.Split(signedHeaders, ";") {
		value := req.Header.Get(name)
		if name == "host" {
			value = req.Host
		}
		headers.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	payload := sha256.Sum256(body)
	return strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, headers.String(), signedHeaders, hex.EncodeToString(payload[:])}, "\n")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// adminCounts answers the counts of every operation and refusal.
func (a *AWS) adminCounts(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	counts := make(map[string]int, len(a.counts))
	for what, n := range a.counts {
		counts[what] = n
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, counts)
}

// adminSecrets answers the secrets' names, sizes and versions; never their values.
func (a *AWS) adminSecrets(w http.ResponseWriter, _ *http.Request) {
	type listed struct {
		Name    string `json:"name"`
		Bytes   int    `json:"bytes"`
		Version int    `json:"version"`
	}
	a.mu.Lock()
	all := make([]listed, 0, len(a.secrets))
	for name, secret := range a.secrets {
		all = append(all, listed{Name: name, Bytes: len(secret.text), Version: secret.version})
	}
	a.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	writeJSON(w, http.StatusOK, all)
}

// adminSeed stores the request's body as the secret of ?sub=, as if that person had saved it before.
func (a *AWS) adminSeed(w http.ResponseWriter, req *http.Request) {
	sub := req.URL.Query().Get("sub")
	text, err := io.ReadAll(io.LimitReader(req.Body, awsMaxSecret+1))
	if sub == "" || err != nil || len(text) > awsMaxSecret {
		http.Error(w, "a sub and at most 64 KiB", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	a.secrets[a.SecretPrefix+sub+awsSecretSuffix] = &awsSecret{text: string(text), version: 1, versionID: "seeded", tokens: map[string]bool{}}
	a.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
