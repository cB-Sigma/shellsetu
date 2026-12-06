package devauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GCP stands in for Google's STS and Secret Manager as far as the page's GCP keychain uses them
// (web/src/keychain/drivers/gcp), under the workforce identity federation set-up docs/KEYCHAIN.md describes. It serves
// both on one address: STS at /sts/v1/token, Secret Manager's API at /secretmanager/v1/.
//
//   - STS: the token exchange only, unauthenticated, with an ID token this Issuer signed for Audience (the workforce
//     provider's client ID check), for exactly this pool's provider, with the quota project in options.userProject; it
//     answers a 15-minute access token of the token's sub (google.subject = assertion.sub).
//   - Secret Manager: versions/{n|latest}:access and :addVersion, each with a Bearer access token that has not
//     expired and x-goog-user-project set to the quota project. A request reaches a secret only when the
//     administrator granted that token's subject on it (/_admin/provision, as scripts/gcpkeychain does); every other
//     secret, existing or not, answers 403 PERMISSION_DENIED, as Google does. Versions are numbered 1, 2, 3…; `latest`
//     can be made to lag behind the newest (/_admin/lag), as Google's alias is eventually consistent, while a version
//     read by number is always current. A payload over 64 KiB, or whose CRC32C does not match, is refused.
//
// Answers carry Access-Control-Allow-Origin "*". The suite's controls are under /_admin/. Development only, like the
// rest of this package.
type GCP struct {
	// Issuer verifies the ID tokens, as the workforce pool's OIDC provider would.
	Issuer *Issuer
	// Audience is the provider's client ID: the page's.
	Audience string
	// Project is the project ID the page names; answers name it by ProjectNumber, as Google does.
	Project, ProjectNumber, QuotaProject string
	Pool, Provider, Location             string
	// SecretPrefix is KEYCHAIN_GCP_SECRET_PREFIX: the person's secret is SecretPrefix + hex(SHA-256(sub)).
	SecretPrefix string

	mu      sync.Mutex
	tokens  map[string]gcpToken
	secrets map[string]*gcpSecret
	counts  map[string]int
	// lag is how many versions `latest` answers before the newest.
	lag int
	// holds are armed holds by secret ID: the next addVersion to that secret waits until another one to it has been
	// added (/_admin/hold). waiting holds the hold of an addVersion that is waiting.
	holds, waiting map[string]chan struct{}
}

type gcpToken struct {
	sub     string
	expires time.Time
}

type gcpSecret struct {
	versions []gcpVersion
	members  map[string]bool
}

type gcpVersion struct {
	data     []byte
	disabled bool
}

const (
	gcpMaxPayload    = 64 * 1024
	gcpTokenLifetime = 15 * time.Minute
	gcpJSON          = "application/json"
	gcpDenied        = "PERMISSION_DENIED"
	gcpBadArgument   = "INVALID_ARGUMENT"
	gcpNotFound      = "NOT_FOUND"
	gcpLatest        = "latest"
	gcpCountDenied   = "denied"
	gcpBadRequest    = "invalid_request"
	// gcpSub is the ID token's claim google.subject is mapped from, and the controls' query parameter that names it.
	gcpSub = "sub"
	// gcpHoldAtMost is how long a held addVersion waits for the other save before it goes ahead anyway.
	gcpHoldAtMost = 20 * time.Second
	// gcpEmptyKeychain is what the administrator's script puts in a new secret: an empty keychain.
	gcpEmptyKeychain = `{"v":1,"index":{"v":1,"keys":[],"identities":[]},"keys":{},"identities":{}}`
)

var (
	gcpAccess    = regexp.MustCompile(`^/secretmanager/v1/projects/([a-z0-9-]+)/(?:locations/([a-z0-9-]+)/)?secrets/([\w-]+)/versions/(latest|\d+):access$`)
	gcpAdd       = regexp.MustCompile(`^/secretmanager/v1/projects/([a-z0-9-]+)/(?:locations/([a-z0-9-]+)/)?secrets/([\w-]+):addVersion$`)
	gcpCastagnol = crc32.MakeTable(crc32.Castagnoli)
	// The form fields every exchange must carry as they are, besides the audience and the token.
	gcpExchange = map[string]string{
		"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
		"requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
		"subject_token_type":   "urn:ietf:params:oauth:token-type:id_token",
		"scope":                "https://www.googleapis.com/auth/cloud-platform",
	}
)

// NewGCP makes the stand-in; issuer verifies ID tokens for audience. The quota project is the project.
func NewGCP(issuer *Issuer, audience, project, pool, provider, location, secretPrefix string) *GCP {
	return &GCP{
		Issuer: issuer, Audience: audience, Project: project, ProjectNumber: "123456789012", QuotaProject: project,
		Pool: pool, Provider: provider, Location: location, SecretPrefix: secretPrefix,
		tokens: map[string]gcpToken{}, secrets: map[string]*gcpSecret{}, counts: map[string]int{},
		holds: map[string]chan struct{}{}, waiting: map[string]chan struct{}{},
	}
}

// GCPSecretID is the secret ID of a subject under prefix, as the page and scripts/gcpkeychain make it.
func GCPSecretID(prefix, sub string) string {
	digest := sha256.Sum256([]byte(sub))
	return prefix + hex.EncodeToString(digest[:])
}

// Handler serves STS, Secret Manager and the suite's controls.
func (g *GCP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("OPTIONS /", g.preflight)
	mux.HandleFunc("POST /sts/v1/token", g.sts)
	mux.HandleFunc("GET /secretmanager/v1/", g.secretManager)
	mux.HandleFunc("POST /secretmanager/v1/", g.secretManager)
	mux.HandleFunc("GET /_admin/counts", g.adminCounts)
	mux.HandleFunc("GET /_admin/secrets", g.adminSecrets)
	mux.HandleFunc("PUT /_admin/provision", g.adminProvision)
	mux.HandleFunc("POST /_admin/lag", g.adminLag)
	mux.HandleFunc("POST /_admin/hold", g.adminHold)
	mux.HandleFunc("POST /_admin/disable", g.adminDisable)
	return mux
}

// preflight answers the browser's CORS question, naming exactly the headers the page sends to Secret Manager: one it
// does not expect fails the request in the browser, as a test should see.
func (g *GCP) preflight(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set(headerAllowOrigin, "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST")
	h.Set("Access-Control-Allow-Headers", "authorization, content-type, x-goog-user-project")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

func (g *GCP) count(what string) {
	g.mu.Lock()
	g.counts[what]++
	g.mu.Unlock()
}

// Count is how often an operation ("exchange", "access", "addVersion") was answered or held ("held"), or a refusal ("denied",
// "sts:<error>", "error:<status>") given.
func (g *GCP) Count(what string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.counts[what]
}

func (g *GCP) stsError(w http.ResponseWriter, code string) {
	g.count("sts:" + code)
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": "refused by the stand-in"})
}

func (g *GCP) googleError(w http.ResponseWriter, status int, code string) {
	g.count("error:" + code)
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": "refused by the stand-in", "status": code}})
}

// sts answers the token exchange.
func (g *GCP) sts(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerAllowOrigin, "*")
	if req.Header.Get("Authorization") != "" || req.Header.Get(headerContentType) != "application/x-www-form-urlencoded" || req.ParseForm() != nil || req.URL.RawQuery != "" {
		g.stsError(w, gcpBadRequest)
		return
	}
	if code := g.exchangeProblem(req.PostForm); code != "" {
		g.stsError(w, code)
		return
	}
	sub, ok := g.subjectOf(req.PostForm.Get("subject_token"))
	if !ok {
		g.stsError(w, "invalid_grant")
		return
	}
	accessToken := "ya29.e2e-" + randomText(48)
	g.mu.Lock()
	g.tokens[accessToken] = gcpToken{sub: sub, expires: time.Now().Add(gcpTokenLifetime)}
	g.counts["exchange"]++
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken, "issued_token_type": gcpExchange["requested_token_type"], "token_type": "Bearer",
		"expires_in": int(gcpTokenLifetime / time.Second),
	})
}

// exchangeProblem is the STS error code of a form that is not this pool's exchange; "" when it is.
func (g *GCP) exchangeProblem(form url.Values) string {
	for name, value := range gcpExchange {
		if form.Get(name) != value {
			return gcpBadRequest
		}
	}
	options, _ := json.Marshal(map[string]string{"userProject": g.QuotaProject})
	if form.Get("options") != string(options) {
		return gcpBadRequest
	}
	if form.Get("audience") != fmt.Sprintf("//iam.googleapis.com/locations/global/workforcePools/%s/providers/%s", g.Pool, g.Provider) {
		return "invalid_target"
	}
	return ""
}

// subjectOf is the sub of an ID token the issuer signed for the audience and that has not expired.
func (g *GCP) subjectOf(token string) (string, bool) {
	claims, ok := g.Issuer.Verify(token)
	if !ok || claims["aud"] != g.Audience {
		return "", false
	}
	sub, _ := claims[gcpSub].(string)
	return sub, sub != ""
}

// secretManager answers access and addVersion, once the request passes the checks every call does.
func (g *GCP) secretManager(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerAllowOrigin, "*")
	access := gcpAccess.FindStringSubmatch(req.URL.Path)
	add := gcpAdd.FindStringSubmatch(req.URL.Path)
	switch {
	case req.Method == http.MethodGet && access != nil && req.URL.RawQuery == "":
		if g.allowed(w, req, access) {
			g.access(w, access[3], access[4])
		}
	case req.Method == http.MethodPost && add != nil && req.URL.RawQuery == "":
		if g.allowed(w, req, add) {
			g.add(w, req, add[3])
		}
	default:
		// Listing secrets, reading their policies, destroying versions...: the keychain roles grant none of it.
		g.count(gcpCountDenied)
		g.googleError(w, http.StatusForbidden, gcpDenied)
	}
}

// allowed checks the access token, the quota project and the grant on the secret, and answers the refusal when they
// do not pass. Someone not granted on a secret is told nothing more, not even whether it exists.
func (g *GCP) allowed(w http.ResponseWriter, req *http.Request, match []string) bool {
	bearer, isBearer := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	g.mu.Lock()
	token, known := g.tokens[bearer]
	secret := g.secrets[match[3]]
	g.mu.Unlock()
	if !isBearer || !known || !time.Now().Before(token.expires) {
		g.googleError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
		return false
	}
	if req.Header.Get("X-Goog-User-Project") != g.QuotaProject || match[1] != g.Project || match[2] != g.Location || secret == nil || !secret.members[token.sub] {
		g.count(gcpCountDenied)
		g.googleError(w, http.StatusForbidden, gcpDenied)
		return false
	}
	return true
}

// name is a version's resource name as Google answers it: by project number.
func (g *GCP) name(secretID string, number int) string {
	where := ""
	if g.Location != "" {
		where = "/locations/" + g.Location
	}
	return fmt.Sprintf("projects/%s%s/secrets/%s/versions/%d", g.ProjectNumber, where, secretID, number)
}

// access answers a version's payload: by number, or `latest`, which lags by g.lag.
func (g *GCP) access(w http.ResponseWriter, secretID, which string) {
	g.mu.Lock()
	versions := g.secrets[secretID].versions
	number := len(versions) - g.lag
	if which != gcpLatest {
		number, _ = strconv.Atoi(which)
	} else if number < 1 {
		number = min(len(versions), 1)
	}
	var version gcpVersion
	found := number >= 1 && number <= len(versions)
	if found {
		version = versions[number-1]
	}
	g.mu.Unlock()
	switch {
	case !found:
		g.googleError(w, http.StatusNotFound, gcpNotFound)
	case version.disabled:
		g.googleError(w, http.StatusBadRequest, "FAILED_PRECONDITION")
	default:
		g.count("access")
		checksum := strconv.FormatUint(uint64(crc32.Checksum(version.data, gcpCastagnol)), 10)
		writeJSON(w, http.StatusOK, map[string]any{"name": g.name(secretID, number), "payload": map[string]string{"data": base64.StdEncoding.EncodeToString(version.data), "dataCrc32c": checksum}})
	}
}

// add adds a version from {"payload":{"data","dataCrc32c"}}, checked as Google does; a held one waits first.
func (g *GCP) add(w http.ResponseWriter, req *http.Request, secretID string) {
	var input struct {
		Payload struct {
			Data       string `json:"data"`
			DataCrc32c string `json:"dataCrc32c"`
		} `json:"payload"`
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 4*gcpMaxPayload))
	if err != nil || req.Header.Get(headerContentType) != gcpJSON || json.Unmarshal(body, &input) != nil {
		g.googleError(w, http.StatusBadRequest, gcpBadArgument)
		return
	}
	data, err := base64.StdEncoding.DecodeString(input.Payload.Data)
	checksum := strconv.FormatUint(uint64(crc32.Checksum(data, gcpCastagnol)), 10)
	if err != nil || len(data) > gcpMaxPayload || (input.Payload.DataCrc32c != "" && input.Payload.DataCrc32c != checksum) {
		g.googleError(w, http.StatusBadRequest, gcpBadArgument)
		return
	}
	if held := g.held(secretID); held != nil {
		select {
		case <-held:
		case <-time.After(gcpHoldAtMost):
		}
	}
	g.mu.Lock()
	secret := g.secrets[secretID]
	secret.versions = append(secret.versions, gcpVersion{data: data})
	number := len(secret.versions)
	g.counts["addVersion"]++
	// An addVersion held before this one goes ahead now, after it.
	if waiting, ok := g.waiting[secretID]; ok {
		delete(g.waiting, secretID)
		close(waiting)
	}
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"name": g.name(secretID, number), "state": "ENABLED", "clientSpecifiedPayloadChecksum": input.Payload.DataCrc32c != ""})
}

// adminCounts answers the counts of every operation and refusal.
func (g *GCP) adminCounts(w http.ResponseWriter, _ *http.Request) {
	g.mu.Lock()
	counts := make(map[string]int, len(g.counts))
	for what, n := range g.counts {
		counts[what] = n
	}
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, counts)
}

// adminSecrets answers each secret's ID, members, number of versions and the newest one's size; never a value.
func (g *GCP) adminSecrets(w http.ResponseWriter, _ *http.Request) {
	type listed struct {
		ID       string   `json:"id"`
		Members  []string `json:"members"`
		Versions int      `json:"versions"`
		Bytes    int      `json:"bytes"`
	}
	g.mu.Lock()
	all := make([]listed, 0, len(g.secrets))
	for id, secret := range g.secrets {
		entry := listed{ID: id, Versions: len(secret.versions)}
		for member := range secret.members {
			entry.Members = append(entry.Members, member)
		}
		sort.Strings(entry.Members)
		if n := len(secret.versions); n > 0 {
			entry.Bytes = len(secret.versions[n-1].data)
		}
		all = append(all, entry)
	}
	g.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	writeJSON(w, http.StatusOK, all)
}

// adminProvision does what scripts/gcpkeychain does for a person, ?sub=: their secret, granted to them alone, with an
// empty keychain as its first version (or the request's body, as if they had saved it before). A secret that is
// already there is left as it is.
func (g *GCP) adminProvision(w http.ResponseWriter, req *http.Request) {
	sub := req.URL.Query().Get(gcpSub)
	text, err := io.ReadAll(io.LimitReader(req.Body, gcpMaxPayload+1))
	if sub == "" || err != nil || len(text) > gcpMaxPayload {
		http.Error(w, "a sub and at most 64 KiB", http.StatusBadRequest)
		return
	}
	if len(text) == 0 {
		text = []byte(gcpEmptyKeychain)
	}
	id := GCPSecretID(g.SecretPrefix, sub)
	g.mu.Lock()
	if g.secrets[id] == nil {
		g.secrets[id] = &gcpSecret{versions: []gcpVersion{{data: text}}, members: map[string]bool{sub: true}}
	}
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

// adminLag makes `latest` answer ?versions= versions before the newest (0: the newest).
func (g *GCP) adminLag(w http.ResponseWriter, req *http.Request) {
	lag, err := strconv.Atoi(req.URL.Query().Get("versions"))
	if err != nil || lag < 0 {
		http.Error(w, "versions: a count", http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	g.lag = lag
	g.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// held takes the hold armed on a secret, which this addVersion then waits on; nil when none is.
func (g *GCP) held(secretID string) chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	hold, ok := g.holds[secretID]
	if !ok {
		return nil
	}
	delete(g.holds, secretID)
	g.waiting[secretID] = hold
	g.counts["held"]++
	return hold
}

// adminHold makes the next addVersion to ?sub='s secret wait until another addVersion to it has been carried out, so
// that the other one takes the version number the first expected: two devices of the person saving at once.
func (g *GCP) adminHold(w http.ResponseWriter, req *http.Request) {
	id := GCPSecretID(g.SecretPrefix, req.URL.Query().Get(gcpSub))
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.secrets[id] == nil {
		http.Error(w, "a provisioned sub", http.StatusBadRequest)
		return
	}
	g.holds[id] = make(chan struct{})
	w.WriteHeader(http.StatusNoContent)
}

// adminDisable disables (?enabled=1: enables again) the newest version of ?sub='s secret, as an administrator would.
func (g *GCP) adminDisable(w http.ResponseWriter, req *http.Request) {
	id := GCPSecretID(g.SecretPrefix, req.URL.Query().Get(gcpSub))
	g.mu.Lock()
	defer g.mu.Unlock()
	secret := g.secrets[id]
	if secret == nil || len(secret.versions) == 0 {
		http.Error(w, "a provisioned sub with a version", http.StatusBadRequest)
		return
	}
	secret.versions[len(secret.versions)-1].disabled = req.URL.Query().Get("enabled") != "1"
	w.WriteHeader(http.StatusNoContent)
}
