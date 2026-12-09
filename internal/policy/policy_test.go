package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/logcontract"
)

// testKey is a subject key of 32 bytes, testHMAC ada@example.com's subject ID under it (computed apart, with
// printf '%s' ada@example.com | openssl dgst -sha256 -hmac 0123456789abcdef0123456789abcdef).
const (
	testKey  = "0123456789abcdef0123456789abcdef"
	testHMAC = "hmac:e3e30b4d50224a4ba14084607085d072402144212a122eb4501daddd6bbe0ee3"
	testUser = "ada@example.com"
)

// point is a Point for protocol at server's path, with settings changed by change, logging into logs.
func point(t *testing.T, server *httptest.Server, protocol, path string, change func(*config.Policy)) (*Point, *bytes.Buffer) {
	t.Helper()
	cfg := &config.Policy{Protocol: protocol, URL: server.URL + path, Timeout: time.Second, CacheTTL: time.Minute, SubjectKey: []byte(testKey)}
	if change != nil {
		change(cfg)
	}
	logs := &bytes.Buffer{}
	return New(cfg, Options{Client: server.Client(), Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}), logs
}

// connect is a person's question about web-1.
func connect(name string) Ask {
	return Ask{SubjectType: SubjectUser, Name: name, Action: ActionConnect, Resource: Resource{Type: ResourceTarget, ID: "web-1"},
		Context: Context{ClientKind: "browser"}}
}

func TestBothProtocolsAllowAndDeny(t *testing.T) {
	fake := devauth.NewPolicyPoint("")
	server := httptest.NewTLSServer(fake.Handler())
	t.Cleanup(server.Close)
	fake.Deny(devauth.PolicyMatch{Resource: "db-1"})
	for protocol, path := range map[string]string{config.PolicyAuthZEN: devauth.PolicyAuthZENPath, config.PolicyOPA: devauth.PolicyOPAPath} {
		p, _ := point(t, server, protocol, path, func(c *config.Policy) { c.CacheTTL = 0 })
		if d := p.Decide(context.Background(), connect(testUser)); !d.Allowed || d.Reason != ReasonAllowed {
			t.Errorf("%s: web-1: %+v", protocol, d)
		}
		denied := connect(testUser)
		denied.Resource.ID = "db-1"
		if d := p.Decide(context.Background(), denied); d.Allowed || d.Unavailable || d.Reason != ReasonDenied {
			t.Errorf("%s: db-1: %+v", protocol, d)
		}
	}
	asked := fake.Asked()
	if len(asked) != 4 {
		t.Fatalf("asked %d times", len(asked))
	}
	for _, q := range asked {
		if q.Subject.Type != SubjectUser || q.Subject.ID != testHMAC || q.Action.Name != ActionConnect || q.Resource.Type != ResourceTarget ||
			q.Context["client_kind"] != "browser" || q.Context["time"] == nil || q.RequestID == "" {
			t.Errorf("%s question: %+v", q.Protocol, q)
		}
	}
}

func TestEveryAnswerButYesRefuses(t *testing.T) {
	cases := map[string]struct {
		protocol string
		handler  http.HandlerFunc
		reason   string
		down     bool
	}{
		"authzen false":         {config.PolicyAuthZEN, answer(`{"decision": false}`), ReasonDenied, false},
		"authzen without":       {config.PolicyAuthZEN, answer(`{"context": {}}`), ReasonMalformed, true},
		"authzen a string":      {config.PolicyAuthZEN, answer(`{"decision": "true"}`), ReasonNotBoolean, false},
		"authzen a number":      {config.PolicyAuthZEN, answer(`{"decision": 1}`), ReasonNotBoolean, false},
		"opa undefined":         {config.PolicyOPA, answer(`{}`), ReasonUndefined, false},
		"opa an object":         {config.PolicyOPA, answer(`{"result": {"allow": true}}`), ReasonNotBoolean, false},
		"opa null":              {config.PolicyOPA, answer(`{"result": null}`), ReasonNotBoolean, false},
		"not json":              {config.PolicyOPA, answer(`yes`), ReasonMalformed, true},
		"an array":              {config.PolicyAuthZEN, answer(`[true]`), ReasonMalformed, true},
		"500":                   {config.PolicyAuthZEN, status(http.StatusInternalServerError), ReasonStatus, true},
		"401":                   {config.PolicyOPA, status(http.StatusUnauthorized), ReasonStatus, true},
		"a redirect":            {config.PolicyAuthZEN, redirect, ReasonRedirect, true},
		"too large":             {config.PolicyOPA, answer(`{"result": true, "pad": "` + strings.Repeat("x", MaxAnswer) + `"}`), ReasonOversize, true},
		"another request ID":    {config.PolicyAuthZEN, otherRequestID, ReasonMalformed, true},
		"too slow":              {config.PolicyAuthZEN, slow, ReasonTimeout, true},
		"a yes after the limit": {config.PolicyOPA, answer(`{"result": true}` + strings.Repeat(" ", MaxAnswer)), ReasonOversize, true},
	}
	for name, c := range cases {
		server := httptest.NewTLSServer(c.handler)
		p, logs := point(t, server, c.protocol, "/v1/data/x/allow", func(cfg *config.Policy) { cfg.Timeout = 200 * time.Millisecond })
		d := p.Decide(context.Background(), connect(testUser))
		if d.Allowed || d.Reason != c.reason || d.Unavailable != c.down {
			t.Errorf("%s: %+v", name, d)
		}
		if p.cache.size() != 0 || !strings.Contains(logs.String(), `"level":"INFO"`) || !strings.Contains(logs.String(), `"reason":"`+c.reason+`"`) {
			t.Errorf("%s: remembered %d, log %s", name, p.cache.size(), logs)
		}
		server.Close()
	}
	// A point that cannot be reached.
	server := httptest.NewTLSServer(answer(`{"decision": true}`))
	p, _ := point(t, server, config.PolicyAuthZEN, "", nil)
	server.Close()
	if d := p.Decide(context.Background(), connect(testUser)); d.Allowed || !d.Unavailable || d.Reason != ReasonUnreachable {
		t.Errorf("unreachable: %+v", d)
	}
}

// answer answers body with 200.
func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
}

// status answers code.
func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func redirect(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/elsewhere" {
		_, _ = io.WriteString(w, `{"decision": true}`)
		return
	}
	http.Redirect(w, req, "/elsewhere", http.StatusTemporaryRedirect)
}

func otherRequestID(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Request-ID", "not-the-one-sent")
	_, _ = io.WriteString(w, `{"decision": true}`)
}

func slow(w http.ResponseWriter, req *http.Request) {
	select {
	case <-req.Context().Done():
	case <-time.After(2 * time.Second):
	}
	_, _ = io.WriteString(w, `{"decision": true}`)
}

func TestOnlyYesesAreRemembered(t *testing.T) {
	var calls atomic.Int32
	var allow atomic.Bool
	allow.Store(true)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]bool{"decision": allow.Load()})
	}))
	t.Cleanup(server.Close)
	now := time.Now()
	p, _ := point(t, server, config.PolicyAuthZEN, "", func(c *config.Policy) { c.CacheTTL = 30 * time.Second })
	p.now = func() time.Time { return now }
	for range 3 {
		if d := p.Decide(context.Background(), connect(testUser)); !d.Allowed {
			t.Fatalf("%+v", d)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("a yes was asked %d times within its time", calls.Load())
	}
	if d := p.Decide(context.Background(), connect("bob@example.com")); !d.Allowed || calls.Load() != 2 {
		t.Errorf("another person shares a yes: %+v, %d calls", d, calls.Load())
	}
	allow.Store(false)
	now = now.Add(31 * time.Second)
	for range 2 {
		if d := p.Decide(context.Background(), connect(testUser)); d.Allowed {
			t.Errorf("a yes outlived its time: %+v", d)
		}
	}
	if calls.Load() != 4 {
		t.Errorf("a no was remembered: %d calls", calls.Load())
	}
	off, _ := point(t, server, config.PolicyAuthZEN, "", func(c *config.Policy) { c.CacheTTL = 0 })
	allow.Store(true)
	off.Decide(context.Background(), connect(testUser))
	off.Decide(context.Background(), connect(testUser))
	if calls.Load() != 6 || off.cache.size() != 0 {
		t.Errorf("POLICY_CACHE_TTL=0 remembered: %d calls", calls.Load())
	}
}

func TestTheRememberedYesesAreBounded(t *testing.T) {
	cache := newYesCache(time.Minute)
	now := time.Now()
	for i := range maxRemembered + 10 {
		cache.remember(strings.Repeat("k", i+1), now)
	}
	if cache.size() != maxRemembered || cache.holds("k", now) || !cache.holds(strings.Repeat("k", maxRemembered+10), now) {
		t.Errorf("remembered %d", cache.size())
	}
}

func TestSubjects(t *testing.T) {
	if got := SubjectHMAC([]byte(testKey), testUser); got != testHMAC {
		t.Errorf("the HMAC is %s", got)
	}
	if SubjectHMAC([]byte(testKey), testUser) != SubjectHMAC([]byte(testKey), testUser) || SubjectHMAC([]byte(testKey+"x"), testUser) == testHMAC {
		t.Error("the HMAC is not stable, or not keyed")
	}
	cases := []struct {
		plain, emails bool
		subjectType   string
		name, want    string
		ok            bool
	}{
		{false, false, SubjectUser, testUser, testHMAC, true},
		{false, false, SubjectUserViaClient, testUser, testHMAC, true},
		{false, false, SubjectAgent, "wag:deploy", "wag:deploy", true},
		{true, false, SubjectUser, "ada", "ada", true},
		{true, false, SubjectUser, testUser, "", false},
		{true, true, SubjectUser, testUser, testUser, true},
		{true, false, SubjectAgent, "wag:deploy", "wag:deploy", true},
	}
	for _, c := range cases {
		p := New(&config.Policy{SubjectKey: []byte(testKey), PlainSubjects: c.plain, PlainEmails: c.emails}, Options{})
		if id, ok := p.SubjectID(c.subjectType, c.name); id != c.want || ok != c.ok {
			t.Errorf("%+v: %q %v", c, id, ok)
		}
	}
}

func TestAnEmailIsNeverSentUnlessAllowed(t *testing.T) {
	fake := devauth.NewPolicyPoint("")
	server := httptest.NewTLSServer(fake.Handler())
	t.Cleanup(server.Close)
	p, logs := point(t, server, config.PolicyAuthZEN, devauth.PolicyAuthZENPath, func(c *config.Policy) { c.PlainSubjects, c.SubjectKey = true, nil })
	if d := p.Decide(context.Background(), connect(testUser)); d.Allowed || d.Unavailable || d.Reason != ReasonSubjectEmail || len(fake.Asked()) != 0 {
		t.Errorf("%+v, asked %d", d, len(fake.Asked()))
	}
	if strings.Contains(logs.String(), testUser) {
		t.Errorf("the address was logged: %s", logs)
	}
	if d := p.Decide(context.Background(), connect("ada")); !d.Allowed || fake.Asked()[0].Subject.ID != "ada" {
		t.Errorf("a plain ID: %+v", d)
	}
}

func TestWhatIsSentAndLogged(t *testing.T) {
	var body, authorization string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		body, authorization = string(raw), req.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"result": true}`)
	}))
	t.Cleanup(server.Close)
	p, logs := point(t, server, config.PolicyOPA, "/v1/data/shellsetu/allow", func(c *config.Policy) { c.Token = "pdp-secret" })
	ask := Ask{SubjectType: SubjectUserViaClient, Name: testUser, Action: ActionIssueToken, Resource: Resource{Type: ResourceMCP, ID: "https://mcp.example.com/mcp"},
		Context: Context{ClientID: "app-1", Registration: "corp", Scopes: []string{"ssh"}}}
	if d := p.Decide(context.Background(), ask); !d.Allowed {
		t.Fatalf("%+v", d)
	}
	var sent struct {
		Input map[string]any `json:"input"`
	}
	if json.Unmarshal([]byte(body), &sent) != nil || sent.Input["subject"] == nil || authorization != "Bearer pdp-secret" {
		t.Errorf("sent %s with %q", body, authorization)
	}
	for _, never := range []string{testUser, "pdp-secret"} {
		if strings.Contains(body, never) && never != "pdp-secret" || strings.Contains(logs.String(), never) {
			t.Errorf("%q was sent or logged: %s %s", never, body, logs)
		}
	}
	for _, want := range []string{`"level":"DEBUG"`, `"msg":"policy decision"`, `"subject_type":"user_via_client"`, `"subject":"` + testHMAC + `"`,
		`"action":"issue_token"`, `"resource_type":"mcp_resource"`, `"outcome":"allow"`, `"reason":"allowed"`, `"duration_ms":`, `"request_id":"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log has no %s: %s", want, logs)
		}
	}
}

// TestTheDecisionLineMatchesDocsLOGS: the decision line, as written for a yes (DEBUG), a no and no answer, against
// docs/LOGS.md: each field documented and of its type, and every documented field written.
func TestTheDecisionLineMatchesDocsLOGS(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	fake := devauth.NewPolicyPoint("")
	fake.Deny(devauth.PolicyMatch{Resource: "db-1"})
	server := httptest.NewTLSServer(fake.Handler())
	p, logs := point(t, server, config.PolicyAuthZEN, devauth.PolicyAuthZENPath, nil)
	p.Decide(context.Background(), connect(testUser))
	denied := connect(testUser)
	denied.Resource.ID = "db-1"
	p.Decide(context.Background(), denied)
	server.Close()
	p.Decide(context.Background(), denied)
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs.String(), seen) {
		t.Error(problem)
	}
	for _, missing := range doc.Missing(seen, logDecision) {
		t.Errorf("no decision wrote %s", missing)
	}
}
