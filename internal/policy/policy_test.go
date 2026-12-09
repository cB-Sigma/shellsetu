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
		"201 with a yes":        {config.PolicyAuthZEN, statusWith(http.StatusCreated, `{"decision": true}`), ReasonStatus, true},
		"204":                   {config.PolicyOPA, statusWith(http.StatusNoContent, ``), ReasonStatus, true},
		"decision twice":        {config.PolicyAuthZEN, answer(`{"decision": false, "decision": true}`), ReasonMalformed, true},
		"result twice":          {config.PolicyOPA, answer(`{"result": true, "result": true}`), ReasonMalformed, true},
		"data after the object": {config.PolicyAuthZEN, answer(`{"decision": true} {}`), ReasonMalformed, true},
		"null":                  {config.PolicyOPA, answer(`null`), ReasonMalformed, true},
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

// statusWith answers code with body.
func statusWith(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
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
	first, again := SubjectHMAC([]byte(testKey), testUser), SubjectHMAC([]byte(testKey), testUser)
	if first != again || SubjectHMAC([]byte(testKey+"x"), testUser) == testHMAC {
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

func TestTheCacheKeyIsTheWholeQuestionButItsTime(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"decision": true}`)
	}))
	t.Cleanup(server.Close)
	now := time.Now()
	p, _ := point(t, server, config.PolicyAuthZEN, "", func(c *config.Policy) { c.CacheTTL = time.Minute })
	p.now = func() time.Time { return now }
	base := connect(testUser)
	base.Context.Port = 22
	p.Decide(context.Background(), base)
	// The clock moves within the TTL (and with it the question's time): still the same question.
	now = now.Add(59 * time.Second)
	if d := p.Decide(context.Background(), base); d.Reason != ReasonCached || calls.Load() != 1 {
		t.Fatalf("the same question within the TTL: %+v, %d calls", d, calls.Load())
	}
	others := map[string]func(*Ask){
		"another target":  func(a *Ask) { a.Resource.ID = "web-2" },
		"another action":  func(a *Ask) { a.Action = ActionIssueCertificate },
		"another port":    func(a *Ask) { a.Context.Port = 2222 },
		"another client":  func(a *Ask) { a.Context.ClientID = "app-1" },
		"another kind":    func(a *Ask) { a.Context.ClientKind = "agent" },
		"personal":        func(a *Ask) { a.Context.Personal = true },
		"principals":      func(a *Ask) { a.Context.Principals = []string{"root"} },
		"another subject": func(a *Ask) { a.SubjectType = SubjectUserViaClient },
	}
	for name, change := range others {
		ask := base
		change(&ask)
		before := calls.Load()
		if d := p.Decide(context.Background(), ask); d.Reason == ReasonCached || calls.Load() != before+1 {
			t.Errorf("%s hit the cache: %+v", name, d)
		}
	}
}

func TestQuestionsAtOnceAreBoundedAndShared(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		<-release
		_, _ = io.WriteString(w, `{"decision": true}`)
	}))
	t.Cleanup(server.Close)
	p, _ := point(t, server, config.PolicyAuthZEN, "", func(c *config.Policy) { c.CacheTTL, c.Timeout = 0, 5*time.Second })
	results := make(chan Decision, MaxInFlight+8)
	// The same question eight times at once is asked once.
	for range 8 {
		go func() { results <- p.Decide(context.Background(), connect(testUser)) }()
	}
	waitFor(t, func() bool { return calls.Load() == 1 })
	// Then MaxInFlight-1 other questions fill the slots; one more is busy at once.
	for i := range MaxInFlight - 1 {
		go func() { results <- p.Decide(context.Background(), connect(strings.Repeat("u", i+1))) }()
	}
	waitFor(t, func() bool { return calls.Load() == MaxInFlight })
	if d := p.Decide(context.Background(), connect("one-too-many")); d.Allowed || !d.Unavailable || d.Reason != ReasonBusy {
		t.Errorf("past the limit: %+v", d)
	}
	close(release)
	for range MaxInFlight + 7 {
		if d := <-results; !d.Allowed {
			t.Errorf("a question asked at once: %+v", d)
		}
	}
	if calls.Load() != MaxInFlight {
		t.Errorf("%d calls", calls.Load())
	}
}

// waitFor waits up to five seconds for done.
func waitFor(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestBrokenSettingsRefuseEverything(t *testing.T) {
	var logs bytes.Buffer
	p := New(&config.Policy{Broken: true, Problems: []string{"x"}}, Options{Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	for _, ask := range []Ask{connect(testUser), {SubjectType: SubjectAgent, Name: "wag:deploy", Action: ActionIssueToken}} {
		if d := p.Decide(context.Background(), ask); d.Allowed || !d.Unavailable || d.Reason != ReasonMisconfigured {
			t.Errorf("%+v", d)
		}
	}
	if !strings.Contains(logs.String(), `"reason":"misconfigured"`) {
		t.Errorf("log: %s", logs.String())
	}
}

// hangingPoint is a point whose answers wait for release (a yes then), counting the questions asked.
func hangingPoint(t *testing.T) (*Point, chan struct{}, *atomic.Int32) {
	t.Helper()
	release := make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		<-release
		_, _ = io.WriteString(w, `{"decision": true}`)
	}))
	t.Cleanup(server.Close)
	p, _ := point(t, server, config.PolicyAuthZEN, "", func(c *config.Policy) { c.CacheTTL, c.Timeout = 0, 5*time.Second })
	return p, release, &calls
}

func TestOneSubjectAskingTooMuchIsBusyOnlyItself(t *testing.T) {
	p, release, calls := hangingPoint(t)
	results := make(chan Decision, 3*MaxInFlightPerSubject)
	// Many different questions about one person at once: MaxInFlightPerSubject are asked, the others are busy at once.
	for i := range 3 * MaxInFlightPerSubject {
		ask := connect(testUser)
		ask.Resource.ID = strings.Repeat("w", i+1)
		go func() { results <- p.Decide(context.Background(), ask) }()
	}
	busy := 0
	for range 2 * MaxInFlightPerSubject {
		if d := <-results; d.Reason == ReasonBusy {
			busy++
		}
	}
	waitFor(t, func() bool { return calls.Load() == MaxInFlightPerSubject })
	if busy != 2*MaxInFlightPerSubject {
		t.Fatalf("%d busy", busy)
	}
	// Meanwhile another person is asked about at once, not busy.
	other := make(chan Decision, 1)
	go func() { other <- p.Decide(context.Background(), connect("bob@example.com")) }()
	waitFor(t, func() bool { return calls.Load() == MaxInFlightPerSubject+1 })
	close(release)
	if d := <-other; !d.Allowed {
		t.Errorf("another subject: %+v", d)
	}
	for range MaxInFlightPerSubject {
		if d := <-results; !d.Allowed {
			t.Errorf("the first person's questions in the limit: %+v", d)
		}
	}
	if d := p.Decide(context.Background(), connect(testUser)); !d.Allowed {
		t.Errorf("once the questions are answered, the person is asked about again: %+v", d)
	}
}

func TestACallerThatGivesUpGetsNoYesAndDoesNotCancelTheOthers(t *testing.T) {
	p, release, calls := hangingPoint(t)
	// The first caller (whose question is sent) gives up: the question goes on for the others.
	first, cancelFirst := context.WithCancel(context.Background())
	leader := make(chan Decision, 1)
	go func() { leader <- p.Decide(first, connect(testUser)) }()
	waitFor(t, func() bool { return calls.Load() == 1 })
	follower := make(chan Decision, 1)
	go func() { follower <- p.Decide(context.Background(), connect(testUser)) }()
	// A second follower gives up while waiting: unavailable, never the yes that comes later.
	quitter, quit := context.WithCancel(context.Background())
	gaveUp := make(chan Decision, 1)
	go func() { gaveUp <- p.Decide(quitter, connect(testUser)) }()
	time.Sleep(20 * time.Millisecond)
	cancelFirst()
	quit()
	if d := <-gaveUp; d.Allowed || !d.Unavailable {
		t.Errorf("a follower that gave up: %+v", d)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	if d := <-follower; !d.Allowed {
		t.Errorf("a follower, after the first caller gave up: %+v", d)
	}
	if d := <-leader; !d.Allowed {
		t.Errorf("the first caller's own question went on: %+v", d)
	}
	if calls.Load() != 1 {
		t.Errorf("asked %d times", calls.Load())
	}
}

func TestACallersOwnTimeIsNoPartOfTheQuestion(t *testing.T) {
	var calls atomic.Int32
	var sent atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		var body evaluation
		_ = json.NewDecoder(req.Body).Decode(&body)
		sent.Store(body.Context.Time)
		_, _ = io.WriteString(w, `{"decision": true}`)
	}))
	t.Cleanup(server.Close)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	p, _ := point(t, server, config.PolicyAuthZEN, "", nil)
	p.now = func() time.Time { return now }
	for _, given := range []string{"1999-01-01T00:00:00Z", "2042-01-01T00:00:00Z"} {
		ask := connect(testUser)
		ask.Context.Time = given
		p.Decide(context.Background(), ask)
	}
	if calls.Load() != 1 || sent.Load() != "2026-12-09T10:00:00Z" {
		t.Errorf("asked %d times, with the time %v", calls.Load(), sent.Load())
	}
}
