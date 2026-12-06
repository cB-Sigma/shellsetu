package mesh

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	testToken   = "nbp_0123456789abcdefghijklmnopqrstuvwxyz"
	adaEmail    = "ada@example.test"
	serverGroup = "ch8i4ug6lnn4g9hqv7m0"
	deviceIP    = "100.64.0.2"
	webIP       = "100.64.0.10"
	dbIP        = "100.64.0.11"
	laptopIP    = "100.64.0.12"
	dbID        = "peer-db"
	webID       = "peer-web"
	adaPeer     = "peer-ada"
)

// world is a fake NetBird: Ada's laptop (peer-ada) reaches the web and db servers and Bob's laptop; Bob's laptop is
// in no server group; a service user's peer sits at 100.64.0.3.
func world() *devauth.NetBird {
	return &devauth.NetBird{
		Token: testToken,
		Users: []devauth.NetBirdUser{
			{ID: "u-ada", Email: "Ada@Example.test"}, {ID: "u-bob", Email: "bob@example.test"},
			{ID: "u-svc", Email: "svc@example.test", ServiceUser: true}, {ID: "u-blocked", Email: "eve@example.test", Blocked: true},
		},
		Peers: []devauth.NetBirdPeer{
			{ID: adaPeer, IP: deviceIP, UserID: "u-ada", Groups: []string{"laptops"}},
			{ID: "peer-svc", IP: "100.64.0.3", UserID: "u-svc"},
			{ID: "peer-eve", IP: "100.64.0.4", UserID: "u-blocked"},
			{ID: "peer-orphan", IP: "100.64.0.5"},
			{ID: "peer-old", IP: "100.64.0.6", UserID: "u-ada", LoginExpired: true},
			{ID: webID, IP: webIP, Groups: []string{serverGroup}},
			{ID: dbID, IP: dbIP, Groups: []string{"other", serverGroup}},
			{ID: "peer-bob", IP: laptopIP, UserID: "u-bob", Groups: []string{"laptops"}},
			{ID: "peer-bob-2", IP: "100.64.0.13", UserID: "u-bob"},
		},
		Reach: map[string][]string{
			adaPeer: {webID, dbID, "peer-bob"}, "peer-svc": {webID}, "peer-eve": {webID}, "peer-orphan": {webID},
			"peer-bob-2": {dbID},
		},
	}
}

type harness struct {
	fake   *devauth.NetBird
	server *httptest.Server
	gate   *NetBird
	logs   *syncBuffer
	clock  *fakeClock
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type harnessOptions struct {
	userMode bool
	ttl      time.Duration
	rate     int
	client   *http.Client
}

func newHarness(t *testing.T, options harnessOptions) *harness {
	t.Helper()
	fake := world()
	return newHarnessWith(t, fake, fake.Handler(), options)
}

// newHarnessWith is newHarness with fake served by handler (which may stand in front of fake's own).
func newHarnessWith(t *testing.T, fake *devauth.NetBird, handler http.Handler, options ...harnessOptions) *harness {
	t.Helper()
	h := &harness{fake: fake, logs: &syncBuffer{}, clock: &fakeClock{now: time.Unix(1_800_000_000, 0)}}
	h.server = httptest.NewServer(handler)
	t.Cleanup(h.server.Close)
	if len(options) == 0 {
		options = append(options, harnessOptions{})
	}
	option := options[0]
	if option.rate == 0 {
		option.rate = 1000
	}
	gate, err := NewNetBird(NetBirdOptions{
		APIURL: h.server.URL, Token: func() string { return testToken }, UserMode: option.userMode,
		ServerGroups: []string{serverGroup}, CacheTTL: option.ttl, RatePerMinute: option.rate,
		Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), Client: option.client, Now: h.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gate = gate
	return h
}

func ada() accessapi.Person {
	return accessapi.Person{Email: "ada", Identity: adaEmail, ClientAddress: deviceIP}
}

func target(host string) Target { return Target{ID: host, Name: host, Host: host} }

// reasonOf is the refusal code of err; "" for nil, "unavailable" for an error that is no refusal.
func reasonOf(err error) string {
	var refused *accessapi.Refused
	switch {
	case err == nil:
		return ""
	case errors.As(err, &refused):
		return refused.Reason
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	}
	return "other: " + err.Error()
}

func TestCheckAllowsWhatNetBirdAllows(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for _, host := range []string{webIP, dbIP, "::ffff:" + webIP} {
		if err := h.gate.Check(context.Background(), ada(), target(host)); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestCheckRefusals(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	cases := []struct {
		name   string
		who    accessapi.Person
		host   string
		reason string
	}{
		{"no peer at the client address", accessapi.Person{Identity: adaEmail, ClientAddress: "100.64.0.99"}, webIP, ReasonDeviceUnknown},
		{"no client address", accessapi.Person{Identity: adaEmail}, webIP, ReasonDeviceUnknown},
		{"a peer whose login expired", accessapi.Person{Identity: adaEmail, ClientAddress: "100.64.0.6"}, webIP, ReasonDeviceUnknown},
		{"someone else's laptop", accessapi.Person{Identity: adaEmail, ClientAddress: laptopIP}, webIP, ReasonIdentityMismatch},
		{"a service user's peer", accessapi.Person{Identity: "svc@example.test", ClientAddress: "100.64.0.3"}, webIP, ReasonIdentityMismatch},
		{"a blocked user's peer", accessapi.Person{Identity: "eve@example.test", ClientAddress: "100.64.0.4"}, webIP, ReasonIdentityMismatch},
		{"a peer without an owner", accessapi.Person{Identity: adaEmail, ClientAddress: "100.64.0.5"}, webIP, ReasonIdentityMismatch},
		{"no verified identity", accessapi.Person{ClientAddress: deviceIP}, webIP, ReasonIdentityMismatch},
		{"a host that is no peer", ada(), "192.0.2.1", ReasonNotAServer},
		{"a DNS name, even a peer's", ada(), "peer-peer-web.netbird.cloud", ReasonNotAServer},
		{"a peer outside the server groups", ada(), laptopIP, ReasonNotAServer},
		{"an address with a zone", ada(), "fe80::1%eth0", ReasonNotAServer},
	}
	for _, c := range cases {
		if got := reasonOf(h.gate.Check(context.Background(), c.who, target(c.host))); got != c.reason {
			t.Errorf("%s: %q, want %q", c.name, got, c.reason)
		}
	}
	h.fake.Revoke(adaPeer, dbID, true)
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(dbIP))); got != ReasonNotReachable {
		t.Errorf("a server the policy no longer lets the device reach: %q", got)
	}
}

func TestIdentityTricksDoNotMatch(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for _, identity := range []string{
		"ADA@EXAMPLE.TEST", "ada@example.test",
	} {
		who := ada()
		who.Identity = identity
		if err := h.gate.Check(context.Background(), who, target(webIP)); err != nil {
			t.Errorf("%q differs from the owner only in ASCII case: %v", identity, err)
		}
	}
	for _, identity := range []string{
		"ada+ops@example.test", // no +tag stripping
		" ada@example.test",    // no trimming
		"ada@example.test.",    // no trailing dot
		"аda@example.test",     // Cyrillic a
		"adа@example.test",
		"ada@exаmple.test",
		"ada@example.тest",
		"ａda@example.test",  // fullwidth a
		"ada@example.test​", // zero-width space
	} {
		who := ada()
		who.Identity = identity
		if got := reasonOf(h.gate.Check(context.Background(), who, target(webIP))); got != ReasonIdentityMismatch {
			t.Errorf("%q: %q, want IDENTITY_MISMATCH", identity, got)
		}
	}
}

func TestSameIdentity(t *testing.T) {
	same := [][2]string{{"a@b.c", "A@B.C"}, {"Ada@Example.test", "aDA@eXAMPLE.TEST"}, {"élan@x.y", "élan@X.Y"}}
	for _, pair := range same {
		if !SameIdentity(pair[0], pair[1]) {
			t.Errorf("%q and %q should match", pair[0], pair[1])
		}
	}
	different := [][2]string{
		{"", ""}, {"", "a@b.c"},
		{"kate@x.y", "Kate@x.y"},      // Kelvin sign folds to k under Unicode folding
		{"is@x.y", "ıs@x.y"},          // dotless i
		{"İs@x.y", "is@x.y"},          // dotted capital I
		{"élan@x.y", "élan@x.y"},     // composed and decomposed é
		{"ÉLAN@x.y", "élan@x.y"},      // non-ASCII letters keep their case
		{"strasse@x.y", "straße@x.y"}, // ß
		{"a@b.c", "a@b.c "},           // trailing space
		{"a+tag@b.c", "a@b.c"},        // +tag
		{"a@b.c", "a@b.c\x00"},        // NUL
	}
	for _, pair := range different {
		if SameIdentity(pair[0], pair[1]) {
			t.Errorf("%q and %q must not match", pair[0], pair[1])
		}
	}
}

func TestFilterKeepsWhatTheDeviceMayReach(t *testing.T) {
	h := newHarness(t, harnessOptions{ttl: 30 * time.Second})
	listed := []Target{target(webIP), target(laptopIP), target("192.0.2.1"), target(dbIP), {ID: "named", Name: "named", Host: "web.example"}}
	h.fake.Revoke(adaPeer, dbID, true)
	kept, err := h.gate.Filter(context.Background(), ada(), listed)
	if err != nil || len(kept) != 1 || kept[0].Host != webIP {
		t.Fatalf("kept %v, %v; want the web server only", kept, err)
	}
	for _, who := range []accessapi.Person{{Identity: adaEmail, ClientAddress: "100.64.0.99"}, {Identity: adaEmail, ClientAddress: laptopIP}} {
		if kept, err := h.gate.Filter(context.Background(), who, listed); err == nil || kept != nil {
			t.Errorf("%v: a device that is unknown or someone else's refuses the whole list: %v %v", who, kept, err)
		}
	}
}

func TestOnlyTheListUsesTheCache(t *testing.T) {
	h := newHarness(t, harnessOptions{ttl: 30 * time.Second})
	listed := []Target{target(webIP), target(dbIP)}
	for range 3 {
		if _, err := h.gate.Filter(context.Background(), ada(), listed); err != nil {
			t.Fatal(err)
		}
	}
	if calls := h.fake.Calls(); calls["peers"] != 1 || calls["users"] != 1 || calls["accessible-peers"] != 1 {
		t.Errorf("three lists within the TTL: %v; want one of each", calls)
	}
	// A revocation the cache has not seen: the list may still show the server, a ticket never.
	h.fake.Revoke(adaPeer, webID, true)
	if kept, _ := h.gate.Filter(context.Background(), ada(), listed); len(kept) != 2 {
		t.Errorf("the cached list: %v", kept)
	}
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != ReasonNotReachable {
		t.Errorf("a ticket after a revocation: %q", got)
	}
	// A check shares the peers, the users and the device's reach for CheckReuse, and asks again after.
	before := h.fake.Calls()
	_ = h.gate.Check(context.Background(), ada(), target(dbIP))
	after := h.fake.Calls()
	if !mapsEqual(before, after) {
		t.Errorf("a check within CheckReuse of the last: %v then %v", before, after)
	}
	h.clock.advance(CheckReuse)
	_ = h.gate.Check(context.Background(), ada(), target(dbIP))
	if again := h.fake.Calls(); again["peers"] != after["peers"]+1 || again["users"] != after["users"]+1 || again["accessible-peers"] != after["accessible-peers"]+1 {
		t.Errorf("a check CheckReuse later asks again: %v then %v", after, again)
	}
	h.clock.advance(31 * time.Second)
	if kept, _ := h.gate.Filter(context.Background(), ada(), listed); len(kept) != 1 {
		t.Errorf("past the TTL the list is read again: %v", kept)
	}
}

func TestNoCacheWithAZeroTTL(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for range 2 {
		_, _ = h.gate.Filter(context.Background(), ada(), []Target{target(webIP)})
	}
	if calls := h.fake.Calls(); calls["peers"] != 2 {
		t.Errorf("MESH_CACHE_TTL=0: %v", calls)
	}
}

func TestTheAPIFailingRefusesEverything(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusNotFound} {
		h := newHarness(t, harnessOptions{ttl: time.Minute})
		h.fake.SetStatus(status)
		if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
			t.Errorf("%d: check %q", status, got)
		}
		if kept, err := h.gate.Filter(context.Background(), ada(), []Target{target(webIP)}); reasonOf(err) != "unavailable" || kept != nil {
			t.Errorf("%d: list %v %v; never an empty or partial list", status, kept, err)
		}
		if result := h.gate.Recheck(context.Background(), []LiveRef{{ID: "s", Person: ada(), Target: target(webIP)}}); reasonOf(result.Err) != "unavailable" || len(result.Cut)+len(result.Allowed) != 0 {
			t.Errorf("%d: recheck %+v", status, result)
		}
	}
}

func TestUnreadableAnswersRefuse(t *testing.T) {
	for name, body := range map[string]string{"not JSON": "<html>", "an object": `{"peers":[]}`, "truncated": `[{"id":"x"`, "two values": `[] []`, "trailing data": `[]x`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		gate, _ := NewNetBird(NetBirdOptions{APIURL: server.URL, Token: func() string { return testToken }, ServerGroups: []string{serverGroup}})
		if got := reasonOf(gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
			t.Errorf("%s: %q", name, got)
		}
		server.Close()
	}
}

func TestATimeoutRefuses(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer server.Close()
	defer close(release)
	gate, _ := NewNetBird(NetBirdOptions{
		APIURL: server.URL, Token: func() string { return testToken }, ServerGroups: []string{serverGroup},
		Client: &http.Client{Timeout: 100 * time.Millisecond},
	})
	if got := reasonOf(gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
		t.Errorf("a timeout: %q", got)
	}
}

func TestARefusedTokenIsAnErrorLine(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.fake.Token = "nbp_another-token-entirely-0000000000"
	for range 3 {
		if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
			t.Errorf("a refused token: %q", got)
		}
	}
	logs := h.logs.String()
	if strings.Count(logs, `"msg":"mesh token refused"`) != 1 || !strings.Contains(logs, `"status":401`) {
		t.Errorf("one ERROR line a minute:\n%s", logs)
	}
	if strings.Contains(logs, testToken) {
		t.Errorf("the token was logged")
	}
}

// TestTheTokenGoesOnlyToTheConfiguredOrigin: a redirect is not followed (another origin never sees the token, nor
// does another path of the same one), and a URL that is not https to a remote host is refused outright.
func TestTheTokenGoesOnlyToTheConfiguredOrigin(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		elsewhere.Add(1)
		if req.Header.Get("Authorization") != "" {
			t.Errorf("the token reached another origin")
		}
		_, _ = w.Write([]byte("[]"))
	}))
	defer other.Close()
	var seen []string
	var mu sync.Mutex
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		seen = append(seen, req.Header.Get("Authorization"))
		mu.Unlock()
		http.Redirect(w, req, other.URL+req.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer api.Close()
	gate, err := NewNetBird(NetBirdOptions{APIURL: api.URL, Token: func() string { return testToken }, ServerGroups: []string{serverGroup}})
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonOf(gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
		t.Errorf("a redirect is no answer: %q", got)
	}
	if elsewhere.Load() != 0 {
		t.Errorf("the redirect was followed")
	}
	mu.Lock()
	if len(seen) != 1 || seen[0] != "Token "+testToken {
		t.Errorf("the configured origin got %q", seen)
	}
	mu.Unlock()

	for _, address := range []string{
		"http://netbird.example", "http://192.0.2.1:33073", "ftp://127.0.0.1", "https://user:pw@api.netbird.io",
		"https://api.netbird.io/api", "https://api.netbird.io?x=1", "https://api.netbird.io#f", "", "netbird.example",
	} {
		if _, err := NewNetBird(NetBirdOptions{APIURL: address, Token: func() string { return testToken }}); err == nil {
			t.Errorf("%q was accepted", address)
		}
	}
	for _, address := range []string{"https://api.netbird.io", "https://netbird.example:33073/", "http://127.0.0.1:8080", "http://localhost:1", "http://[::1]:2"} {
		if _, err := NewNetBird(NetBirdOptions{APIURL: address, Token: func() string { return testToken }}); err != nil {
			t.Errorf("%q: %v", address, err)
		}
	}
	if _, err := NewNetBird(NetBirdOptions{APIURL: "https://api.netbird.io", Token: func() string { return "" }}); err == nil {
		t.Errorf("no token was accepted")
	}
}

// TestTheRelaysOwnBudget: a budget of six keeps three for the rechecks. A check costs three requests, so one passes;
// the next (once the shared answers are too old) finds only the reserve left and is refused without a request, while
// a recheck still gets its answer.
func TestTheRelaysOwnBudget(t *testing.T) {
	h := newHarness(t, harnessOptions{rate: 6})
	if err := h.gate.Check(context.Background(), ada(), target(webIP)); err != nil {
		t.Fatal(err)
	}
	h.clock.advance(CheckReuse)
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
		t.Errorf("over budget: %q, want unavailable (never allowed)", got)
	}
	result := h.gate.Recheck(context.Background(), []LiveRef{{ID: "s", Person: ada(), Target: target(webIP)}})
	if result.Err != nil || strings.Join(result.Allowed, ",") != "s" {
		t.Errorf("the recheck spends the reserve: %+v", result)
	}
	calls := h.fake.Calls()
	if total := calls["peers"] + calls["users"] + calls["accessible-peers"]; total != 6 {
		t.Errorf("requests sent: %d (%v), want the budget of 6", total, calls)
	}
	if logs := h.logs.String(); strings.Count(logs, `"msg":"mesh rate limit reached"`) != 1 || !strings.Contains(logs, `"budget":6`) {
		t.Errorf("one WARN a minute:\n%s", logs)
	}
	if got := reasonOf(h.gate.Recheck(context.Background(), []LiveRef{{ID: "s", Person: ada(), Target: target(webIP)}}).Err); got != "unavailable" {
		t.Errorf("the reserve spent too: %q", got)
	}
	h.clock.advance(time.Minute)
	if err := h.gate.Check(context.Background(), ada(), target(webIP)); err != nil {
		t.Errorf("a minute later the budget is back: %v", err)
	}
}

func TestUserMode(t *testing.T) {
	h := newHarness(t, harnessOptions{userMode: true})
	// Bob from anywhere (the relay is not reached over the mesh): his second laptop reaches the db server.
	bob := accessapi.Person{Identity: "BOB@example.test", ClientAddress: "198.51.100.7"}
	if err := h.gate.Check(context.Background(), bob, target(dbIP)); err != nil {
		t.Errorf("bob's other peer reaches db: %v", err)
	}
	if got := reasonOf(h.gate.Check(context.Background(), bob, target(webIP))); got != ReasonNotReachable {
		t.Errorf("no peer of bob's reaches web: %q", got)
	}
	cases := map[string]struct {
		identity, reason string
	}{
		"nobody NetBird knows": {"carol@example.test", ReasonDeviceUnknown},
		"a service user":       {"svc@example.test", ReasonIdentityMismatch},
		"a blocked user":       {"eve@example.test", ReasonIdentityMismatch},
		"no identity":          {"", ReasonIdentityMismatch},
	}
	for name, c := range cases {
		who := accessapi.Person{Identity: c.identity, ClientAddress: deviceIP}
		if got := reasonOf(h.gate.Check(context.Background(), who, target(webIP))); got != c.reason {
			t.Errorf("%s: %q, want %q", name, got, c.reason)
		}
	}
	// Ada's only logged-in peer counts; the expired one does not.
	if err := h.gate.Check(context.Background(), accessapi.Person{Identity: adaEmail}, target(webIP)); err != nil {
		t.Errorf("ada in user mode: %v", err)
	}
}

func TestRecheckCutsWhatNetBirdNoLongerAllows(t *testing.T) {
	h := newHarness(t, harnessOptions{ttl: time.Minute})
	bobAtAdas := accessapi.Person{Identity: "bob@example.test", ClientAddress: deviceIP}
	live := []LiveRef{
		{ID: "web", Person: ada(), Target: target(webIP)},
		{ID: "db", Person: ada(), Target: target(dbIP)},
		{ID: "bob", Person: bobAtAdas, Target: target(webIP)},
	}
	h.fake.Revoke(adaPeer, dbID, true)
	result := h.gate.Recheck(context.Background(), live)
	if result.Err != nil || strings.Join(result.Cut, ",") != "db,bob" || strings.Join(result.Allowed, ",") != "web" {
		t.Errorf("%+v; want web allowed, db and bob cut", result)
	}
	if calls := h.fake.Calls(); calls["peers"] != 1 || calls["accessible-peers"] != 1 {
		t.Errorf("one round asks each device once: %v", calls)
	}
	if result := h.gate.Recheck(context.Background(), nil); result.Cut != nil || result.Allowed != nil || result.Err != nil {
		t.Errorf("nothing to ask: %+v", result)
	}
}

func TestBucket(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	b := newBucket(60, clock.Now)
	for range 30 {
		if !b.take(1, 30) {
			t.Fatal("the first minute's budget above the reserve")
		}
	}
	if b.take(1, 30) {
		t.Error("the reserve is kept")
	}
	for range 30 {
		if !b.take(1, 0) {
			t.Fatal("the reserve, for whoever may spend it")
		}
	}
	if b.take(1, 0) {
		t.Error("over budget")
	}
	clock.advance(time.Second)
	if !b.take(1, 0) || b.take(1, 0) {
		t.Error("one more a second")
	}
	clock.advance(time.Hour)
	if !b.full() {
		t.Error("refilled")
	}
	for range 60 {
		b.take(1, 0)
	}
	if b.take(1, 0) {
		t.Error("the bucket holds one minute at most")
	}
}

func TestTheCacheLoadsOnceAtATime(t *testing.T) {
	c := &cache{ttl: time.Minute, now: time.Now}
	var loads atomic.Int32
	release := make(chan struct{})
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.get(context.Background(), "k", admitAll, func(context.Context) (any, error) {
				loads.Add(1)
				<-release
				return 1, nil
			})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if loads.Load() != 1 {
		t.Errorf("loads = %d", loads.Load())
	}
	if _, err := c.get(context.Background(), "e", admitAll, func(context.Context) (any, error) { return nil, errors.New("no") }); err == nil {
		t.Error("an error")
	}
	if value, err := c.get(context.Background(), "e", admitAll, func(context.Context) (any, error) { return 2, nil }); err != nil || value != 2 {
		t.Errorf("an error is not kept: %v %v", value, err)
	}
}
