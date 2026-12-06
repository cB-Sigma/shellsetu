package mesh

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// bob is Bob signed in on his own laptop.
func bob() accessapi.Person {
	return accessapi.Person{Email: "bob", Identity: "bob@example.test", ClientAddress: laptopIP}
}

// TestRecheckAnswersEachSessionOnItsOwn: a session the mesh cannot decide (here, one device's question fails) leaves
// only that session unanswered; the others are allowed or cut as NetBird says.
func TestRecheckAnswersEachSessionOnItsOwn(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.fake.Reach["peer-bob"] = []string{dbID}
	h.fake.FailPeer("peer-bob", http.StatusInternalServerError)
	h.fake.Revoke(adaPeer, dbID, true)
	result := h.gate.Recheck(context.Background(), []LiveRef{
		{ID: "ada-web", Person: ada(), Target: target(webIP)},
		{ID: "bob-db", Person: bob(), Target: target(dbIP)},
		{ID: "ada-db", Person: ada(), Target: target(dbIP)},
	})
	if strings.Join(result.Allowed, ",") != "ada-web" || strings.Join(result.Cut, ",") != "ada-db" || reasonOf(result.Err) != "unavailable" {
		t.Errorf("%+v; want ada-web allowed, ada-db cut, bob-db unanswered", result)
	}
	h.fake.FailPeer("peer-bob", 0)
	result = h.gate.Recheck(context.Background(), []LiveRef{{ID: "bob-db", Person: bob(), Target: target(dbIP)}})
	if strings.Join(result.Allowed, ",") != "bob-db" || result.Err != nil {
		t.Errorf("bob's device answering again: %+v", result)
	}
}

// TestTwoPeersAtOneAddressLeaveOnlyThatSessionUnanswered: NetBird listing two peers at Bob's address decides nothing
// about Bob's session, and everything about Ada's.
func TestTwoPeersAtOneAddressLeaveOnlyThatSessionUnanswered(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.fake.Peers = append(h.fake.Peers, devauth.NetBirdPeer{ID: "peer-dup", IP: laptopIP, UserID: "u-bob"})
	result := h.gate.Recheck(context.Background(), []LiveRef{
		{ID: "ada", Person: ada(), Target: target(webIP)},
		{ID: "bob", Person: bob(), Target: target(dbIP)},
	})
	if strings.Join(result.Allowed, ",") != "ada" || len(result.Cut) != 0 || !strings.Contains(fmt.Sprint(result.Err), "same address") {
		t.Errorf("%+v", result)
	}
	if got := reasonOf(h.gate.Check(context.Background(), bob(), target(dbIP))); got != "unavailable" {
		t.Errorf("a ticket from the ambiguous address: %q", got)
	}
	// Two peers at a server's address: that server decides nothing either.
	h.fake.Peers = append(h.fake.Peers, devauth.NetBirdPeer{ID: "peer-web-2", IP: webIP, Groups: []string{serverGroup}})
	h.clock.advance(CheckReuse)
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
		t.Errorf("a server address two peers have: %q", got)
	}
}

// TestUserModeWithManyPeersLeavesOnlyThatPersonUnanswered: a person with more than maxUserPeers peers (enrolled after
// their session opened, say) is not decided; everyone else is.
func TestUserModeWithManyPeersLeavesOnlyThatPersonUnanswered(t *testing.T) {
	h := newHarness(t, harnessOptions{userMode: true})
	for i := range maxUserPeers + 1 {
		h.fake.Peers = append(h.fake.Peers, devauth.NetBirdPeer{ID: fmt.Sprintf("bob-%d", i), IP: fmt.Sprintf("100.65.0.%d", i+1), UserID: "u-bob"})
	}
	result := h.gate.Recheck(context.Background(), []LiveRef{
		{ID: "ada", Person: accessapi.Person{Email: "ada", Identity: adaEmail}, Target: target(webIP)},
		{ID: "bob", Person: bob(), Target: target(dbIP)},
	})
	if strings.Join(result.Allowed, ",") != "ada" || len(result.Cut) != 0 || !strings.Contains(fmt.Sprint(result.Err), "more than 32 peers") {
		t.Errorf("%+v", result)
	}
}

// TestUserModeAllowsWhenAnyDeviceAnswersYes: one of the person's devices failing to answer does not hide another
// that NetBird says reaches the server; with no device answered as reaching it, the failure is the answer.
func TestUserModeAllowsWhenAnyDeviceAnswersYes(t *testing.T) {
	h := newHarness(t, harnessOptions{userMode: true})
	bobAnywhere := accessapi.Person{Email: "bob", Identity: "bob@example.test"}
	h.fake.FailPeer("peer-bob", http.StatusBadGateway)
	if err := h.gate.Check(context.Background(), bobAnywhere, target(dbIP)); err != nil {
		t.Errorf("bob's second peer reaches db: %v", err)
	}
	if got := reasonOf(h.gate.Check(context.Background(), bobAnywhere, target(webIP))); got != "unavailable" {
		t.Errorf("no answered peer reaches web, one is unanswered: %q", got)
	}
}

// TestARecheckRoundAsksAFewDevicesAtATime: the devices are asked concurrently, at most recheckWorkers at a time, and
// each once however many sessions it has.
func TestARecheckRoundAsksAFewDevicesAtATime(t *testing.T) {
	fake := world()
	var live []LiveRef
	for i := range 12 {
		id, ip := fmt.Sprintf("dev-%d", i), fmt.Sprintf("100.66.0.%d", i+1)
		fake.Users = append(fake.Users, devauth.NetBirdUser{ID: "u-" + id, Email: id + "@example.test"})
		fake.Peers = append(fake.Peers, devauth.NetBirdPeer{ID: id, IP: ip, UserID: "u-" + id})
		fake.Reach[id] = []string{webID}
		person := accessapi.Person{Email: id, Identity: id + "@example.test", ClientAddress: ip}
		live = append(live, LiveRef{ID: id + "-a", Person: person, Target: target(webIP)}, LiveRef{ID: id + "-b", Person: person, Target: target(webIP)})
	}
	var running, most atomic.Int32
	handler := fake.Handler()
	h := newHarnessWith(t, fake, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/accessible-peers") {
			raiseTo(&most, running.Add(1))
			time.Sleep(20 * time.Millisecond)
			defer running.Add(-1)
		}
		handler.ServeHTTP(w, req)
	}))
	result := h.gate.Recheck(context.Background(), live)
	if len(result.Allowed) != len(live) || result.Err != nil {
		t.Fatalf("%+v", result)
	}
	if got := most.Load(); got < 2 || got > recheckWorkers {
		t.Errorf("at most %d devices asked at a time, want 2 to %d", got, recheckWorkers)
	}
	if calls := fake.Calls(); calls["accessible-peers"] != 12 {
		t.Errorf("each device once: %v", calls)
	}
}

// withManyPeers adds mal, a person with n peers of which only the last reaches the web server.
func withManyPeers(fake *devauth.NetBird, n int) accessapi.Person {
	fake.Users = append(fake.Users, devauth.NetBirdUser{ID: "u-mal", Email: "mal@example.test"})
	for i := range n {
		id := fmt.Sprintf("peer-mal-%d", i)
		fake.Peers = append(fake.Peers, devauth.NetBirdPeer{ID: id, IP: fmt.Sprintf("100.64.1.%d", i+1), UserID: "u-mal"})
		if i == n-1 {
			fake.Reach[id] = []string{webID}
		}
	}
	return accessapi.Person{Email: "mal", Identity: "mal@example.test", ClientAddress: "100.64.1.1"}
}

// TestOnePersonIsChargedPerRequest: the requests a person's questions cost are charged to them. In user mode a person
// with 32 peers costs at most MaxDevicesAsked questions of the reach a check, and after PersonPerMinute requests only
// that person is refused, without a request; everyone else, and the rechecks, go on.
func TestOnePersonIsChargedPerRequest(t *testing.T) {
	fake := world()
	mal := withManyPeers(fake, 32)
	h := newHarnessWith(t, fake, fake.Handler(), harnessOptions{userMode: true, rate: 1000})
	sent := func() int { c := fake.Calls(); return c["peers"] + c["users"] + c["accessible-peers"] }
	start := h.clock.Now()
	checks, refused := checkUntilRefused(t, h, mal)
	refill := int(h.clock.Now().Sub(start) * PersonPerMinute / time.Minute)
	if !refused || checks > 4 || sent() > PersonPerMinute+refill {
		t.Errorf("refused %v after %d checks and %d requests; a person may send %d a minute", refused, checks, sent(), PersonPerMinute)
	}
	before := fake.Calls()
	if err := h.gate.Check(context.Background(), mal, target(webIP)); !strings.Contains(fmt.Sprint(err), "asked too often") {
		t.Errorf("past the person's limit: %v", err)
	}
	if after := fake.Calls(); !mapsEqual(before, after) {
		t.Errorf("a refusal for the limit sent requests: %v then %v", before, after)
	}
	if err := h.gate.Check(context.Background(), accessapi.Person{Email: "ada", Identity: adaEmail}, target(webIP)); err != nil {
		t.Errorf("someone else: %v", err)
	}
	if result := h.gate.Recheck(context.Background(), []LiveRef{{ID: "s", Person: accessapi.Person{Email: "ada", Identity: adaEmail}, Target: target(webIP)}}); len(result.Allowed) != 1 {
		t.Errorf("the recheck: %+v", result)
	}
	h.clock.advance(time.Minute)
	if err := h.gate.Check(context.Background(), mal, target(webIP)); !errors.Is(err, errDevicesUnasked) {
		t.Errorf("a minute later the person is asked about again: %v", err)
	}
}

// checkUntilRefused has who ask about the web server, CheckReuse apart, until the person's limit refuses them (at
// most 10 times): every answer before is unavailable, from at most MaxDevicesAsked devices asked.
func checkUntilRefused(t *testing.T, h *harness, who accessapi.Person) (checks int, refused bool) {
	t.Helper()
	for ; checks < 10 && !refused; checks++ {
		before := h.fake.Calls()
		err := h.gate.Check(context.Background(), who, target(webIP))
		refused = strings.Contains(fmt.Sprint(err), "asked too often")
		if !refused && reasonOf(err) != "unavailable" {
			t.Fatalf("check %d: %v; the device that reaches web is past MaxDevicesAsked", checks, err)
		}
		if asked := h.fake.Calls()["accessible-peers"] - before["accessible-peers"]; asked > MaxDevicesAsked {
			t.Errorf("check %d asked %d devices, at most %d", checks, asked, MaxDevicesAsked)
		}
		if !refused {
			h.clock.advance(CheckReuse)
		}
	}
	return checks, refused
}

// TestADecisionAsksAFewDevices: a device past MaxDevicesAsked is never asked; when one asked reaches the server the
// answer is yes, and when none does and some were left the answer is unavailable, never a "no".
func TestADecisionAsksAFewDevices(t *testing.T) {
	fake := world()
	mal := withManyPeers(fake, MaxDevicesAsked+2)
	h := newHarnessWith(t, fake, fake.Handler(), harnessOptions{userMode: true})
	if err := h.gate.Check(context.Background(), mal, target(webIP)); !errors.Is(err, errDevicesUnasked) {
		t.Errorf("the device that reaches is not asked: %v", err)
	}
	if got := reasonOf(h.gate.Check(context.Background(), mal, target(dbIP))); got != "unavailable" {
		t.Errorf("none asked reaches db, some were left: %q", got)
	}
	fake.Reach["peer-mal-0"] = []string{webID}
	h.clock.advance(CheckReuse)
	if err := h.gate.Check(context.Background(), mal, target(webIP)); err != nil {
		t.Errorf("the first device reaches: %v", err)
	}
	result := h.gate.Recheck(context.Background(), []LiveRef{{ID: "mal", Person: mal, Target: target(dbIP)}})
	if len(result.Allowed)+len(result.Cut) != 0 || !errors.Is(result.Err, errDevicesUnasked) {
		t.Errorf("a recheck asks no more: %+v", result)
	}
}

// TestACheckSharesTheReachForCheckReuse: a ticket and its session's opening, seconds apart, ask for the reach once;
// a revocation shows from CheckReuse on.
func TestACheckSharesTheReachForCheckReuse(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for range 2 {
		if err := h.gate.Check(context.Background(), ada(), target(webIP)); err != nil {
			t.Fatal(err)
		}
	}
	if calls := h.fake.Calls(); calls["accessible-peers"] != 1 {
		t.Errorf("two checks within CheckReuse: %v", calls)
	}
	h.fake.Revoke(adaPeer, webID, true)
	h.clock.advance(CheckReuse)
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != ReasonNotReachable {
		t.Errorf("CheckReuse after a revocation: %q", got)
	}
}

// TestTheListAsksEachDeviceOnce: with MESH_CACHE_TTL=0 too, a host list of 60 servers asks the device's reach once.
func TestTheListAsksEachDeviceOnce(t *testing.T) {
	fake := world()
	var ts []Target
	for i := range 60 {
		id, ip := fmt.Sprintf("peer-srv-%d", i), fmt.Sprintf("100.64.2.%d", i+1)
		fake.Peers = append(fake.Peers, devauth.NetBirdPeer{ID: id, IP: ip, Groups: []string{serverGroup}})
		fake.Reach[adaPeer] = append(fake.Reach[adaPeer], id)
		ts = append(ts, target(ip))
	}
	h := newHarnessWith(t, fake, fake.Handler(), harnessOptions{rate: 100})
	kept, err := h.gate.Filter(context.Background(), ada(), ts)
	if err != nil || len(kept) != 60 {
		t.Fatalf("kept %d, %v", len(kept), err)
	}
	if calls := fake.Calls(); calls["accessible-peers"] != 1 {
		t.Errorf("one list, one device: %v", calls)
	}
}

// raiseTo makes most at least now.
func raiseTo(most *atomic.Int32, now int32) {
	for {
		seen := most.Load()
		if now <= seen || most.CompareAndSwap(seen, now) {
			return
		}
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}
	return true
}

func TestThePersonLimitForgetsIdlePeopleAndFailsClosedWhenFull(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	limit := &personLimit{perMinute: 2, now: clock.Now}
	for i := range maxEntries {
		if !limit.allow(fmt.Sprint(i), 1) {
			t.Fatal(i)
		}
	}
	if limit.allow("one more", 1) {
		t.Error("full of people who all asked just now: fail closed")
	}
	clock.advance(time.Minute)
	if !limit.allow("one more", 1) || len(limit.buckets) != 1 {
		t.Errorf("idle people are forgotten: %d left", len(limit.buckets))
	}
}

func TestCheckDevice(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	cases := map[string]struct {
		who    accessapi.Person
		reason string
	}{
		"ada's laptop":         {ada(), ""},
		"an unknown device":    {accessapi.Person{Identity: adaEmail, ClientAddress: "100.64.0.99"}, ReasonDeviceUnknown},
		"someone else's":       {accessapi.Person{Identity: adaEmail, ClientAddress: laptopIP}, ReasonIdentityMismatch},
		"no verified identity": {accessapi.Person{ClientAddress: deviceIP}, ReasonIdentityMismatch},
	}
	for name, c := range cases {
		if got := reasonOf(h.gate.CheckDevice(context.Background(), c.who)); got != c.reason {
			t.Errorf("%s: %q, want %q", name, got, c.reason)
		}
	}
	if calls := h.fake.Calls(); calls["accessible-peers"] != 0 {
		t.Errorf("no server, no reach asked: %v", calls)
	}
}

// TestMoreRefusals covers the branches of the device, owner and server steps not covered by TestCheckRefusals.
func TestMoreRefusals(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.fake.Users = append(h.fake.Users,
		devauth.NetBirdUser{ID: "u-inv", Email: "inv@example.test", Status: "invited"},
		devauth.NetBirdUser{ID: "u-pend", Email: "pend@example.test", PendingApproval: true},
		devauth.NetBirdUser{ID: "u-new", Email: "new@example.test", Status: "some-future-status"},
	)
	h.fake.Peers = append(h.fake.Peers,
		devauth.NetBirdPeer{ID: "peer-unapproved", IP: "100.64.0.40", UserID: "u-ada", ApprovalRequired: true},
		devauth.NetBirdPeer{ID: "peer-inv", IP: "100.64.0.41", UserID: "u-inv"},
		devauth.NetBirdPeer{ID: "peer-pend", IP: "100.64.0.42", UserID: "u-pend"},
		devauth.NetBirdPeer{ID: "peer-new", IP: "100.64.0.43", UserID: "u-new"},
		devauth.NetBirdPeer{ID: "srv-expired", IP: "100.64.0.50", Groups: []string{serverGroup}, LoginExpired: true},
		devauth.NetBirdPeer{ID: "srv-unapproved", IP: "100.64.0.51", Groups: []string{serverGroup}, ApprovalRequired: true},
		devauth.NetBirdPeer{ID: "srv-v6", IP: "100.64.0.52", IPv6: "fe80::52", Groups: []string{serverGroup}},
	)
	for _, id := range []string{"peer-unapproved", "peer-inv", "peer-pend", "peer-new"} {
		h.fake.Reach[id] = []string{webID}
	}
	h.fake.Reach[adaPeer] = append(h.fake.Reach[adaPeer], "srv-expired", "srv-unapproved", "srv-v6")
	cases := []struct {
		name   string
		who    accessapi.Person
		host   string
		reason string
	}{
		{"a device waiting for approval", accessapi.Person{Identity: adaEmail, ClientAddress: "100.64.0.40"}, webIP, ReasonDeviceUnknown},
		{"an invited user's peer", accessapi.Person{Identity: "inv@example.test", ClientAddress: "100.64.0.41"}, webIP, ReasonIdentityMismatch},
		{"a user waiting for approval", accessapi.Person{Identity: "pend@example.test", ClientAddress: "100.64.0.42"}, webIP, ReasonIdentityMismatch},
		{"a status that is not active", accessapi.Person{Identity: "new@example.test", ClientAddress: "100.64.0.43"}, webIP, ReasonIdentityMismatch},
		{"a server whose login expired", ada(), "100.64.0.50", ReasonNotReachable},
		{"a server waiting for approval", ada(), "100.64.0.51", ReasonNotReachable},
		{"a server's IPv6 address", ada(), "fe80::52", ""},
		{"the same with a zone", ada(), "fe80::52%eth0", ReasonNotAServer},
	}
	for _, c := range cases {
		if got := reasonOf(h.gate.Check(context.Background(), c.who, target(c.host))); got != c.reason {
			t.Errorf("%s: %q, want %q", c.name, got, c.reason)
		}
	}
}

// TestASecondUserWithTheSameAddressDecidesNothing: in peer mode as in user mode, a device whose owner's e-mail
// address another NetBird user has too is not decided (unavailable), never allowed.
func TestASecondUserWithTheSameAddressDecidesNothing(t *testing.T) {
	for _, userMode := range []bool{false, true} {
		h := newHarness(t, harnessOptions{userMode: userMode})
		h.fake.Users = append(h.fake.Users, devauth.NetBirdUser{ID: "u-ada-2", Email: "ADA@example.test"})
		h.fake.Peers = append(h.fake.Peers, devauth.NetBirdPeer{ID: "peer-x", IP: "100.64.0.77", UserID: "u-ada-2"})
		h.fake.Reach["peer-x"] = []string{webID}
		for _, who := range []accessapi.Person{ada(), {Email: "ada", Identity: adaEmail, ClientAddress: "100.64.0.77"}} {
			if err := h.gate.Check(context.Background(), who, target(webIP)); !strings.Contains(fmt.Sprint(err), "more than one NetBird user") {
				t.Errorf("user mode %v, %s: %v", userMode, who.ClientAddress, err)
			}
		}
	}
}

// TestUserModeLeavesOutPeersThatAreNotLoggedIn: an expired or unapproved peer of the person counts for nothing, even
// when it is the one that would reach the server.
func TestUserModeLeavesOutPeersThatAreNotLoggedIn(t *testing.T) {
	h := newHarness(t, harnessOptions{userMode: true})
	h.fake.Peers = append(h.fake.Peers, devauth.NetBirdPeer{ID: "peer-ada-unapproved", IP: "100.64.0.44", UserID: "u-ada", ApprovalRequired: true})
	h.fake.Reach["peer-old"] = []string{"peer-bob"}
	h.fake.Reach["peer-ada-unapproved"] = []string{"peer-bob"}
	h.fake.Peers = slices.DeleteFunc(h.fake.Peers, func(p devauth.NetBirdPeer) bool { return p.ID == "peer-bob" })
	h.fake.Peers = append(h.fake.Peers, devauth.NetBirdPeer{ID: "peer-bob", IP: laptopIP, UserID: "u-bob", Groups: []string{serverGroup}})
	h.fake.Revoke(adaPeer, "peer-bob", true)
	if got := reasonOf(h.gate.Check(context.Background(), accessapi.Person{Email: "ada", Identity: adaEmail}, target(laptopIP))); got != ReasonNotReachable {
		t.Errorf("%q, want NOT_REACHABLE", got)
	}
	h.fake.Revoke(adaPeer, "peer-bob", false)
	h.clock.advance(CheckReuse)
	if got := reasonOf(h.gate.Check(context.Background(), accessapi.Person{Email: "ada", Identity: adaEmail}, target(laptopIP))); got != "" {
		t.Errorf("her logged-in peer: %q", got)
	}
}

// TestAPeerIDOfAnotherShapeIsNeverAsked: an ID that does not look like NetBird's is not put into a request path.
func TestAPeerIDOfAnotherShapeIsNeverAsked(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for i := range h.fake.Peers {
		if h.fake.Peers[i].ID == adaPeer {
			h.fake.Peers[i].ID = "../users"
		}
	}
	if err := h.gate.Check(context.Background(), ada(), target(webIP)); !strings.Contains(fmt.Sprint(err), "unexpected shape") {
		t.Errorf("%v", err)
	}
	if calls := h.fake.Calls(); calls["accessible-peers"] != 0 {
		t.Errorf("asked: %v", calls)
	}
}

// TestALoadOutlivesTheCallerThatStartedIt: the first caller giving up does not fail the others waiting for the same
// load, and an error never removes a newer entry.
func TestALoadOutlivesTheCallerThatStartedIt(t *testing.T) {
	c := &cache{ttl: time.Minute, now: time.Now}
	release := make(chan struct{})
	first, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := c.get(first, "k", admitAll, func(ctx context.Context) (any, error) {
			close(started)
			select {
			case <-release:
				return 7, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		if err == nil {
			t.Error("the caller that gave up got an answer")
		}
	}()
	<-started
	cancel()
	wg.Wait()
	done := make(chan any)
	go func() {
		value, _ := c.get(context.Background(), "k", admitAll, func(context.Context) (any, error) { return 0, nil })
		done <- value
	}()
	close(release)
	if value := <-done; value != 7 {
		t.Errorf("the waiter got %v, want the load's 7", value)
	}

	failing := make(chan struct{})
	go func() {
		_, _ = c.get(context.Background(), "e", admitAll, func(context.Context) (any, error) {
			<-failing
			return nil, fmt.Errorf("no")
		})
	}()
	waitUntil(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.entries["e"] != nil })
	c.mu.Lock()
	newer := &entry{done: make(chan struct{}), value: 9, at: time.Now()}
	close(newer.done)
	c.entries = map[string]*entry{"e": newer}
	c.mu.Unlock()
	close(failing)
	waitUntil(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.entries["e"] == newer })
	time.Sleep(20 * time.Millisecond)
	if value, err := c.get(context.Background(), "e", admitAll, func(context.Context) (any, error) { return 0, nil }); value != 9 || err != nil {
		t.Errorf("the newer entry was dropped: %v %v", value, err)
	}
}

func waitUntil(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestForEach(t *testing.T) {
	var seen [10]atomic.Int32
	forEach(len(seen), 3, func(i int) { seen[i].Add(1) })
	for i := range seen {
		if seen[i].Load() != 1 {
			t.Errorf("%d called %d times", i, seen[i].Load())
		}
	}
	forEach(0, 3, func(int) { t.Error("called for nothing") })
}
