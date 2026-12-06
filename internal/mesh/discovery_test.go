package mesh

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const targetGroup = "ch8i4ug6lnn4g9hqv7t0"

// discoveryWorld is world with a target group: web (shown as www), db, Bob's laptop (no server) and a peer with no
// address of its own.
func discoveryWorld() *devauth.NetBird {
	fake := world()
	for i, peer := range fake.Peers {
		switch peer.ID {
		case webID:
			fake.Peers[i].Groups, fake.Peers[i].DNSLabel = []string{serverGroup, targetGroup}, "www.netbird.cloud"
		case dbID:
			fake.Peers[i].Groups = []string{"other", serverGroup, targetGroup}
		case "peer-bob":
			fake.Peers[i].Groups = []string{"laptops", targetGroup}
		}
	}
	fake.Peers = append(fake.Peers, devauth.NetBirdPeer{ID: "peer-noip", Groups: []string{targetGroup}})
	return fake
}

func newDiscovery(t *testing.T, ttl time.Duration) (*harness, *NetBirdDiscovery) {
	t.Helper()
	fake := discoveryWorld()
	h := newHarnessWith(t, fake, fake.Handler(), harnessOptions{ttl: ttl})
	d, err := h.gate.Discover([]string{targetGroup})
	if err != nil {
		t.Fatal(err)
	}
	return h, d
}

func ids(ts []Target) string {
	var all []string
	for _, t := range ts {
		all = append(all, t.ID+"="+t.Name+"@"+t.Host)
	}
	return strings.Join(all, ",")
}

func TestNetBirdDiscoveryListsTheTargetGroupsPeers(t *testing.T) {
	_, d := newDiscovery(t, 30*time.Second)
	ts, err := d.Targets(context.Background(), ada())
	if err != nil {
		t.Fatal(err)
	}
	// By name: dns_label's first label (www), else NetBird's; at the peer's NetBird IP; never an addr: ID.
	if got, want := ids(ts), "nb:peer-bob=peer-peer-bob@"+laptopIP+",nb:"+dbID+"=peer-"+dbID+"@"+dbIP+",nb:"+webID+"=www@"+webIP; got != want {
		t.Errorf("listed %s\nwant   %s", got, want)
	}
	if d.Name() != NetBirdName {
		t.Errorf("name %q", d.Name())
	}
}

func TestNetBirdDiscoveryStillGoesThroughTheGate(t *testing.T) {
	h, d := newDiscovery(t, 30*time.Second)
	ctx := context.Background()
	ts, err := d.Targets(ctx, ada())
	if err != nil {
		t.Fatal(err)
	}
	kept, err := h.gate.Filter(ctx, ada(), ts)
	if err != nil || ids(kept) != "nb:"+dbID+"=peer-"+dbID+"@"+dbIP+",nb:"+webID+"=www@"+webIP {
		t.Errorf("the gate kept %s, %v; Bob's laptop is no server", ids(kept), err)
	}
	bob, ok, err := d.Lookup(ctx, ada(), "nb:peer-bob")
	if !ok || err != nil {
		t.Fatalf("lookup: %v %v", ok, err)
	}
	if err := h.gate.Check(ctx, ada(), bob); !isRefusal(err, ReasonNotAServer) {
		t.Errorf("a ticket to a discovered peer in no server group: %v", err)
	}
	h.fake.Revoke(adaPeer, webID, true)
	h.clock.advance(CheckReuse)
	web, ok, err := d.Lookup(ctx, ada(), "nb:"+webID)
	if !ok || err != nil {
		t.Fatalf("lookup: %v %v", ok, err)
	}
	if err := h.gate.Check(ctx, ada(), web); !isRefusal(err, ReasonNotReachable) {
		t.Errorf("a discovered server NetBird no longer lets the device reach: %v", err)
	}
}

func isRefusal(err error, reason string) bool {
	var no *accessapi.Refused
	return errors.As(err, &no) && no.Reason == reason
}

// TestNetBirdDiscoveryAPeerTakenOutOfTheGroup: the ticket finds it in a list at most CheckReuse old, and that list,
// the latest one read, is the host list's too.
func TestNetBirdDiscoveryAPeerTakenOutOfTheGroup(t *testing.T) {
	h, d := newDiscovery(t, 120*time.Second)
	ctx := context.Background()
	if _, err := d.Targets(ctx, ada()); err != nil {
		t.Fatal(err)
	}
	h.fake.SetGroups(dbID, serverGroup)
	if _, ok, _ := d.Lookup(ctx, ada(), "nb:"+dbID); !ok {
		t.Error("within CheckReuse of the list read, the ticket's list is that one")
	}
	h.clock.advance(CheckReuse)
	if _, ok, err := d.Lookup(ctx, ada(), "nb:"+dbID); ok || err != nil {
		t.Errorf("a peer taken out of the target group: %v %v", ok, err)
	}
	ts, err := d.Targets(ctx, ada())
	if err != nil || strings.Contains(ids(ts), dbID) {
		t.Errorf("the host list, within MESH_CACHE_TTL, still from the older list: %s %v", ids(ts), err)
	}
	// One read for the ticket and its gate check: Lookup and Check share it.
	before := h.fake.Calls()["peers"]
	h.clock.advance(CheckReuse)
	web, _, _ := d.Lookup(ctx, ada(), "nb:"+webID)
	if err := h.gate.Check(ctx, ada(), web); err != nil {
		t.Fatal(err)
	}
	if calls := h.fake.Calls()["peers"] - before; calls != 1 {
		t.Errorf("a ticket read the peers %d times", calls)
	}
}

func TestNetBirdDiscoveryRefusesTheListWhenNetBirdCannotBeAsked(t *testing.T) {
	h, d := newDiscovery(t, 30*time.Second)
	ctx := context.Background()
	if _, err := d.Targets(ctx, ada()); err != nil {
		t.Fatal(err)
	}
	h.fake.SetStatus(http.StatusServiceUnavailable)
	// Within MESH_CACHE_TTL the list read is still the answer.
	if ts, err := d.Targets(ctx, ada()); err != nil || len(ts) != 3 {
		t.Errorf("within the TTL: %s %v", ids(ts), err)
	}
	h.clock.advance(30 * time.Second)
	for i := 0; i < 2; i++ {
		ts, err := d.Targets(ctx, ada())
		if ts != nil || !errors.Is(err, ErrUnavailable) {
			t.Errorf("past the TTL, a refresh that failed: %v %v", ts, err)
		}
		if _, ok, err := d.Lookup(ctx, ada(), "nb:"+webID); ok || !errors.Is(err, ErrUnavailable) {
			t.Errorf("a ticket while NetBird cannot be asked: %v %v", ok, err)
		}
	}
	h.fake.SetStatus(0)
	if ts, err := d.Targets(ctx, ada()); err != nil || len(ts) != 3 {
		t.Errorf("NetBird back: %s %v", ids(ts), err)
	}
}

func TestNetBirdDiscoveryAsksNothingForAnotherID(t *testing.T) {
	h, d := newDiscovery(t, 0)
	for _, id := range []string{"addr:100.64.0.10", "ts:" + webID, webID, ""} {
		if _, ok, err := d.Lookup(context.Background(), ada(), id); ok || err != nil {
			t.Errorf("%q: %v %v", id, ok, err)
		}
	}
	if calls := h.fake.Calls()["peers"]; calls != 0 {
		t.Errorf("asked NetBird %d times", calls)
	}
}

func TestDiscoverNeedsGroupIDs(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for _, groups := range [][]string{nil, {}, {"Prod servers"}, {targetGroup, ""}} {
		if _, err := h.gate.Discover(groups); err == nil {
			t.Errorf("%q: no error", groups)
		}
	}
	ts := newTSHarness(t, time.Second)
	for _, tags := range [][]string{nil, {"prod"}, {"tag:"}, {"tag:*"}, {"tag:ok", "group:x"}} {
		if _, err := ts.gate.Discover(tags, time.Second); err == nil {
			t.Errorf("%q: no error", tags)
		}
	}
}

func TestShownName(t *testing.T) {
	for _, c := range []struct {
		candidates []string
		want       string
	}{
		{[]string{"web.netbird.cloud", "x"}, "web"},
		{[]string{"Web-1.tail0000.ts.net.", "x"}, "web-1"},
		{[]string{"", "db"}, "db"},
		{[]string{"Ada's laptop", "-bad", "bad-", "a b"}, "fallback"},
		{[]string{strings.Repeat("a", 64)}, "fallback"},
		{[]string{"évil"}, "fallback"},
	} {
		if got := shownName("fallback", c.candidates...); got != c.want {
			t.Errorf("%q = %q, want %q", c.candidates, got, c.want)
		}
	}
}

func newTSDiscovery(t *testing.T, ttl time.Duration, tags ...string) (*tsHarness, *TailscaleDiscovery) {
	t.Helper()
	h := newTSHarness(t, time.Second)
	d, err := h.gate.Discover(tags, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return h, d
}

func TestTailscaleDiscoveryListsTheTaggedNodes(t *testing.T) {
	h, d := newTSDiscovery(t, 30*time.Second, "tag:web", "tag:db", "tag:log")
	// A node shared in from another tailnet is never listed, whatever its tags.
	h.fake.SetTags("n-shared", "tag:web")
	ts, err := d.Targets(context.Background(), tsAdaAt())
	if err != nil {
		t.Fatal(err)
	}
	want := "ts:n-db=n-db@" + tsDB + ",ts:n-log=n-log@" + tsLog + ",ts:n-old-server=n-old-server@" + tsOldServer + ",ts:n-web=n-web@" + tsWeb
	if got := ids(ts); got != want {
		t.Errorf("listed %s\nwant   %s", got, want)
	}
	if d.Name() != TailscaleName {
		t.Errorf("name %q", d.Name())
	}
}

func TestTailscaleDiscoveryStillGoesThroughTheGate(t *testing.T) {
	h, d := newTSDiscovery(t, 30*time.Second, "tag:web", "tag:db", "tag:log")
	ctx := context.Background()
	ts, err := d.Targets(ctx, tsAdaAt())
	if err != nil {
		t.Fatal(err)
	}
	kept, err := h.gate.Filter(ctx, tsAdaAt(), ts)
	if err != nil || ids(kept) != "ts:n-db=n-db@"+tsDB+",ts:n-web=n-web@"+tsWeb {
		t.Errorf("the gate kept %s, %v: log is granted to nobody, the old server's key has expired", ids(kept), err)
	}
	log, ok, err := d.Lookup(ctx, tsAdaAt(), "ts:n-log")
	if !ok || err != nil {
		t.Fatalf("lookup: %v %v", ok, err)
	}
	if err := h.gate.Check(ctx, tsAdaAt(), log); !isRefusal(err, ReasonNotReachable) {
		t.Errorf("a ticket to a discovered server no grant names: %v", err)
	}
}

func TestTailscaleDiscoveryATagTakenAway(t *testing.T) {
	h, d := newTSDiscovery(t, 120*time.Second, "tag:db")
	ctx := context.Background()
	if ts, err := d.Targets(ctx, tsAdaAt()); err != nil || !strings.Contains(ids(ts), "ts:n-db=") {
		t.Fatalf("listed %s %v", ids(ts), err)
	}
	h.fake.SetTags("n-db")
	h.clock.advance(CheckReuse)
	if _, ok, err := d.Lookup(ctx, tsAdaAt(), "ts:n-db"); ok || err != nil {
		t.Errorf("a node whose tag was taken away: %v %v", ok, err)
	}
	if ts, err := d.Targets(ctx, tsAdaAt()); err != nil || strings.Contains(ids(ts), "ts:n-db=") {
		t.Errorf("the host list after the ticket's newer read: %s %v", ids(ts), err)
	}
}

func TestTailscaleDiscoveryRefusesTheListWhenTailscaledHasNoMap(t *testing.T) {
	for _, stale := range []bool{false, true} {
		h, d := newTSDiscovery(t, 30*time.Second, "tag:db")
		ctx := context.Background()
		if _, err := d.Targets(ctx, tsAdaAt()); err != nil {
			t.Fatal(err)
		}
		h.fake.SetStaleMap(stale)
		h.fake.SetBackendState("NeedsLogin")
		h.clock.advance(30 * time.Second)
		if ts, err := d.Targets(ctx, tsAdaAt()); ts != nil || !errors.Is(err, ErrUnavailable) {
			t.Errorf("stale %v: the list from a tailscaled that is not running: %s %v", stale, ids(ts), err)
		}
		if _, ok, err := d.Lookup(ctx, tsAdaAt(), "ts:n-db"); ok || !errors.Is(err, ErrUnavailable) {
			t.Errorf("stale %v: a ticket: %v %v", stale, ok, err)
		}
	}
	// The socket not there at all.
	gate, err := NewTailscale(TailscaleOptions{Socket: shortDir(t) + "/none.sock", Capability: tsCapability})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := gate.Discover([]string{"tag:db"}, time.Second)
	if ts, err := d.Targets(context.Background(), tsAdaAt()); ts != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("no socket: %v %v", ts, err)
	}
}

func TestTailscaleDiscoveryCachesTheListForTheTTL(t *testing.T) {
	h, d := newTSDiscovery(t, 30*time.Second, "tag:db")
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := d.Targets(ctx, tsAdaAt()); err != nil {
			t.Fatal(err)
		}
	}
	if calls := h.fake.StatusCalls(); calls != 1 {
		t.Errorf("three lists read the status %d times", calls)
	}
	h.clock.advance(CheckReuse)
	if _, _, err := d.Lookup(ctx, tsAdaAt(), "ts:n-db"); err != nil {
		t.Fatal(err)
	}
	if calls := h.fake.StatusCalls(); calls != 2 {
		t.Errorf("a ticket past CheckReuse did not read the status again: %d", calls)
	}
	if _, ok, err := d.Lookup(ctx, tsAdaAt(), "nb:n-db"); ok || err != nil || h.fake.StatusCalls() != 2 {
		t.Errorf("another mesh's ID: %v %v", ok, err)
	}
}

// TestTailscaleDiscoveryNeverListsANodeOfAnotherTailnet: a node shared in from another tailnet (AltSharerUserID in
// tailscaled's status, as ipnlocal sets it from Node.Sharer) or one that is another tailnet's user's (ShareeNode) is
// never listed or found, whatever its tags.
func TestTailscaleDiscoveryNeverListsANodeOfAnotherTailnet(t *testing.T) {
	h, d := newTSDiscovery(t, 30*time.Second, "tag:web")
	h.fake.Nodes = append(h.fake.Nodes, devauth.TailscaleNode{ID: 30, StableID: "n-sharee-web", Addresses: []string{"100.70.0.40"}, UserID: 31, Tags: []string{"tag:web"}, ShareeNode: true})
	h.fake.SetTags("n-shared", "tag:web")
	ctx := context.Background()
	ts, err := d.Targets(ctx, tsAdaAt())
	if err != nil || ids(ts) != "ts:n-web=n-web@"+tsWeb {
		t.Errorf("listed %s %v", ids(ts), err)
	}
	for _, id := range []string{"ts:n-shared", "ts:n-sharee-web"} {
		if found, ok, err := d.Lookup(ctx, tsAdaAt(), id); ok || err != nil {
			t.Errorf("%s: found %+v %v", id, found, err)
		}
	}
}

// TestTailscaleDiscoveryReadsAltSharerUserID: tailscaled's own shape for a shared-in node, AltSharerUserID alone,
// with no ShareeNode, keeps it out.
func TestTailscaleDiscoveryReadsAltSharerUserID(t *testing.T) {
	status := `{"BackendState":"Running","Self":{"TailscaleIPs":["100.100.100.100"]},"Peer":{
		"nodekey:1":{"ID":"n-web","HostName":"web","DNSName":"web.tail0000.ts.net.","TailscaleIPs":["100.70.0.10"],"Tags":["tag:web"]},
		"nodekey:2":{"ID":"n-in","HostName":"in","DNSName":"in.other.ts.net.","TailscaleIPs":["100.70.0.41"],"Tags":["tag:web"],"AltSharerUserID":4242}}}`
	socket := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(status))
	}))
	gate, err := NewTailscale(TailscaleOptions{Socket: socket, Capability: tsCapability})
	if err != nil {
		t.Fatal(err)
	}
	d, err := gate.Discover([]string{"tag:web"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if ts, err := d.Targets(context.Background(), tsAdaAt()); err != nil || ids(ts) != "ts:n-web=web@100.70.0.10" {
		t.Errorf("listed %s %v", ids(ts), err)
	}
}

// TestDiscoveryWarnsOncePerChangeAboutGroupsThatMatchNothing: a target group no peer is in, or a tag no node
// carries, is said once each time that set changes, never once per request.
func TestDiscoveryWarnsOncePerChangeAboutGroupsThatMatchNothing(t *testing.T) {
	const missing = "ch8i4ug6lnn4g9hqv7zz"
	fake := discoveryWorld()
	h := newHarnessWith(t, fake, fake.Handler(), harnessOptions{ttl: time.Second})
	d, err := h.gate.Discover([]string{targetGroup, missing})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		h.clock.advance(time.Second)
		if _, err := d.Targets(ctx, ada()); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Count(h.logs.String(), `"unmatched":"`+missing+`"`); got != 1 {
		t.Errorf("%d warnings for one unmatched group\n%s", got, h.logs)
	}
	for _, id := range []string{webID, dbID, "peer-bob", "peer-noip"} {
		fake.SetGroups(id, serverGroup)
	}
	h.clock.advance(time.Second)
	if _, err := d.Targets(ctx, ada()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.logs.String(), `"msg":"mesh discovery target unmatched","provider":"netbird","unmatched":"`+targetGroup+","+missing+`"`) {
		t.Errorf("no warning once both match nothing\n%s", h.logs)
	}

	ts, td := newTSDiscovery(t, time.Second, "tag:db", "tag:nobody")
	for i := 0; i < 3; i++ {
		ts.clock.advance(time.Second)
		if _, err := td.Targets(ctx, tsAdaAt()); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Count(ts.logs.String(), `"msg":"mesh discovery target unmatched","provider":"tailscale","unmatched":"tag:nobody"`); got != 1 {
		t.Errorf("%d warnings for one unmatched tag\n%s", got, ts.logs)
	}
}
