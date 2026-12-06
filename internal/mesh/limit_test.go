package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// admitAll lets every load of a cache start.
func admitAll() error { return nil }

// slowPeers serves fake with every read of the peers taking a while, so that other questions arrive while it is
// under way.
func slowPeers(fake *devauth.NetBird) http.Handler {
	inner := fake.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/peers" {
			time.Sleep(200 * time.Millisecond)
		}
		inner.ServeHTTP(w, r)
	})
}

// spendOf has who spend all but left of their requests of the minute.
func spendOf(h *harness, who accessapi.Person, left int) {
	for range PersonPerMinute - left {
		h.gate.api.people.allow(who.Email, 1)
	}
}

// askTogether has first ask about target, and second while first's read of the peers is under way.
func askTogether(h *harness, first, second accessapi.Person, t Target) (firstErr, secondErr error) {
	done := make(chan error, 1)
	go func() { done <- h.gate.Check(context.Background(), first, t) }()
	time.Sleep(50 * time.Millisecond)
	secondErr = h.gate.Check(context.Background(), second, t)
	return <-done, secondErr
}

// TestOnePersonsLimitIsNobodyElses: the read of the peers and users is shared, and a person over their limit is
// refused before it starts, never half-way through it: whoever waits on it is not handed their limit. Bob, with
// one request left, cannot start it (it costs two), and Ada, asking meanwhile, is answered.
func TestOnePersonsLimitIsNobodyElses(t *testing.T) {
	fake := world()
	h := newHarnessWith(t, fake, slowPeers(fake))
	spendOf(h, bob(), 1)
	errBob, errAda := askTogether(h, bob(), ada(), target(webIP))
	if !errors.Is(errBob, errPersonOverBudget) {
		t.Errorf("bob, past his limit: %v", errBob)
	}
	if errAda != nil {
		t.Errorf("ada, within hers, was refused for bob's: %v", errAda)
	}
	if calls := fake.Calls(); calls["peers"] != 1 || calls["users"] != 1 {
		t.Errorf("one read, ada's: %v", calls)
	}
}

// TestWhoWaitsOnAReadIsNotChargedForIt: only the person whose question starts the shared read pays for it. Bob, with
// one request left, waits on Ada's read and spends his one request on his own device's reach (his laptop reaches
// nothing: a "no", not his limit). Later, with none left, he waits on Ada's next read again: his own question of the
// reach is his limit, and Ada is still answered.
func TestWhoWaitsOnAReadIsNotChargedForIt(t *testing.T) {
	fake := world()
	h := newHarnessWith(t, fake, slowPeers(fake))
	spendOf(h, bob(), 1)
	errAda, errBob := askTogether(h, ada(), bob(), target(webIP))
	if errAda != nil || reasonOf(errBob) != ReasonNotReachable {
		t.Errorf("ada: %v; bob: %v, want %s", errAda, errBob, ReasonNotReachable)
	}
	h.clock.advance(CheckReuse)
	for h.gate.api.people.allow(bob().Email, 1) {
		// Bob spends what refilled meanwhile.
	}
	errAda, errBob = askTogether(h, ada(), bob(), target(webIP))
	if errAda != nil || !errors.Is(errBob, errPersonOverBudget) {
		t.Errorf("ada: %v; bob, past his limit: %v", errAda, errBob)
	}
}

// TestAReadTakesBothItsRequestsOrNone: the peers and the users are read with two requests taken from the budget
// together, so a budget with one left above the reserve sends neither (never the peers alone, for nothing).
func TestAReadTakesBothItsRequestsOrNone(t *testing.T) {
	h := newHarness(t, harnessOptions{rate: 8}) // 4 kept for rechecks; a check costs 3, leaving 1 above the reserve
	if err := h.gate.Check(context.Background(), ada(), target(webIP)); err != nil {
		t.Fatal(err)
	}
	h.clock.advance(CheckReuse)
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
		t.Errorf("over budget: %q", got)
	}
	if calls := h.fake.Calls(); calls["peers"] != 1 || calls["users"] != 1 {
		t.Errorf("the second read sent a request: %v", calls)
	}
}

// TestAListLeavesOutWhatTheDevicesAskedDoNotReach: user mode, a person with more devices than are asked, whose
// devices asked reach web but not db: the list keeps web and leaves db out (it grants nothing; a ticket for db is
// still unavailable, never a "no").
func TestAListLeavesOutWhatTheDevicesAskedDoNotReach(t *testing.T) {
	fake := world()
	mal := withManyPeers(fake, MaxDevicesAsked+1)
	for i := range MaxDevicesAsked {
		fake.Reach[fmt.Sprintf("peer-mal-%d", i)] = []string{webID}
	}
	h := newHarnessWith(t, fake, fake.Handler(), harnessOptions{userMode: true})
	kept, err := h.gate.Filter(context.Background(), mal, []Target{target(webIP), target(dbIP)})
	if err != nil || len(kept) != 1 || kept[0].Host != webIP {
		t.Errorf("kept %v, %v; want web only", kept, err)
	}
	if err := h.gate.Check(context.Background(), mal, target(dbIP)); !errors.Is(err, errDevicesUnasked) {
		t.Errorf("a ticket for db: %v", err)
	}
}

// reversedPeers serves fake, with the peers listed in the reverse order while reversed is true.
func reversedPeers(fake *devauth.NetBird, reversed *atomic.Bool) http.Handler {
	inner := fake.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/peers" || !reversed.Load() {
			inner.ServeHTTP(w, r)
			return
		}
		answer := httptest.NewRecorder()
		inner.ServeHTTP(answer, r)
		var peers []json.RawMessage
		if err := json.Unmarshal(answer.Body.Bytes(), &peers); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		slices.Reverse(peers)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(peers)
	})
}

// TestTheDevicesAskedDoNotDependOnNetBirdsOrder: user mode, which MaxDevicesAsked of a person's devices are asked
// is decided by the relay, whatever order NetBird lists them in: the one at the client address first, then by ID.
func TestTheDevicesAskedDoNotDependOnNetBirdsOrder(t *testing.T) {
	fake := world()
	mal := withManyPeers(fake, MaxDevicesAsked+1) // only the last, peer-mal-8 at 100.64.1.9, reaches web
	var reversed atomic.Bool
	h := newHarnessWith(t, fake, reversedPeers(fake, &reversed), harnessOptions{userMode: true})
	atLast := mal
	atLast.ClientAddress = "100.64.1.9"
	for _, order := range []bool{false, true} {
		reversed.Store(order)
		h.clock.advance(CheckReuse)
		if err := h.gate.Check(context.Background(), mal, target(webIP)); !errors.Is(err, errDevicesUnasked) {
			t.Errorf("reversed %v: %v, want the devices past the first eight unasked", order, err)
		}
		if err := h.gate.Check(context.Background(), atLast, target(webIP)); err != nil {
			t.Errorf("reversed %v: from the device that reaches web: %v", order, err)
		}
	}
}

// TestARecheckSaysMoreThanOnePersonsReason: of a round's reasons, one person's own (ErrPersonal) gives way to any
// other, which says more about the mesh.
func TestARecheckSaysMoreThanOnePersonsReason(t *testing.T) {
	cases := []struct {
		err, first error
		want       bool
	}{
		{errDevicesUnasked, nil, true},
		{errSameAddress, errDevicesUnasked, true},
		{errDevicesUnasked, errSameAddress, false},
		{errSameEmail, errSameAddress, false},
		{errPersonOverBudget, errDevicesUnasked, false},
	}
	for _, c := range cases {
		if got := outranks(c.err, c.first); got != c.want {
			t.Errorf("outranks(%v, %v) = %v", c.err, c.first, got)
		}
	}
	if !errors.Is(errDevicesUnasked, ErrUnavailable) || !errors.Is(errPersonOverBudget, ErrPersonal) || errors.Is(errSameAddress, ErrPersonal) {
		t.Error("a person's reason is unavailable and personal; the mesh's is not personal")
	}
	if !strings.HasPrefix(errTooManyPeers.Error(), ErrUnavailable.Error()+": ") {
		t.Errorf("%q", errTooManyPeers)
	}
}

// TestARefusalOfTheRelaysBudgetCostsThePersonNothing: when the relay's own budget refuses the read a person's question
// would start, nothing is sent to NetBird, and the person keeps every request of their own minute.
func TestARefusalOfTheRelaysBudgetCostsThePersonNothing(t *testing.T) {
	h := newHarness(t, harnessOptions{rate: 6}) // 3 kept for rechecks
	if !h.gate.api.budget.take(3, 0) {
		t.Fatal("the budget was not full")
	}
	if got := reasonOf(h.gate.Check(context.Background(), ada(), target(webIP))); got != "unavailable" {
		t.Fatalf("over the relay's budget: %q, want unavailable", got)
	}
	if calls := h.fake.Calls(); calls["peers"]+calls["users"]+calls["accessible-peers"] != 0 {
		t.Errorf("requests were sent: %v", calls)
	}
	left := 0
	for h.gate.api.people.allow(ada().Email, 1) {
		left++
	}
	if left != PersonPerMinute {
		t.Errorf("ada has %d of her %d requests left", left, PersonPerMinute)
	}
}
