package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

const (
	tsCapability = "example.test/cap/shellsetu"
	tsAda        = "100.70.0.2"
	tsAdaV6      = "fd7a:115c:a1e0::2"
	tsBob        = "100.70.0.3"
	tsWeb        = "100.70.0.10"
	tsWebV6      = "fd7a:115c:a1e0::10"
	tsDB         = "100.70.0.11"
	tsLog        = "100.70.0.12"
	tsOld        = "100.70.0.13"
	tsOldServer  = "100.70.0.14"
)

// tailnet is a fake tailscaled: Ada's laptop is granted web by its address and db by its tag; log is a server no
// grant names; Bob's laptop is granted nothing.
func tailnet() *devauth.Tailscale {
	return &devauth.Tailscale{
		Capability: tsCapability,
		Nodes: []devauth.TailscaleNode{
			{ID: 1, StableID: "n-ada", Addresses: []string{tsAda, tsAdaV6}, UserID: 10, Login: "Ada@Example.test", Targets: [][]string{{tsWeb}, {"tag:db"}}},
			{ID: 2, StableID: "n-bob", Addresses: []string{tsBob}, UserID: 11, Login: "bob@example.test", Targets: [][]string{}},
			{ID: 3, StableID: "n-web", Addresses: []string{tsWeb, tsWebV6}, UserID: 99, Tags: []string{"tag:web"}},
			{ID: 4, StableID: "n-db", Addresses: []string{tsDB}, UserID: 99, Tags: []string{"tag:db"}},
			{ID: 5, StableID: "n-log", Addresses: []string{tsLog}, UserID: 99, Tags: []string{"tag:log"}},
			{ID: 6, StableID: "n-ada-old", Addresses: []string{tsOld}, UserID: 10, Login: adaEmail, Expired: true, Targets: [][]string{{tsWeb}}},
			{ID: 7, StableID: "n-old-server", Addresses: []string{tsOldServer}, UserID: 99, Tags: []string{"tag:db"}, KeyExpiry: time.Unix(1_700_000_000, 0)},
			{ID: 8, StableID: "n-ci", Addresses: []string{"100.70.0.20"}, UserID: 99, Tags: []string{"tag:ci"}, Targets: [][]string{{tsWeb}}},
			{ID: 9, StableID: "n-shared", Addresses: []string{"100.70.0.21"}, UserID: 12, Login: adaEmail, Sharer: 13, Targets: [][]string{{tsWeb}}},
			{ID: 10, StableID: "n-ada-later", Addresses: []string{"100.70.0.22"}, UserID: 10, Login: adaEmail, KeyExpiry: time.Unix(1_900_000_000, 0), Targets: [][]string{{tsWeb}}},
		},
	}
}

type tsHarness struct {
	fake   *devauth.Tailscale
	gate   *Tailscale
	socket string
	clock  *fakeClock
	logs   *syncBuffer
}

// shortDir is a directory for a socket: a unix socket's path must be short (108 bytes on Linux), which t.TempDir's
// may not be.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serveUnix serves handler on a unix socket, through httptest.
func serveUnix(t *testing.T, handler http.Handler) string {
	t.Helper()
	socket := filepath.Join(shortDir(t), "tailscaled.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return socket
}

func newTSHarness(t *testing.T, timeout time.Duration) *tsHarness {
	t.Helper()
	h := &tsHarness{fake: tailnet(), clock: &fakeClock{now: time.Unix(1_800_000_000, 0)}, logs: &syncBuffer{}}
	h.socket = serveUnix(t, h.fake.Handler())
	gate, err := NewTailscale(TailscaleOptions{
		Socket: h.socket, Capability: tsCapability, RequestTimeout: timeout, Now: h.clock.Now, Logger: slog.New(slog.NewJSONHandler(h.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gate = gate
	return h
}

func tsPerson(identity, address string) accessapi.Person {
	return accessapi.Person{Email: identity + "@" + address, Identity: identity, ClientAddress: address}
}

func tsAdaAt() accessapi.Person { return tsPerson(adaEmail, tsAda) }

func TestTailscaleAllowsWhatTheGrantNames(t *testing.T) {
	h := newTSHarness(t, 0)
	for name, c := range map[string]struct {
		who  accessapi.Person
		host string
	}{
		"by address":                         {tsAdaAt(), tsWeb},
		"by tag":                             {tsAdaAt(), tsDB},
		"the server's other address":         {tsAdaAt(), tsWebV6},
		"a mapped address":                   {tsAdaAt(), "::ffff:" + tsWeb},
		"from the device's IPv6 address":     {tsPerson(adaEmail, tsAdaV6), tsWeb},
		"from a mapped client address":       {tsPerson(adaEmail, "::ffff:"+tsAda), tsWeb},
		"a node whose key expires later":     {tsPerson(adaEmail, "100.70.0.22"), tsWeb},
		"login name in another letter case":  {tsPerson("ADA@example.TEST", tsAda), tsWeb},
		"the identity as the profile has it": {tsPerson("Ada@Example.test", tsAda), tsDB},
	} {
		if err := h.gate.Check(context.Background(), c.who, target(c.host)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTailscaleRefusals(t *testing.T) {
	h := newTSHarness(t, 0)
	cases := []struct {
		name   string
		who    accessapi.Person
		host   string
		reason string
	}{
		{"no node at the client address", tsPerson(adaEmail, "100.70.0.99"), tsWeb, ReasonDeviceUnknown},
		{"no client address", tsPerson(adaEmail, ""), tsWeb, ReasonDeviceUnknown},
		{"a client address with a zone", tsPerson(adaEmail, "fe80::1%eth0"), tsWeb, ReasonDeviceUnknown},
		{"a node whose key expired", tsPerson(adaEmail, tsOld), tsWeb, ReasonDeviceUnknown},
		{"someone else's laptop", tsPerson(adaEmail, tsBob), tsWeb, ReasonIdentityMismatch},
		{"a tagged node", tsPerson("tagged-devices", "100.70.0.20"), tsWeb, ReasonIdentityMismatch},
		{"a tagged node, any identity", tsPerson(adaEmail, "100.70.0.20"), tsWeb, ReasonIdentityMismatch},
		{"a node shared in from another tailnet", tsPerson(adaEmail, "100.70.0.21"), tsWeb, ReasonIdentityMismatch},
		{"no verified identity", tsPerson("", tsAda), tsWeb, ReasonIdentityMismatch},
		{"a server no grant names", tsAdaAt(), tsLog, ReasonNotReachable},
		{"a server whose key expired, its tag granted", tsAdaAt(), tsOldServer, ReasonNotReachable},
		{"a person granted nothing", tsPerson("bob@example.test", tsBob), tsWeb, ReasonNotReachable},
		{"a host that is no node", tsAdaAt(), "192.0.2.1", ReasonNotAServer},
		{"a DNS name, even a node's", tsAdaAt(), "n-web.tail0000.ts.net", ReasonNotAServer},
		{"an address with a zone", tsAdaAt(), "fe80::1%eth0", ReasonNotAServer},
	}
	for _, c := range cases {
		if got := reasonOf(h.gate.Check(context.Background(), c.who, target(c.host))); got != c.reason {
			t.Errorf("%s: %q, want %q", c.name, got, c.reason)
		}
	}
}

func TestTailscaleIdentityTricksDoNotMatch(t *testing.T) {
	h := newTSHarness(t, 0)
	for _, identity := range []string{
		"ada@example.test ", " ada@example.test", "ada+x@example.test", "ada@example.test.", "ada@exampIe.test",
		"ada@example.tesK", "ada", "Ada@Example.test\x00",
	} {
		if got := reasonOf(h.gate.Check(context.Background(), tsPerson(identity, tsAda), target(tsWeb))); got != ReasonIdentityMismatch {
			t.Errorf("%q: %q", identity, got)
		}
	}
}

// TestTailscaleTheProfileMustBeTheNodesOwner: an answer whose profile is not the node's owner decides nothing.
func TestTailscaleTheProfileMustBeTheNodesOwner(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.SetBody(`{"Node":{"ID":1,"User":10,"Addresses":["` + tsAda + `/32"]},"UserProfile":{"ID":11,"LoginName":"ada@example.test"},"CapMap":{}}`)
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != "unavailable" {
		t.Errorf("%q", got)
	}
}

// TestTailscaleARoutedAddressIsNoDevice: a node answering for an address it does not have as its own (a subnet
// router's route) is not the device, nor the server.
func TestTailscaleARoutedAddressIsNoDevice(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.SetBody(`{"Node":{"ID":1,"User":10,"Addresses":["100.70.0.99/32","10.0.0.0/8"]},"UserProfile":{"ID":10,"LoginName":"ada@example.test"},"CapMap":{"` + tsCapability + `":[{"targets":["10.1.2.3"]}]}}`)
	if got := reasonOf(h.gate.Check(context.Background(), tsPerson(adaEmail, "10.1.2.4"), target(tsWeb))); got != ReasonDeviceUnknown {
		t.Errorf("device: %q", got)
	}
}

func TestTailscaleMalformedCapabilityRefusesWithoutAnswer(t *testing.T) {
	for name, raw := range map[string]string{
		"a list":                   `["100.70.0.10"]`,
		"a string":                 `"100.70.0.10"`,
		"no targets":               `{}`,
		"null targets":             `{"targets":null}`,
		"targets not strings":      `{"targets":[1]}`,
		"an unknown field":         `{"targets":["100.70.0.10"],"ports":[22]}`,
		"a network":                `{"targets":["100.70.0.0/24"]}`,
		"a DNS name":               `{"targets":["web.example.test"]}`,
		"a wildcard":               `{"targets":["*"]}`,
		"a group":                  `{"targets":["group:ops"]}`,
		"an empty tag":             `{"targets":["tag:"]}`,
		"an address with a zone":   `{"targets":["fe80::1%eth0"]}`,
		"another letter case":      `{"Targets":["tag:db"]}`,
		"a second key in capitals": `{"targets":[],"TARGETS":["tag:db"]}`,
		"a duplicate key":          `{"targets":[],"targets":["tag:db"]}`,
		"a nested list":            `{"targets":[["tag:db"]]}`,
		"an object in the list":    `{"targets":[{"tag":"db"}]}`,
	} {
		h := newTSHarness(t, 0)
		h.fake.Nodes[0].Raw = []json.RawMessage{json.RawMessage(`{"targets":["` + tsWeb + `"]}`), json.RawMessage(raw)}
		err := h.gate.Check(context.Background(), tsAdaAt(), target(tsDB))
		if got := reasonOf(err); got != "unavailable" {
			t.Errorf("%s: check %q", name, got)
		} else if !strings.Contains(err.Error(), "n-ada.tail0000.ts.net. (n-ada)") || !strings.Contains(err.Error(), tsCapability) {
			t.Errorf("%s: the error names neither the node nor the capability: %v", name, err)
		}
		if kept, err := h.gate.Filter(context.Background(), tsAdaAt(), []Target{target(tsWeb)}); reasonOf(err) != "unavailable" || kept != nil {
			t.Errorf("%s: list %v %v", name, kept, err)
		}
	}
}

func TestTailscaleCapabilityValuesThatAreExactlyRight(t *testing.T) {
	for name, raw := range map[string]string{
		"spaces":          ` { "targets" : [ "tag:db" ] } `,
		"an empty list":   `{"targets":[]}`,
		"escaped letters": `{"t\u0061rgets":["tag:db"]}`,
	} {
		h := newTSHarness(t, 0)
		h.fake.Nodes[0].Raw = []json.RawMessage{json.RawMessage(raw)}
		err := h.gate.Check(context.Background(), tsAdaAt(), target(tsDB))
		if want := map[bool]string{true: ReasonNotReachable, false: ""}[name == "an empty list"]; reasonOf(err) != want {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
}

func TestTailscaleAnEmptyOrMissingGrantReachesNothing(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.Nodes[0].Targets = nil
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != ReasonNotReachable {
		t.Errorf("no capability: %q", got)
	}
	h.fake.Nodes[0].Targets = [][]string{{}}
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != ReasonNotReachable {
		t.Errorf("an empty list: %q", got)
	}
}

// TestTailscaleOnlyTheConfiguredCapabilityCounts: another capability naming the server grants nothing.
func TestTailscaleOnlyTheConfiguredCapabilityCounts(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.Capability = "example.test/cap/other"
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != ReasonNotReachable {
		t.Errorf("%q", got)
	}
}

func TestTailscaleCheckDevice(t *testing.T) {
	h := newTSHarness(t, 0)
	if err := h.gate.CheckDevice(context.Background(), tsAdaAt()); err != nil {
		t.Errorf("Ada's laptop: %v", err)
	}
	if err := h.gate.CheckDevice(context.Background(), tsPerson("bob@example.test", tsBob)); err != nil {
		t.Errorf("Bob's laptop, granted nothing, is still his device: %v", err)
	}
	if got := reasonOf(h.gate.CheckDevice(context.Background(), tsPerson(adaEmail, tsBob))); got != ReasonIdentityMismatch {
		t.Errorf("someone else's laptop: %q", got)
	}
	if got := reasonOf(h.gate.Check(context.Background(), tsPerson(adaEmail, "100.70.0.99"), Target{})); got != ReasonDeviceUnknown {
		t.Errorf("no node: %q", got)
	}
}

func TestTailscaleFilter(t *testing.T) {
	h := newTSHarness(t, 0)
	listed := []Target{target(tsLog), target(tsDB), target("192.0.2.1"), target(tsWeb), target(tsOldServer), target(tsDB)}
	kept, err := h.gate.Filter(context.Background(), tsAdaAt(), listed)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, k := range kept {
		hosts = append(hosts, k.Host)
	}
	if strings.Join(hosts, ",") != strings.Join([]string{tsDB, tsWeb, tsDB}, ",") {
		t.Errorf("kept %v", hosts)
	}
	// The device once, each server once: one list, seven addresses asked about, five distinct ones.
	if calls := h.fake.Calls(); calls != 6 {
		t.Errorf("WhoIs asked %d times; want 6 (the device and five distinct hosts)", calls)
	}
	if _, err := h.gate.Filter(context.Background(), tsPerson(adaEmail, tsBob), listed); reasonOf(err) != ReasonIdentityMismatch {
		t.Errorf("someone else's laptop refuses the whole list: %v", err)
	}
	// Nothing is cached: a revocation shows in the next list.
	h.fake.Revoke(tsWeb, true)
	kept, _ = h.gate.Filter(context.Background(), tsAdaAt(), []Target{target(tsWeb)})
	if len(kept) != 0 {
		t.Errorf("after the revocation: %v", kept)
	}
}

func TestTailscaleUnavailableRefusesEverything(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusTemporaryRedirect, http.StatusBadRequest} {
		h := newTSHarness(t, 0)
		h.fake.SetStatus(status)
		assertUnavailable(t, h.gate, http.StatusText(status))
	}
	for name, body := range map[string]string{
		"not JSON": "<html>", "truncated": `{"Node":{`, "no node": `{"UserProfile":{"ID":1}}`, "no profile": `{"Node":{"ID":1}}`,
		"a list": `[]`, "a node of the wrong shape": `{"Node":{"Addresses":"x"},"UserProfile":{}}`,
	} {
		h := newTSHarness(t, 0)
		h.fake.SetBody(body)
		assertUnavailable(t, h.gate, name)
	}
}

func assertUnavailable(t *testing.T, gate *Tailscale, name string) {
	t.Helper()
	if got := reasonOf(gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != "unavailable" {
		t.Errorf("%s: check %q", name, got)
	}
	if kept, err := gate.Filter(context.Background(), tsAdaAt(), []Target{target(tsWeb)}); reasonOf(err) != "unavailable" || kept != nil {
		t.Errorf("%s: list %v %v; never an empty or partial list", name, kept, err)
	}
	if result := gate.Recheck(context.Background(), []LiveRef{{ID: "s", Person: tsAdaAt(), Target: target(tsWeb)}}); reasonOf(result.Err) != "unavailable" || len(result.Cut)+len(result.Allowed) != 0 {
		t.Errorf("%s: recheck %+v", name, result)
	}
}

func TestTailscaleTheSocketDown(t *testing.T) {
	gate, err := NewTailscale(TailscaleOptions{Socket: filepath.Join(shortDir(t), "missing.sock"), Capability: tsCapability})
	if err != nil {
		t.Fatal(err)
	}
	assertUnavailable(t, gate, "no socket")
	// A file that is no socket.
	plain := filepath.Join(shortDir(t), "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gate, _ = NewTailscale(TailscaleOptions{Socket: plain, Capability: tsCapability})
	assertUnavailable(t, gate, "not a socket")
}

func TestTailscaleATimeoutRefuses(t *testing.T) {
	h := newTSHarness(t, 100*time.Millisecond)
	h.fake.SetDelay(2 * time.Second)
	started := time.Now()
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != "unavailable" {
		t.Errorf("a timeout: %q", got)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("took %v", took)
	}
	// The caller's own deadline counts too.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if got := reasonOf(h.gate.Check(ctx, tsAdaAt(), target(tsWeb))); got != "unavailable" {
		t.Errorf("the caller's deadline: %q", got)
	}
}

// TestTailscaleRecheckDecidesEachSessionOnItsOwn: a session that is refused, one whose device cannot be asked
// about and one still allowed get each their own answer in the same round.
func TestTailscaleRecheckDecidesEachSessionOnItsOwn(t *testing.T) {
	h := newTSHarness(t, 0)
	live := []LiveRef{
		{ID: "web", Person: tsAdaAt(), Target: target(tsWeb)},
		{ID: "db", Person: tsAdaAt(), Target: target(tsDB)},
		{ID: "web-v6", Person: tsPerson(adaEmail, tsAdaV6), Target: target(tsWeb)},
		{ID: "bob", Person: tsPerson(adaEmail, tsBob), Target: target(tsWeb)},
		{ID: "gone", Person: tsPerson(adaEmail, "100.70.0.99"), Target: target(tsWeb)},
		{ID: "bad-address", Person: tsAdaAt(), Target: target("not-an-address")},
	}
	h.fake.Revoke("tag:db", true)
	result := h.gate.Recheck(context.Background(), live)
	sort.Strings(result.Allowed)
	sort.Strings(result.Cut)
	if result.Err != nil || strings.Join(result.Allowed, ",") != "web,web-v6" || strings.Join(result.Cut, ",") != "bad-address,bob,db,gone" {
		t.Errorf("result %+v", result)
	}
	if calls, statuses := h.fake.Calls(), h.fake.StatusCalls(); calls != 6 || statuses != 2 {
		t.Errorf("one round asks each address once, and the state once and again for its one 404: %d WhoIs, %d status; want 6 and 2", calls, statuses)
	}
	if result := h.gate.Recheck(context.Background(), nil); result.Allowed != nil || result.Cut != nil || result.Err != nil {
		t.Errorf("nothing to ask: %+v", result)
	}
}

// TestTailscaleRecheckOneUnansweredDoesNotStopTheOthers: Bob's capability is unusable: his session is left
// unanswered (it ages on its own), and Ada's are still allowed or cut.
func TestTailscaleRecheckOneUnansweredDoesNotStopTheOthers(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.Nodes[1].Raw = []json.RawMessage{json.RawMessage(`{"targets":["` + tsWeb + `"],"ports":[22]}`)}
	h.fake.Revoke("tag:db", true)
	live := []LiveRef{
		{ID: "bob", Person: tsPerson("bob@example.test", tsBob), Target: target(tsWeb)},
		{ID: "web", Person: tsAdaAt(), Target: target(tsWeb)},
		{ID: "db", Person: tsAdaAt(), Target: target(tsDB)},
	}
	result := h.gate.Recheck(context.Background(), live)
	if reasonOf(result.Err) != "unavailable" || strings.Join(result.Allowed, ",") != "web" || strings.Join(result.Cut, ",") != "db" {
		t.Errorf("result %+v", result)
	}
	if !strings.Contains(result.Err.Error(), "n-bob") {
		t.Errorf("the error does not name Bob's node: %v", result.Err)
	}
}

// TestTailscaleNotRunningIsNoAnswer: a tailscaled without a network map (starting, logged out, its own key expired)
// answers 404 to every WhoIs. That is no answer, never a refusal: nothing is allowed and no running session is cut.
func TestTailscaleNotRunningIsNoAnswer(t *testing.T) {
	for _, state := range []string{"NeedsLogin", "Starting", "NoState", "Stopped", "NeedsMachineAuth"} {
		h := newTSHarness(t, 0)
		h.fake.SetBackendState(state)
		assertUnavailable(t, h.gate, state)
		live := []LiveRef{{ID: "a", Person: tsAdaAt(), Target: target(tsWeb)}, {ID: "b", Person: tsAdaAt(), Target: target(tsDB)}}
		if result := h.gate.Recheck(context.Background(), live); len(result.Cut) != 0 || len(result.Allowed) != 0 || !strings.Contains(fmt.Sprint(result.Err), state) {
			t.Errorf("%s: recheck %+v", state, result)
		}
		if got := reasonOf(h.gate.CheckDevice(context.Background(), tsAdaAt())); got != "unavailable" {
			t.Errorf("%s: device %q", state, got)
		}
	}
	h := newTSHarness(t, 0)
	h.fake.SetBackendState("NeedsLogin")
	_ = h.gate.Recheck(context.Background(), []LiveRef{{ID: "a", Person: tsAdaAt(), Target: target(tsWeb)}, {ID: "b", Person: tsAdaAt(), Target: target(tsDB)}})
	if statuses := h.fake.StatusCalls(); statuses != 1 {
		t.Errorf("the state is asked once a round: %d", statuses)
	}
	h.fake.SetBackendState("")
	if err := h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb)); err != nil {
		t.Errorf("running again: %v", err)
	}
}

// TestTailscaleTheMapLostMidRoundIsNoAnswer: tailscaled is logged out (or restarts) after the round asked its state:
// the 404s it then gives are no answer, never a refusal, for a running session, a list, a ticket or a certificate.
func TestTailscaleTheMapLostMidRoundIsNoAnswer(t *testing.T) {
	h := newTSHarness(t, 0)
	// The state and Ada's device are answered; every server after that is a 404 from a tailscaled with no map.
	h.fake.LoseMapAfter(2)
	live := []LiveRef{{ID: "web", Person: tsAdaAt(), Target: target(tsWeb)}, {ID: "db", Person: tsAdaAt(), Target: target(tsDB)}}
	if result := h.gate.Recheck(context.Background(), live); len(result.Cut) != 0 || len(result.Allowed) != 0 || reasonOf(result.Err) != "unavailable" {
		t.Errorf("recheck %+v", result)
	}
	h = newTSHarness(t, 0)
	h.fake.LoseMapAfter(2)
	if kept, err := h.gate.Filter(context.Background(), tsAdaAt(), []Target{target(tsWeb), target(tsDB)}); kept != nil || reasonOf(err) != "unavailable" {
		t.Errorf("list %v %v", kept, err)
	}
	h = newTSHarness(t, 0)
	h.fake.LoseMapAfter(2)
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != "unavailable" {
		t.Errorf("check %q", got)
	}
	// Lost before the device is asked about.
	h = newTSHarness(t, 0)
	h.fake.LoseMapAfter(1)
	if got := reasonOf(h.gate.CheckDevice(context.Background(), tsAdaAt())); got != "unavailable" {
		t.Errorf("device %q", got)
	}
	// A 404 while it runs is still a refusal.
	h = newTSHarness(t, 0)
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target("100.70.9.9"))); got != ReasonNotAServer {
		t.Errorf("no such server: %q", got)
	}
}

// TestTailscaleThe404sShareTheirStateQuestions: the 404s of one list share the state questions asked after them, each
// one asked after the 404s it answers for arrived, instead of one each.
func TestTailscaleThe404sShareTheirStateQuestions(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.SetDelay(10 * time.Millisecond)
	h.fake.SetStatusDelay(50 * time.Millisecond)
	kept, err := h.gate.Filter(context.Background(), tsAdaAt(), manyTargets(40))
	if err != nil || len(kept) != 0 {
		t.Fatalf("%v %v", kept, err)
	}
	if statuses := h.fake.StatusCalls(); statuses < 2 || statuses > 20 {
		t.Errorf("forty 404s asked the state %d times in all; want them shared", statuses)
	}
	// Shared or not, the map lost part-way still refuses nobody.
	h = newTSHarness(t, 0)
	h.fake.SetStatusDelay(20 * time.Millisecond)
	h.fake.LoseMapAfter(2)
	if kept, err := h.gate.Filter(context.Background(), tsAdaAt(), manyTargets(40)); kept != nil || reasonOf(err) != "unavailable" {
		t.Errorf("list %v %v", kept, err)
	}
}

// TestTailscaleOnlyRunningCounts: a stopped or logged-out tailscaled that still reports its own node and answers
// WhoIs from its last map decides nothing; nor does a Running one without addresses of its own.
func TestTailscaleOnlyRunningCounts(t *testing.T) {
	for _, state := range []string{"Stopped", "NeedsLogin", "Starting"} {
		h := newTSHarness(t, 0)
		h.fake.SetBackendState(state)
		h.fake.SetSelf("100.100.100.100")
		h.fake.SetStaleMap(true)
		assertUnavailable(t, h.gate, state+" with its node and an old map")
	}
	h := newTSHarness(t, 0)
	h.fake.SetSelf()
	assertUnavailable(t, h.gate, "running without addresses")
}

// TestTailscaleAStatusWithoutItsOwnNode: a status that says Running but has no Self, or answers 404, decides nothing.
func TestTailscaleAStatusWithoutItsOwnNode(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"no Self":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"BackendState":"Running"}`)) },
		"no status": func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) },
		"garbage":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`<html>`)) },
	} {
		fake := tailnet()
		mux := http.NewServeMux()
		mux.Handle("GET /localapi/v0/whois", fake.Handler())
		mux.Handle("GET /localapi/v0/status", handler)
		gate, _ := NewTailscale(TailscaleOptions{Socket: serveUnix(t, mux), Capability: tsCapability})
		if got := reasonOf(gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != "unavailable" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestTailscaleSharedNodes: a node in the network map because it was shared to someone here is nobody's device here
// (with or without Sharer set), and no server either, even when its tag is granted.
func TestTailscaleSharedNodes(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.Nodes = append(h.fake.Nodes,
		devauth.TailscaleNode{ID: 20, StableID: "n-sharee", Addresses: []string{"100.70.0.30"}, UserID: 10, Login: adaEmail, ShareeNode: true, Targets: [][]string{{tsWeb}}},
		devauth.TailscaleNode{ID: 21, StableID: "n-shared-db", Addresses: []string{"100.70.0.31"}, UserID: 30, Tags: []string{"tag:db"}, ShareeNode: true},
		devauth.TailscaleNode{ID: 22, StableID: "n-shared-db-2", Addresses: []string{"100.70.0.32"}, UserID: 30, Tags: []string{"tag:db"}, Sharer: 31},
	)
	if got := reasonOf(h.gate.Check(context.Background(), tsPerson(adaEmail, "100.70.0.30"), target(tsWeb))); got != ReasonIdentityMismatch {
		t.Errorf("a sharee node as the device: %q", got)
	}
	for _, host := range []string{"100.70.0.31", "100.70.0.32"} {
		if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(host))); got != ReasonNotAServer {
			t.Errorf("%s, a shared-in server with a granted tag: %q", host, got)
		}
	}
}

// TestTailscaleTheServerMustOwnItsAddress: a node that answers for the target's address without having it as its own
// (a subnet router's route) is no server, even when it is granted.
func TestTailscaleTheServerMustOwnItsAddress(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.Nodes = append(h.fake.Nodes, devauth.TailscaleNode{
		ID: 23, StableID: "n-router", Addresses: []string{"10.1.2.3"}, Reported: []string{"100.70.0.40/32", "10.0.0.0/8"}, UserID: 99, Tags: []string{"tag:db"},
	})
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target("10.1.2.3"))); got != ReasonNotAServer {
		t.Errorf("a routed address: %q", got)
	}
	// A network that starts at the address asked about is still a network, not the node's own address.
	h.fake.Nodes = append(h.fake.Nodes, devauth.TailscaleNode{
		ID: 24, StableID: "n-router-2", Addresses: []string{"10.9.0.0"}, Reported: []string{"100.70.0.41/32", "10.9.0.0/16"}, UserID: 99, Tags: []string{"tag:db"},
	})
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target("10.9.0.0"))); got != ReasonNotAServer {
		t.Errorf("a routed network's first address: %q", got)
	}
	if got := reasonOf(h.gate.CheckDevice(context.Background(), tsPerson(adaEmail, "10.9.0.0"))); got != ReasonDeviceUnknown {
		t.Errorf("a routed network's first address as the device: %q", got)
	}
}

func TestTailscaleWarnsOnceAboutALoopbackClient(t *testing.T) {
	h := newTSHarness(t, 0)
	for range 3 {
		if got := reasonOf(h.gate.Check(context.Background(), tsPerson(adaEmail, "127.0.0.1"), target(tsWeb))); got != ReasonDeviceUnknown {
			t.Errorf("a loopback client: %q", got)
		}
	}
	if n := strings.Count(h.logs.String(), "the mesh sees a loopback client address"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, h.logs)
	}
}

func TestTailscalePersonLimit(t *testing.T) {
	h := newTSHarness(t, 0)
	for i := range PersonPerMinute {
		if err := h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb)); err != nil {
			t.Fatalf("question %d: %v", i, err)
		}
	}
	if got := reasonOf(h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb))); got != "unavailable" {
		t.Errorf("over the person's limit: %q", got)
	}
	if err := h.gate.Check(context.Background(), tsPerson(adaEmail, tsAdaV6), target(tsWeb)); err != nil {
		t.Errorf("someone else is not touched: %v", err)
	}
	h.clock.advance(time.Minute)
	if err := h.gate.Check(context.Background(), tsAdaAt(), target(tsWeb)); err != nil {
		t.Errorf("a minute later: %v", err)
	}
	// A certificate's device check and a host list count too.
	h = newTSHarness(t, 0)
	for range PersonPerMinute {
		_ = h.gate.CheckDevice(context.Background(), tsAdaAt())
	}
	if got := reasonOf(h.gate.CheckDevice(context.Background(), tsAdaAt())); got != "unavailable" {
		t.Errorf("device checks over the limit: %q", got)
	}
	if _, err := h.gate.Filter(context.Background(), tsAdaAt(), []Target{target(tsWeb)}); reasonOf(err) != "unavailable" {
		t.Errorf("a list over the limit: %v", err)
	}
}

// manyTargets are n addresses no node has.
func manyTargets(n int) []Target {
	ts := make([]Target, n)
	for i := range ts {
		ts[i] = target(fmt.Sprintf("100.70.%d.%d", 100+i/200, 1+i%200))
	}
	return ts
}

// TestTailscaleAsksAFewAtATime: one list or one recheck round asks tsWorkers questions at a time, and all of them
// together no more than localAPIConcurrency.
func TestTailscaleAsksAFewAtATime(t *testing.T) {
	h := newTSHarness(t, 0)
	h.fake.SetDelay(20 * time.Millisecond)
	if _, err := h.gate.Filter(context.Background(), tsAdaAt(), manyTargets(40)); err != nil {
		t.Fatal(err)
	}
	if most := h.fake.MaxInFlight(); most != tsWorkers {
		t.Errorf("one list: %d at once; want %d", most, tsWorkers)
	}
	h = newTSHarness(t, 0)
	h.fake.SetDelay(20 * time.Millisecond)
	var live []LiveRef
	for i, ts := range manyTargets(40) {
		live = append(live, LiveRef{ID: fmt.Sprint(i), Person: tsAdaAt(), Target: ts})
	}
	if result := h.gate.Recheck(context.Background(), live); len(result.Cut) != 40 {
		t.Fatalf("recheck %+v", result)
	}
	if most := h.fake.MaxInFlight(); most != tsWorkers {
		t.Errorf("one round: %d at once; want %d", most, tsWorkers)
	}
	h = newTSHarness(t, 0)
	h.fake.SetDelay(20 * time.Millisecond)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.gate.Filter(context.Background(), tsAdaAt(), manyTargets(40))
		}()
	}
	wg.Wait()
	if most := h.fake.MaxInFlight(); most != localAPIConcurrency {
		t.Errorf("four lists: %d at once; want %d", most, localAPIConcurrency)
	}
}

func TestNewTailscaleRefusesWhatConfigRefuses(t *testing.T) {
	for name, options := range map[string]TailscaleOptions{
		"no socket":                {Capability: tsCapability},
		"no capability":            {Socket: "/run/ts.sock"},
		"no /cap/":                 {Socket: "/run/ts.sock", Capability: "example.test/shellsetu"},
		"no domain":                {Socket: "/run/ts.sock", Capability: "shellsetu/cap/x"},
		"upper case":               {Socket: "/run/ts.sock", Capability: "Example.test/cap/x"},
		"a trailing slash":         {Socket: "/run/ts.sock", Capability: "example.test/cap/x/"},
		"a scheme":                 {Socket: "/run/ts.sock", Capability: "https://example.test/cap/x"},
		"an empty capability name": {Socket: "/run/ts.sock", Capability: "example.test/cap/"},
	} {
		if _, err := NewTailscale(options); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	gate, err := NewTailscale(TailscaleOptions{Socket: "/run/ts.sock", Capability: tsCapability})
	if err != nil || gate.Name() != TailscaleName {
		t.Errorf("%v %v", gate, err)
	}
}

// TestTailscaleTheRequestsAreOnesTailscaledAccepts: the LocalAPI's Host, and no Origin or Referer (tailscaled refuses
// those), the state without peers, then the WhoIs path with the address as its one parameter.
func TestTailscaleTheRequestsAreOnesTailscaledAccepts(t *testing.T) {
	seen := make(chan *http.Request, 3)
	fake := tailnet()
	socket := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen <- req
		if req.URL.Path == "/localapi/v0/whois" {
			http.Error(w, "no match", http.StatusNotFound)
			return
		}
		fake.Handler().ServeHTTP(w, req)
	}))
	gate, _ := NewTailscale(TailscaleOptions{Socket: socket, Capability: tsCapability})
	_ = gate.Check(context.Background(), tsPerson(adaEmail, "fd7a:115c:a1e0::2"), target(tsWeb))
	for _, want := range []string{"/localapi/v0/status?peers=false", "/localapi/v0/whois?addr=fd7a%3A115c%3Aa1e0%3A%3A2", "/localapi/v0/status?peers=false"} {
		req := <-seen
		if req.Host != "local-tailscaled.sock" || req.Header.Get("Origin") != "" || req.Referer() != "" || req.Header.Get("Authorization") != "" ||
			req.URL.RequestURI() != want || req.Method != http.MethodGet {
			t.Errorf("request %s %s %s %v; want %s", req.Method, req.Host, req.URL, req.Header, want)
		}
	}
}

// A 404 that arrives while a state question that began before the map was lost is under way must not be judged by
// that question. The status here takes its answer when it starts (as a real one could) and is slow.
func TestTailscaleA404IsJudgedByAStateQuestionAskedAfterIt(t *testing.T) {
	fake := tailnet()
	inner := fake.Handler()
	var lost atomic.Bool
	var statuses atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /localapi/v0/status", func(w http.ResponseWriter, req *http.Request) {
		n := statuses.Add(1)
		snapshot := lost.Load()
		if n > 1 { // the round's first question answers at once
			time.Sleep(60 * time.Millisecond)
		}
		if snapshot {
			_, _ = w.Write([]byte(`{"BackendState":"NeedsLogin"}`))
			return
		}
		_, _ = w.Write([]byte(`{"BackendState":"Running","Self":{"TailscaleIPs":["100.100.100.100"]}}`))
	})
	mux.HandleFunc("GET /localapi/v0/whois", func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Query().Get("addr") {
		case "100.70.9.9": // a real 404; the map is lost 10 ms later, while the round's state question is still under way
			time.AfterFunc(10*time.Millisecond, func() { lost.Store(true) })
			http.NotFound(w, req)
			return
		case tsWeb:
			time.Sleep(25 * time.Millisecond)
			if lost.Load() {
				http.NotFound(w, req)
				return
			}
		}
		inner.ServeHTTP(w, req)
	})
	gate, err := NewTailscale(TailscaleOptions{Socket: serveUnix(t, mux), Capability: tsCapability})
	if err != nil {
		t.Fatal(err)
	}
	kept, err := gate.Filter(context.Background(), tsAdaAt(), []Target{target("100.70.9.9"), target(tsWeb)})
	t.Logf("kept=%v err=%v state questions=%d", kept, err, statuses.Load())
	if err == nil {
		t.Errorf("web's 404 from a map-less tailscaled was believed: kept %v", kept)
	}
}
