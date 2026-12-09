package httpapi

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// DNS answers codes the fake server gives.
const (
	rcodeServFail = 2
	rcodeNXDomain = 3
	// rcodeNoData answers no error and no address: the name exists, without an address of that family.
	rcodeNoData = -1
	// rcodeDrop answers nothing at all: the query times out.
	rcodeDrop = -2
)

// fakeDNS is a DNS server on loopback that answers A with 192.0.2.10 and AAAA with 2001:db8::10 for any name, or with
// the code given for that family (0: the address); with lateFamily, that family's answers (1 for A, 28 for AAAA) are
// sent 50 ms late, so that the other family's answer always arrives first.
func fakeDNS(t *testing.T, aCode, aaaaCode int, lateFamily ...uint16) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			answer := dnsAnswer(buffer[:n], aCode, aaaaCode)
			if answer == nil {
				continue
			}
			if len(lateFamily) > 0 && queryType(buffer[:n]) == lateFamily[0] {
				go func() {
					time.Sleep(50 * time.Millisecond)
					_, _ = conn.WriteTo(answer, from)
				}()
				continue
			}
			_, _ = conn.WriteTo(answer, from)
		}
	}()
	return conn.LocalAddr().String()
}

// questionEnd is where the name of query q's question ends (its zero byte).
func questionEnd(q []byte) int {
	i := 12
	for q[i] != 0 {
		i += int(q[i]) + 1
	}
	return i
}

// queryType is the type query q asks for (1: A, 28: AAAA).
func queryType(q []byte) uint16 { return binary.BigEndian.Uint16(q[questionEnd(q)+1:]) }

// dnsAnswer is the answer to the query q.
func dnsAnswer(q []byte, aCode, aaaaCode int) []byte {
	i := questionEnd(q)
	qtype := queryType(q)
	code, data := 0, []byte(nil)
	switch qtype {
	case 1:
		code, data = aCode, []byte{192, 0, 2, 10}
	case 28:
		code, data = aaaaCode, netip.MustParseAddr("2001:db8::10").AsSlice()
	}
	if code == rcodeDrop {
		return nil
	}
	if code != 0 {
		data = nil
	}
	code = max(code, 0)
	answers := 0
	if data != nil {
		answers = 1
	}
	out := append(append([]byte{}, q[0:2]...), 0x81, byte(0x80|code), 0, 1, 0, byte(answers), 0, 0, 0, 0)
	out = append(out, q[12:i+5]...)
	if data != nil {
		out = append(out, 0xc0, 0x0c, byte(qtype>>8), byte(qtype), 0, 1, 0, 0, 0, 60, 0, byte(len(data)))
		out = append(out, data...)
	}
	return out
}

// TestAPartialDNSAnswerIsNoAnswer: a known server's name whose other address family could not be asked (SERVFAIL)
// may be this host whatever the family that answered says: 503, the whole answer refused. An address that is this
// host is 409; a name without the other family (NODATA), or one that does not exist (NXDOMAIN), is compared as
// answered.
func TestAPartialDNSAnswerIsNoAnswer(t *testing.T) {
	for name, c := range map[string]struct{ a, aaaa, want int }{
		"both answered, AAAA this host": {0, 0, http.StatusConflict},
		"A answered, AAAA SERVFAIL":     {0, rcodeServFail, http.StatusServiceUnavailable},
		"A SERVFAIL, AAAA answered":     {rcodeServFail, 0, http.StatusServiceUnavailable},
		"A SERVFAIL, AAAA no data":      {rcodeServFail, rcodeNoData, http.StatusServiceUnavailable},
		"A answered, AAAA no data":      {0, rcodeNoData, http.StatusOK},
		"the name does not exist":       {rcodeNXDomain, rcodeNXDomain, http.StatusOK},
		"A NXDOMAIN, AAAA SERVFAIL":     {rcodeNXDomain, rcodeServFail, http.StatusServiceUnavailable},
		"A answered, AAAA times out":    {0, rcodeDrop, http.StatusServiceUnavailable},
		"A times out, AAAA no data":     {rcodeDrop, rcodeNoData, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			server := fakeDNS(t, c.a, c.aaaa)
			relay := NewRelay(newLogger(&lockedBuffer{}), []Target{{Name: "a", Host: "2001:db8::10"}, {Name: "b", Host: "tenant-b.example.com", Port: 2202}}, 4, nil)
			relay.ownAddresses = func() []netip.Addr { return nil }
			relay.knownWait = 300 * time.Millisecond
			relay.knownNet = strictResolverDialling(func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "udp", server)
			})
			recorder := httptest.NewRecorder()
			_, ok := relay.granted(recorder, httptest.NewRequest(http.MethodGet, relayPath+"?target=a&port=2202", nil), true)
			status := recorder.Code
			if ok {
				status = http.StatusOK
			}
			if status != c.want {
				t.Errorf("%d %s; want %d", status, recorder.Body, c.want)
			}
		})
	}
}

// TestAFamilyThatFailedIsNoAnswerWhicheverAnswersLast: one family's SERVFAIL and the other's no data refuse the chosen
// port whichever arrives first. Go's resolver, asked for both families in one lookup, answered with the error of the
// one that arrived last: "no such host" when the no-data answer came second, which passed for a name without any
// address (and let the port through).
func TestAFamilyThatFailedIsNoAnswerWhicheverAnswersLast(t *testing.T) {
	for name, c := range map[string]struct {
		a, aaaa int
		late    uint16
	}{
		"A SERVFAIL first, AAAA no data last": {rcodeServFail, rcodeNoData, 28},
		"AAAA no data first, A SERVFAIL last": {rcodeServFail, rcodeNoData, 1},
		"AAAA SERVFAIL first, A no data last": {rcodeNoData, rcodeServFail, 1},
		"A no data first, AAAA SERVFAIL last": {rcodeNoData, rcodeServFail, 28},
	} {
		t.Run(name, func(t *testing.T) {
			server := fakeDNS(t, c.a, c.aaaa, c.late)
			relay := NewRelay(newLogger(&lockedBuffer{}), []Target{{Name: "a", Host: "2001:db8::10"}, {Name: "b", Host: "tenant-b.example.com", Port: 2202}}, 4, nil)
			relay.ownAddresses = func() []netip.Addr { return nil }
			relay.knownWait = 5 * time.Second
			relay.knownNet = strictResolverDialling(func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "udp", server)
			})
			recorder := httptest.NewRecorder()
			if _, ok := relay.granted(recorder, httptest.NewRequest(http.MethodGet, relayPath+"?target=a&port=2202", nil), true); ok || recorder.Code != http.StatusServiceUnavailable {
				t.Errorf("%v %d %s; want 503", ok, recorder.Code, recorder.Body)
			}
		})
	}
}

// TestManySlowNamesAreBoundedInAll: however many known servers' names are slow, the check ends within its overall
// wait, refused for now.
func TestManySlowNamesAreBoundedInAll(t *testing.T) {
	targets := []Target{{Name: "a", Host: "192.0.2.10"}}
	for i := range 3 * knownLookups {
		targets = append(targets, Target{Name: "slow-" + strconv.Itoa(i), Host: "slow-" + strconv.Itoa(i) + ".internal", Port: 2202})
	}
	relay := NewRelay(newLogger(&lockedBuffer{}), targets, 4, nil)
	relay.ownAddresses = func() []netip.Addr { return nil }
	relay.knownWait = 300 * time.Millisecond
	relay.SetResolver(func(ctx context.Context, host string) ([]netip.Addr, error) {
		if strings.HasPrefix(host, "slow") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	})
	recorder := httptest.NewRecorder()
	started := time.Now()
	if _, ok := relay.granted(recorder, httptest.NewRequest(http.MethodGet, relayPath+"?target=a&port=2202", nil), true); ok || recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("%d %s", recorder.Code, recorder.Body)
	}
	// Three rounds of 300 ms each would take 900 ms; the overall wait (twice one lookup's here) ends it at 600.
	if took := time.Since(started); took > 800*time.Millisecond {
		t.Errorf("took %v", took)
	}
}

// fakeLookup answers each network ("ip", "ip4", "ip6") as answers says, counting the lookups.
type fakeLookup struct {
	answers map[string]fakeAnswer
	asked   []string
	mu      sync.Mutex
}

type fakeAnswer struct {
	addresses []netip.Addr
	err       error
}

func (f *fakeLookup) lookup(_ context.Context, network, _ string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, network)
	answer := f.answers[network]
	return answer.addresses, answer.err
}

// TestAKnownNameIsLookedUpAsDiallingWould: one combined lookup, as dialling does, is taken as it is when it finds
// addresses or fails (a name of the hosts file with one family; the first name of the search list with an address,
// whatever a later one would answer), and asked again family by family only when it says "not found", where a hidden
// failure of one family turns it into an error.
func TestAKnownNameIsLookedUpAsDiallingWould(t *testing.T) {
	v4 := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	notFound := &net.DNSError{Err: "no such host", Name: "b", IsNotFound: true}
	servFail := &net.DNSError{Err: "server misbehaving", Name: "b", IsTemporary: true}
	noSuitable := &net.AddrError{Err: errNoSuitableAddress, Addr: "b"}
	cases := map[string]struct {
		answers map[string]fakeAnswer
		want    []netip.Addr
		failed  bool
		asked   string
	}{
		"an IPv4-only name (hosts file, or a search-list name)": {map[string]fakeAnswer{"ip": {v4, nil}}, v4, false, "ip"},
		"a failure":                             {map[string]fakeAnswer{"ip": {nil, servFail}}, nil, true, "ip"},
		"not found, and so for each family":     {map[string]fakeAnswer{"ip": {nil, notFound}, "ip4": {nil, notFound}, "ip6": {nil, notFound}}, nil, false, "ip,ip4,ip6"},
		"not found, a family's hidden SERVFAIL": {map[string]fakeAnswer{"ip": {nil, notFound}, "ip4": {nil, servFail}, "ip6": {nil, notFound}}, nil, true, "ip,ip4,ip6"},
		"not found, the other family's":         {map[string]fakeAnswer{"ip": {nil, notFound}, "ip4": {nil, notFound}, "ip6": {nil, servFail}}, nil, true, "ip,ip4,ip6"},
		"not found, no suitable address":        {map[string]fakeAnswer{"ip": {nil, notFound}, "ip4": {nil, notFound}, "ip6": {nil, noSuitable}}, nil, false, "ip,ip4,ip6"},
	}
	for name, c := range cases {
		f := &fakeLookup{answers: c.answers}
		got, err := lookupKnownName(context.Background(), f.lookup, "b")
		asked := append([]string(nil), f.asked...)
		slices.Sort(asked)
		if (err != nil && !notFoundErr(err)) != c.failed || !slices.Equal(got, c.want) || strings.Join(asked, ",") != c.asked {
			t.Errorf("%s: %v %v, asked %v", name, got, err, f.asked)
		}
	}
}

// notFoundErr is notFound, under a name the table above does not shadow.
func notFoundErr(err error) bool { return notFound(err) }
