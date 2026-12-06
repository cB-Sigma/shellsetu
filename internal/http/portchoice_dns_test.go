package httpapi

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// DNS answers codes the fake server gives.
const (
	rcodeServFail = 2
	rcodeNXDomain = 3
	// rcodeNoData answers no error and no address: the name exists, without an address of that family.
	rcodeNoData = -1
)

// fakeDNS is a DNS server on loopback that answers A with 192.0.2.10 and AAAA with 2001:db8::10 for any name, or with
// the code given for that family (0: the address).
func fakeDNS(t *testing.T, aCode, aaaaCode int) string {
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
			_, _ = conn.WriteTo(dnsAnswer(buffer[:n], aCode, aaaaCode), from)
		}
	}()
	return conn.LocalAddr().String()
}

// dnsAnswer is the answer to the query q.
func dnsAnswer(q []byte, aCode, aaaaCode int) []byte {
	i := 12
	for q[i] != 0 {
		i += int(q[i]) + 1
	}
	qtype := binary.BigEndian.Uint16(q[i+1:])
	code, data := 0, []byte(nil)
	switch qtype {
	case 1:
		code, data = aCode, []byte{192, 0, 2, 10}
	case 28:
		code, data = aaaaCode, netip.MustParseAddr("2001:db8::10").AsSlice()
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
	} {
		t.Run(name, func(t *testing.T) {
			server := fakeDNS(t, c.a, c.aaaa)
			relay := NewRelay(newLogger(&lockedBuffer{}), []Target{{Name: "a", Host: "2001:db8::10"}, {Name: "b", Host: "tenant-b.example.com", Port: 2202}}, 4, nil)
			relay.ownAddresses = func() []netip.Addr { return nil }
			relay.knownWait = time.Second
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
