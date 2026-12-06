package httpapi

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// A personal connection is a session to an address a person typed, which is not one of their listed servers. The
// relay carries one only where an administrator named the networks it may reach (SSH_ALLOWED_NETWORKS), only to an
// IP address (a name would have to be resolved here, by a resolver the person could play tricks on), and never to an
// address and port that are one of the person's listed servers: those go the listed way, access service included.
// Any port may be typed (port 22 when none is): the relay carries nothing but SSH on whatever port it dials
// (sshgate.go), so a port is no way to reach another kind of service. The access service is neither asked about a
// personal connection nor told of it: the relay's log is the record.

// personalPrefix starts the ID of a personal connection: "addr:<IP address>" (port 22), "addr:<IPv4>:<port>" or
// "addr:[<IPv6>]:<port>", in the one form sshaddr.ParsePersonal reads. No listed server's ID starts with it: an
// SSH_TARGETS name has no colon, and a server an access service lists under such an ID is left out.
const personalPrefix = "addr:"

// The codes of the refusals of a personal connection.
const (
	// codeAddressInvalid: what follows "addr:" is not an IP address, optionally with a port, in its one written form.
	codeAddressInvalid = "address_invalid"
	// codeAddressNotAllowed: the address is outside the allowed networks, or one the relay never dials.
	codeAddressNotAllowed = "address_not_allowed"
	// codeListedTarget: the address is one of the person's listed servers; the answer names its ID.
	codeListedTarget = "listed_target"
	// codePersonalLimit: more personal connections were asked for this minute than personalPerMinute.
	codePersonalLimit = "personal_limit"
)

// personalPerMinute is how many personal connections, and listed servers opened on a port of the person's choosing
// (portchoice.go), one person (or, without sign-in, one client network: an IPv4 address, an IPv6 /64) may ask for in
// a minute, refused ones included: enough for people, few for a script trying addresses and ports (each tells it
// whether something listens there). With sign-in each ticket counts (the page asks for one to check an address, and
// one per connection); without, each WebSocket, never the page's probes. Reconnecting backs off (1, 2, 4, 8, then
// every 15 seconds), so a tab that keeps trying costs at most 8 a minute.
const personalPerMinute = 30

// maxPersonalKeys bounds the people and client networks the limit remembers. When it is full, those with nothing
// in the last minute are forgotten, then the one that asked longest ago: a newcomer is never refused for room.
const maxPersonalKeys = 16384

// personalLimiter counts personal connections per person or client network in a sliding minute.
type personalLimiter struct {
	mu     sync.Mutex
	recent map[string][]time.Time
}

// allow reports whether key may have one more personal connection now, and counts it (refused or not by the rest).
func (l *personalLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recent == nil {
		l.recent = map[string][]time.Time{}
	}
	kept, known := l.recent[key]
	kept = inWindow(kept, now)
	if len(kept) >= personalPerMinute {
		l.recent[key] = kept
		return false
	}
	if !known && len(l.recent) >= maxPersonalKeys {
		l.makeRoomLocked(now)
	}
	l.recent[key] = append(kept, now)
	return true
}

// makeRoomLocked forgets the keys with nothing in the last minute and, when that is not enough, the one whose last
// request is the oldest.
func (l *personalLimiter) makeRoomLocked(now time.Time) {
	oldestKey, oldest := "", now
	for key, times := range l.recent {
		kept := inWindow(times, now)
		if len(kept) == 0 {
			delete(l.recent, key)
			continue
		}
		if last := kept[len(kept)-1]; oldestKey == "" || last.Before(oldest) {
			oldestKey, oldest = key, last
		}
	}
	if len(l.recent) >= maxPersonalKeys {
		delete(l.recent, oldestKey)
	}
}

const (
	messageAddressInvalid = "that is not an IP address with an optional port; a connection of your own takes an IPv4 or IPv6 address, " +
		"not a host name, and a port of 1 to 65535 other than 22 written after it (192.0.2.10:2222, [2001:db8::10]:2222)"
	messageNotInNetworks = "this address is not in the networks this service may connect to"
	messageListedTarget  = "this address and port are one of your listed servers; connect to it from the list"
)

// ListedBody is the refusal of a personal connection to an address that is a listed server: Target is the ID to ask
// for instead.
type ListedBody struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

// personalOn reports whether the relay carries personal connections at all.
func (r *Relay) personalOn() bool { return len(r.personal) > 0 }

// isPersonal reports whether id asks for a personal connection. Only where they are on: everywhere else such an ID
// is an unknown server like any other.
func (r *Relay) isPersonal(id string) bool {
	return r.personalOn() && strings.HasPrefix(id, personalPrefix)
}

// personalEndpoint reads the address and port out of a personal connection's ID (sshaddr.ParsePersonal): an
// IPv4-mapped IPv6 address is the IPv4 address it stands for (so "::ffff:127.0.0.1" is judged as 127.0.0.1), an
// address with a zone is not accepted, and a port is written one way only (never 22, which is written by leaving it
// out; no leading zero; IPv6 in brackets).
func personalEndpoint(id string) (netip.AddrPort, bool) {
	return sshaddr.ParsePersonal(strings.TrimPrefix(id, personalPrefix))
}

// broadcast is the IPv4 limited broadcast address.
var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// neverDialled says why the relay never connects to addr whatever the allowed networks are ("" when it may): the
// addresses that mean this machine or this link rather than a server somewhere.
func neverDialled(addr netip.Addr) string {
	switch {
	case addr.IsUnspecified():
		return "the unspecified address is not a server"
	case addr.IsLoopback():
		return "a loopback address is this service itself, not a server"
	case addr.IsLinkLocalUnicast():
		return "a link-local address is not reachable from this service"
	case addr.IsMulticast(), addr == broadcast:
		return "a multicast or broadcast address is not a server"
	}
	return ""
}

// localAddresses are the addresses of this machine's own network interfaces.
func localAddresses() []netip.Addr {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var own []netip.Addr
	for _, entry := range interfaces {
		if network, ok := entry.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(network.IP); ok {
				own = append(own, addr.Unmap())
			}
		}
	}
	return own
}

// personalRefusal says why addr may not be dialled as a personal connection; "" when it may.
func (r *Relay) personalRefusal(addr netip.Addr) string {
	if reason := neverDialled(addr); reason != "" {
		return reason
	}
	if !isTrusted(addr, r.personal) {
		return messageNotInNetworks
	}
	for _, own := range r.ownAddresses() {
		if own == addr {
			return "this address is this service itself, not a server"
		}
	}
	return ""
}

// personalKey is whom personalLimit counts: the signed-in person (by their stable ID, as the agent limits), or without
// sign-in the client's network: its IPv4 address, or the /64 of its IPv6 address, which one host can rotate within.
func (r *Relay) personalKey(req *http.Request, who *accessapi.Person) string {
	if who != nil {
		return agentKey(*who)
	}
	addr, err := netip.ParseAddr(clientAddress(req, r.trustedProxies))
	switch {
	case err != nil:
		return "client:unknown"
	case addr.Is6():
		network, _ := addr.Prefix(64)
		return "client:" + network.String()
	}
	return "client:" + addr.String()
}

// personalAllowed counts one personal connection for who (nil: without sign-in, the client's network) and reports
// whether it is within personalPerMinute. When it is not it has answered: 429 personal_limit, with Retry-After.
func (r *Relay) personalAllowed(w http.ResponseWriter, req *http.Request, who *accessapi.Person) bool {
	if r.personalLimit.allow(r.personalKey(req, who), time.Now()) {
		return true
	}
	fields := []any{"reason", codePersonalLimit}
	if who != nil {
		fields = append(fields, r.personFields(*who)...)
	}
	r.logger.Info(logRefused, fields...)
	w.Header().Set("Retry-After", strconv.Itoa(int(signingWindow.Seconds())))
	respond.Refusal(w, http.StatusTooManyRequests, codePersonalLimit, "too many connections of your own, or on ports of your choosing, were asked for this minute; try again shortly")
	return false
}

// listedAt returns the ID of the listed server whose address and port are endpoint's; "" when there is none. The
// same address on another port is another server (another sshd), not this one. A listed server known by a DNS name
// is not found this way: names are not resolved here.
func listedAt(listed []Target, endpoint netip.AddrPort) string {
	for _, target := range listed {
		host, err := netip.ParseAddr(target.Host)
		if err == nil && host.Unmap().WithZone("") == endpoint.Addr() && target.port() == int(endpoint.Port()) {
			return target.ID
		}
	}
	return ""
}

// personalTarget decides about a personal connection (its callers have counted it first, personalAllowed), in this
// order: the ID must hold an IP address and optionally a port in their one written form (400), the address must be
// one the relay may dial and inside the allowed networks (403; the port plays no part), and the address and port must
// not be one of the person's listed servers: one their host list shows is refused with 409, naming its ID; one the
// mesh hides from it is refused as any address they may not reach (refuseHidden), never named; with a mesh,
// issueTicket asks it after this. To know the last, the person's servers are read as for the host list, every time
// and whatever the address (serverViewsFor): from the access service where there is one, and when that cannot answer
// the connection is refused, because the address may be a listed server. who is nil without sign-in. When it reports
// false it has answered.
func (r *Relay) personalTarget(w http.ResponseWriter, req *http.Request, who *accessapi.Person, id string) (Target, bool) {
	fields := []any{"reason", "address"}
	if who != nil {
		fields = append(fields, r.personFields(*who)...)
	}
	endpoint, ok := personalEndpoint(id)
	addr := endpoint.Addr()
	if !ok {
		r.logger.Info(logRefused, fields...)
		respond.Refusal(w, http.StatusBadRequest, codeAddressInvalid, messageAddressInvalid)
		return Target{}, false
	}
	name := sshaddr.PersonalText(endpoint)
	fields = append(fields, keyTarget, name)
	if reason := r.personalRefusal(addr); reason != "" {
		r.logger.Info(logRefused, fields...)
		respond.Refusal(w, http.StatusForbidden, codeAddressNotAllowed, reason)
		return Target{}, false
	}
	views, ok := r.serverViewsFor(w, req, who)
	if !ok {
		return Target{}, false
	}
	target := Target{ID: id, Name: name, Host: addr.String(), Port: int(endpoint.Port())}
	if shownID := listedAt(views.shown, endpoint); shownID != "" {
		fields[1] = "listed"
		r.logger.Info(logRefused, fields...)
		respond.JSON(w, http.StatusConflict, ListedBody{Code: codeListedTarget, Target: shownID, Message: messageListedTarget})
		return Target{}, false
	}
	if listedAt(views.listed, endpoint) != "" {
		fields[1] = reasonListedHidden
		r.logger.Info(logRefused, fields...)
		r.refuseHidden(w, req, who, target)
		return Target{}, false
	}
	return target, true
}
