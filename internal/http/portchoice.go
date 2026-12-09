package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// A person may open any of their listed servers on a port of their own choosing, as an SSH client lets them: the
// ticket request carries "port", and without sign-in the WebSocket carries ?port=. Whether this person may open this
// server is decided exactly as without it (the access service, the mesh, the agent policy); only the port dialled
// changes, and the relay still carries nothing but SSH on it (sshgate.go). Each request that chooses a port counts
// toward personalPerMinute, as a personal connection does, so that a listed server's ports cannot be swept; one that
// does not stays unlimited. The ticket binds the port: the WebSocket that redeems it cannot name another.
//
// A listed server is its host and its port, so a chosen port must not turn the server the person may open
// into another one on the same host. Two more rules hold for a chosen port, which the port a server is listed on needs
// neither of (an administrator chose it):
//   - the host and chosen port must not be another server the relay knows of: any of the person's listed servers, any
//     SSH_TARGETS entry, any server found in the mesh. One the person's host list shows is refused with 409
//     listed_target, naming it, as for a personal connection; one it does not show (the mesh hides it, or an
//     SSH_TARGETS entry the access service does not list) is refused as a server they may not reach (403
//     access_refused, NOT_REACHABLE: personal.go, refuseHidden), never named.
//     A server the access service has not listed for this person is not known here: the session report says the
//     port dialled, and the service refuses there (docs/ACCESS_SERVICE.md, 1.6.0);
//   - the host must not be one the relay never dials (loopback, link-local, multicast, broadcast, unspecified) nor one
//     of the relay's own addresses (403 port_not_allowed): an administrator's "local=127.0.0.1" does not open every
//     port of the relay's own machine. A host name is resolved now, the addresses that may not be dialled are dropped,
//     and the session dials only the addresses kept (as an agent's session is pinned, agents.go).

// keyPort is the ticket body's field and the WebSocket's query parameter that choose the port.
const keyPort = "port"

// codePortInvalid: the chosen port is not a whole number from 1 to 65535, or was given with a personal connection,
// whose address carries its own port.
const codePortInvalid = "port_invalid"

// codePortNotAllowed: the server's host is one the relay never dials on a port of the person's choosing.
const codePortNotAllowed = "port_not_allowed"

const (
	messagePortInvalid     = "the port must be a whole number from 1 to 65535"
	messagePortPersonal    = "a connection of your own names its port in its address (addr:192.0.2.10:2222), not in port"
	messagePortNotAllowed  = "this server is this service's own machine or link: it is opened only on the port it is listed on"
	messagePortListed      = "this port on this host is another of the listed servers; connect to it from the list"
	messagePortUncheckable = "whether this port is another listed server could not be checked just now; try again shortly"
)

// knownLookups is how many known servers' names are resolved at once for one chosen port, each within knownWait, and
// knownTotalWait bounds them all: past it, the port is refused for now.
const (
	knownLookups   = 8
	knownTotalWait = 10 * time.Second
)

// strictResolverDialling is a resolver for which a temporary failure of either address family is an error
// (StrictErrors): the system's (dial nil), or one that reaches its DNS server with dial (for tests). The lenient
// default answers with the family that worked, which would make a known server look like another host when its
// other family could not be asked.
func strictResolverDialling(dial func(ctx context.Context, network, address string) (net.Conn, error)) *net.Resolver {
	// PreferGo always: StrictErrors is honoured only by Go's own resolver, not by a cgo build's getaddrinfo.
	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: dial}
}

// strictSystemResolver resolves the known servers' names for a chosen port (knownReaches).
var strictSystemResolver = strictResolverDialling(nil)

// errKnownUnresolved: a known server's name could not be resolved, for a reason that may pass (a timeout, SERVFAIL).
var errKnownUnresolved = errors.New("a known server's name could not be resolved")

// portFromBody reads the ticket body's optional "port": absent or null is 0 (the server's own port); anything but a
// JSON integer from 1 to 65535 is refused with 400. When it refuses it has answered.
func portFromBody(w http.ResponseWriter, raw json.RawMessage) (int, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, true
	}
	var port int
	if err := json.Unmarshal(raw, &port); err != nil || !sshaddr.Valid(port) {
		respond.Refusal(w, http.StatusBadRequest, codePortInvalid, messagePortInvalid)
		return 0, false
	}
	return port, true
}

// portFromQuery reads the WebSocket's optional ?port=, written the one way sshaddr.ParsePort reads (decimal, no
// leading zero, 1 to 65535): absent is 0; anything else, an empty value or the parameter given twice included, is
// refused with 400. When it refuses it has answered.
func portFromQuery(w http.ResponseWriter, query url.Values) (int, bool) {
	values, given := query[keyPort]
	if !given {
		return 0, true
	}
	port, ok := 0, len(values) == 1
	if ok {
		port, ok = sshaddr.ParsePort(values[0])
	}
	if !ok {
		respond.Refusal(w, http.StatusBadRequest, codePortInvalid, messagePortInvalid)
		return 0, false
	}
	return port, true
}

// refusePortOnPersonal answers a chosen port sent with a personal connection's ID: 400.
func refusePortOnPersonal(w http.ResponseWriter) {
	respond.Refusal(w, http.StatusBadRequest, codePortInvalid, messagePortPersonal)
}

// portChosen counts a request that chooses a port (port not 0) toward the personal limit, for who (nil: without
// sign-in, the client's network); one that chooses none is never counted. When it refuses it has answered (429).
func (r *Relay) portChosen(w http.ResponseWriter, req *http.Request, who *accessapi.Person, port int) bool {
	return port == 0 || r.personalAllowed(w, req, who)
}

// onPort is target on the chosen port; target itself when none was chosen.
func onPort(target Target, port int) Target {
	if port != 0 {
		target.Port = port
	}
	return target
}

// trialGrant finds what a WebSocket (or the page's probe) may open without sign-in: a personal connection, or the
// configured target id names, on the port chosen. Only a WebSocket is counted toward the personal limit, never a
// probe. When there is nothing, it has answered.
func (r *Relay) trialGrant(w http.ResponseWriter, req *http.Request, id string, port int, upgrade bool) (grant, bool) {
	if r.isPersonal(id) {
		if port != 0 {
			refusePortOnPersonal(w)
			return grant{}, false
		}
		if upgrade && !r.personalAllowed(w, req, nil) {
			return grant{}, false
		}
		target, ok := r.personalTarget(w, req, nil, id)
		return grant{target: target, personal: true}, ok
	}
	target, ok := r.targets[id]
	if !ok {
		respond.Refusal(w, http.StatusNotFound, codeUnknownTarget, messageUnknownTarget)
		return grant{}, false
	}
	if upgrade && !r.portChosen(w, req, nil, port) {
		return grant{}, false
	}
	if port == 0 {
		return grant{target: target}, true
	}
	target = onPort(target, port)
	// The page's probe is free (it is not counted), so it resolves no name: it checks what needs no lookup, and the
	// WebSocket, which is counted, checks everything again.
	pinned, ok := r.chosenPortPin(w, req, nil, target, nil, upgrade, r.configuredViews())
	return grant{target: target, portChosen: true, pinned: pinned}, ok
}

// chosenPortPin decides about a listed server on a port of the person's choosing (target, already on that port) once
// the person may open the server: the addresses its session may dial (pinned, when an agent's session already has
// some; else the host's), less those never dialled on a chosen port (403 port_not_allowed when none is left), and the
// host and port must not be another server the relay knows of (409 listed_target when the person's host list shows
// it; else refused as a server they may not reach, refuseHidden). who is nil without sign-in.
// resolve false (the page's uncounted probe) looks up no name: a host name is then checked by its spelling only. It
// returns the addresses the session is pinned to. views are the person's servers (ticketViews; without sign-in
// SSH_TARGETS). When it refuses it has answered.
func (r *Relay) chosenPortPin(w http.ResponseWriter, req *http.Request, who *accessapi.Person, target Target, pinned []netip.Addr, resolve bool, views serverViews) ([]netip.Addr, bool) {
	kept, ok := r.chosenAddresses(w, req, target, pinned, resolve)
	if !ok {
		return nil, false
	}
	if kept != nil && len(kept) == 0 {
		r.refuseChosenPort(who, target, codePortNotAllowed)
		respond.Refusal(w, http.StatusForbidden, codePortNotAllowed, messagePortNotAllowed)
		return nil, false
	}
	other, err := r.listedElsewhere(req.Context(), r.knownServers(who, views.listed), target, kept, resolve)
	if err != nil {
		// A known server on this port whose name could not be resolved just now may be this host: not let through.
		respond.Refusal(w, http.StatusServiceUnavailable, codeAccessUnavailable, messagePortUncheckable)
		return nil, false
	}
	switch {
	case other.ID == "":
		return kept, true
	case slices.ContainsFunc(views.shown, other.same):
		r.refuseChosenPort(who, target, "listed")
		respond.JSON(w, http.StatusConflict, ListedBody{Code: codeListedTarget, Target: other.ID, Message: messagePortListed})
	default:
		// A server the person may not see is not named, nor told apart from a server they may not reach. The gate is
		// asked about target here (refuseHidden) because a port no server is on goes on to be asked about it
		// (ticketTarget, meshAllows): without that question this refusal would come back sooner than that answer.
		r.refuseChosenPort(who, target, reasonListedHidden)
		r.refuseHidden(w, req, who, target)
	}
	return nil, false
}

// same: t and other are the same known server (its ID, host and port), whatever name it is shown by.
func (t Target) same(other Target) bool {
	return t.ID == other.ID && t.Host == other.Host && t.port() == other.port()
}

// refuseChosenPort logs the refusal of a chosen port, for who (nil: without sign-in).
func (r *Relay) refuseChosenPort(who *accessapi.Person, target Target, reason string) {
	fields := append([]any{"reason", reason, keyTarget, target.Name}, target.portFields()...)
	if who != nil {
		fields = append(fields, r.personFields(*who)...)
	}
	r.logger.Info(logRefused, fields...)
}

// chosenAddresses are the addresses a session on a chosen port may dial (dialableOnChosenPort): of pinned when an
// agent's session has some, else of the host. nil, without an answer, for a host name when resolve is false. When the
// host cannot be resolved it has answered (502).
func (r *Relay) chosenAddresses(w http.ResponseWriter, req *http.Request, target Target, pinned []netip.Addr, resolve bool) ([]netip.Addr, bool) {
	addresses := pinned
	if len(addresses) == 0 {
		if _, err := netip.ParseAddr(target.Host); err != nil && !resolve {
			return nil, true
		}
		found, err := r.lookup(req.Context(), target.Host)
		if err != nil || len(found) == 0 {
			r.logger.Warn("chosen port target unresolved", keyTarget, target.Name, "err", errText(err))
			respond.Refusal(w, http.StatusBadGateway, codeTargetUnresolved, "the server's address could not be resolved")
			return nil, false
		}
		addresses = found
	}
	return append([]netip.Addr{}, r.dialableOnChosenPort(addresses)...), true
}

// dialableOnChosenPort is addresses less those a chosen port never reaches: the ones never dialled at all
// (personal.go, neverDialled) and the relay's own.
func (r *Relay) dialableOnChosenPort(addresses []netip.Addr) []netip.Addr {
	own := r.ownAddresses()
	var kept []netip.Addr
	for _, addr := range addresses {
		addr = addr.Unmap().WithZone("")
		if neverDialled(addr) == "" && !slices.Contains(own, addr) {
			kept = append(kept, addr)
		}
	}
	return kept
}

// knownServers are the servers a chosen port must not turn into: without sign-in, SSH_TARGETS; with it, the person's
// listed servers (listed: the access service's list, or every server found in the mesh, before the gate narrows them)
// and SSH_TARGETS. Only those the person may see are named when one is found (chosenPortPin).
func (r *Relay) knownServers(who *accessapi.Person, listed []Target) []Target {
	if who == nil || r.access == nil {
		return r.ordered
	}
	return append(append([]Target{}, listed...), r.ordered...)
}

// listedElsewhere is the known server, other than target itself, on target's port and host, the zero Target when
// there is none. A host is the same when it is spelled the same (hostKey: letter case, a trailing dot and an IPv4-mapped
// address aside) or when one of its addresses is among those the session will dial: the known servers on the chosen
// port named by a host name are resolved as the target's is (resolve false: none), at most knownLookups at once and
// each within knownWait, so that no slow name takes the time of the others. A name that does not exist is compared by
// its spelling only; one that could not be resolved for any other reason (a timeout, SERVFAIL) may be this host, and
// is errKnownUnresolved: the chosen port is then refused for now (fail closed).
func (r *Relay) listedElsewhere(ctx context.Context, known []Target, target Target, dialled []netip.Addr, resolve bool) (Target, error) {
	var names []Target
	for _, other := range known {
		if other.ID == target.ID || other.port() != target.port() {
			continue
		}
		if hostKey(other.Host) == hostKey(target.Host) {
			return other, nil
		}
		if addr, err := netip.ParseAddr(other.Host); err == nil {
			if slices.Contains(dialled, addr.Unmap().WithZone("")) {
				return other, nil
			}
		} else if resolve && len(dialled) > 0 {
			names = append(names, other)
		}
	}
	return r.resolvedElsewhere(ctx, names, dialled)
}

// resolvedElsewhere resolves the known servers named in names, in parallel, and returns the first (in their order)
// with an address among dialled; errKnownUnresolved when none has one and one could not be resolved for a reason that
// may pass.
func (r *Relay) resolvedElsewhere(ctx context.Context, names []Target, dialled []netip.Addr) (Target, error) {
	total := knownTotalWait
	if r.knownWait > 0 {
		total = 2 * r.knownWait
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	found := make([]error, len(names))
	matches := make([]bool, len(names))
	var wg sync.WaitGroup
	slots := make(chan struct{}, knownLookups)
	for i, other := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				found[i] = ctx.Err()
				return
			}
			defer func() { <-slots }()
			matches[i], found[i] = r.knownReaches(ctx, other.Host, dialled)
		}()
	}
	wg.Wait()
	var failed error
	for i, other := range names {
		if matches[i] {
			return other, nil
		}
		if found[i] != nil && failed == nil {
			r.logger.Warn("chosen port known server unresolved", "server_id", other.ID, "err", found[i].Error())
			failed = errKnownUnresolved
		}
	}
	return Target{}, failed
}

// knownReaches resolves host within knownWait and reports whether one of its addresses is among dialled. A name that
// does not exist has none and is no error; any other failure is.
func (r *Relay) knownReaches(ctx context.Context, host string, dialled []netip.Addr) (bool, error) {
	wait := r.knownWait
	if wait <= 0 {
		wait = resolveWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	addresses, err := lookupWith(ctx, strings.TrimSuffix(host, "."), r.knownResolver())
	if err != nil {
		if notFound(err) {
			return false, nil
		}
		return false, err
	}
	return slices.ContainsFunc(addresses, func(addr netip.Addr) bool { return slices.Contains(dialled, addr) }), nil
}

// knownResolver resolves the known servers' names: strictly (strictResolverDialling); a test's knownNet, or the
// resolver a test set with SetResolver.
func (r *Relay) knownResolver() Resolver {
	resolver := r.knownNet
	if resolver == nil && r.resolve != nil {
		return r.resolve
	}
	if resolver == nil {
		resolver = strictSystemResolver
	}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		return lookupKnownName(ctx, resolver.LookupNetIP, host)
	}
}

// familyLookup resolves host for network ("ip", "ip4" or "ip6"): net.Resolver.LookupNetIP, or a test's.
type familyLookup func(ctx context.Context, network, host string) ([]netip.Addr, error)

// lookupKnownName resolves a known server's name: one lookup of both families, as the system's own (it walks the
// search list as far as the first name with an address, and the hosts file, exactly as dialling would), and only when
// that answers "not found" a lookup of each family apart. "Not found" is the one answer of a combined lookup that
// cannot be taken as it is: Go's resolver answers it with the error of whichever family's answer came last, so a
// SERVFAIL for one family and no data for the other came back as "not found" when the no-data answer arrived second,
// and a name whose addresses could not be asked passed for one without any. Asked apart, each family says for itself
// (every name of the search list was walked for both anyway, since none had an address); the name is not found only
// when neither family failed for another reason. Not covered: Go's resolver treats REFUSED, NOTIMP, FORMERR and a
// lame referral as non-temporary, so they do not stop the search-list walk, and a later NXDOMAIN for the bare name
// replaces them; such a name counts as not found here as it does for dialling (GUIDE, known limit).
func lookupKnownName(ctx context.Context, lookup familyLookup, host string) ([]netip.Addr, error) {
	addresses, err := lookup(ctx, "ip", host)
	if err == nil || !notFound(err) {
		return addresses, err
	}
	type answer struct {
		addresses []netip.Addr
		err       error
	}
	six := make(chan answer, 1)
	go func() {
		found, err := lookup(ctx, "ip6", host)
		six <- answer{found, err}
	}()
	four, fourErr := lookup(ctx, "ip4", host)
	v6 := <-six
	switch {
	case fourErr != nil && !notFound(fourErr):
		return nil, fourErr
	case v6.err != nil && !notFound(v6.err):
		return nil, v6.err
	case len(four)+len(v6.addresses) == 0:
		return nil, err
	}
	return append(four, v6.addresses...), nil
}

// errNoSuitableAddress is the text of the *net.AddrError a lookup of one family answers for a name the hosts file
// gives only addresses of the other family: that family has no data, as with DNS's NODATA.
const errNoSuitableAddress = "no suitable address found"

// notFound: err says the name, or an address of the family asked for, does not exist (DNS's NXDOMAIN or NODATA, or a
// hosts file entry of the other family only).
func notFound(err error) bool {
	var dns *net.DNSError
	var addr *net.AddrError
	return errors.As(err, &dns) && dns.IsNotFound || errors.As(err, &addr) && addr.Err == errNoSuitableAddress
}

// hostKey is how a host is spelled for comparing: an IP address unmapped and without a zone, a name in lower case
// without a trailing dot.
func hostKey(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().WithZone("").String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
