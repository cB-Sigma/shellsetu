package mesh

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// NetBirdName is the NetBird gate's provider name, in its log lines.
const NetBirdName = "netbird"

// NetBirdOptions configures a NetBird gate (config.Mesh, config.NetBird).
type NetBirdOptions struct {
	// APIURL is the management API's origin (https; http only to a loopback address).
	APIURL string
	// Token returns the service user's access token. A function, so the value sits in no struct that could be printed.
	Token func() string
	// UserMode: any peer of the person's NetBird user counts as their device (NETBIRD_DEVICE=user), not only the one
	// at the client address. Weaker; an explicit choice.
	UserMode bool
	// ServerGroups are the group IDs whose peers are servers.
	ServerGroups []string
	// CacheTTL is how old an answer the host list may use; 0 caches nothing.
	CacheTTL time.Duration
	// RatePerMinute is the relay's own request budget.
	RatePerMinute int
	Logger        *slog.Logger
	// Client makes the requests; nil means one that follows no redirect, with an 8-second timeout.
	Client *http.Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// NetBird is the gate that asks NetBird's management API, as an access service backed by NetBird would, for each
// decision:
//
//  1. the device: the peer at the client address (DEVICE_UNKNOWN when there is none, or its login has expired or
//     waits for approval);
//  2. its owner: the peer's NetBird user, whose e-mail address must be the sign-in's identity (SameIdentity), and a
//     person (no service user, not blocked) (IDENTITY_MISMATCH otherwise);
//  3. the server: the target's address must be the IP address of a peer in one of the server groups (NOT_A_SERVER
//     otherwise, a DNS name included: the gate cannot vouch for what a name resolves to);
//  4. the reach: that peer must be among the device's accessible peers, which NetBird computes from its own
//     policies (NOT_REACHABLE otherwise). The relay evaluates no policy itself.
//
// In user mode, 1 and 2 become: the NetBird user whose e-mail address is the sign-in's identity, and that user's
// peers; 4 holds when any of them may reach the server.
//
// Check reads the peers, the users and each device's reach at most CheckReuse old (one read shared by the questions
// of those seconds: a ticket and its session's opening cost one read, not two); Recheck reads everything at the
// moment of the question; only Filter (the host list) uses answers up to CacheTTL old, and asks each device once per
// list whatever CacheTTL is.
//
// The request budget (RatePerMinute) is shared: half of it is kept for the rechecks of running sessions, which
// tickets, sessions opening and host lists cannot spend, and the reads one person's questions start are charged to
// them, at most PersonPerMinute requests a minute (load). A decision asks at most MaxDevicesAsked of the person's
// devices, always the same ones (sortDevices).
type NetBird struct {
	api      *netBirdAPI
	userMode bool
	groups   map[string]bool
	cache    *cache
	// recent is the peers and users that Check and CheckDevice share for CheckReuse, and each device's reach.
	recent *cache
	logger *slog.Logger
	now    func() time.Time
	rate   int
	// listed is set by Discover: every successful read of the peers is then kept by both caches (cache.offer), the
	// read that started last winning (reads), so that the host list and a ticket never answer from a list older than
	// the latest one read.
	listed bool
	// order numbers the reads of the peers and users while listed, and keeps the newest applied (cache.order):
	// shared by cache and recent.
	order readOrder
	// budgetLog and tokenLog keep the two warnings to one a minute.
	budgetLog throttle
	tokenLog  throttle
}

// NewNetBird returns the gate. It makes no request until it is asked something. An APIURL that is not an https
// origin (or http to a loopback address) is an error: the token is sent nowhere else.
func NewNetBird(options NetBirdOptions) (*NetBird, error) {
	origin, err := url.Parse(options.APIURL)
	if err != nil || !allowedOrigin(origin) || origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("the NetBird API URL must be an https origin (http only to a loopback address)")
	}
	if options.Token == nil || options.Token() == "" {
		return nil, errors.New("the NetBird API token is not set")
	}
	if options.Client == nil {
		options.Client = newHTTPClient()
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.RatePerMinute < 1 {
		options.RatePerMinute = 100
	}
	gate := &NetBird{
		userMode:  options.UserMode,
		groups:    map[string]bool{},
		cache:     &cache{ttl: options.CacheTTL, now: options.Now},
		recent:    &cache{ttl: CheckReuse, now: options.Now},
		logger:    options.Logger,
		now:       options.Now,
		rate:      options.RatePerMinute,
		budgetLog: throttle{every: time.Minute},
		tokenLog:  throttle{every: time.Minute},
	}
	for _, group := range options.ServerGroups {
		gate.groups[group] = true
	}
	gate.api = &netBirdAPI{
		origin: &url.URL{Scheme: origin.Scheme, Host: origin.Host},
		token:  options.Token, client: options.Client, budget: newBucket(options.RatePerMinute, options.Now),
		reserve:    ReserveFor(options.RatePerMinute),
		people:     &personLimit{perMinute: PersonPerMinute, now: options.Now},
		overBudget: gate.overBudget, tokenRefused: gate.tokenRefused,
	}
	return gate, nil
}

// keyProvider is the log field that names the mesh.
const keyProvider = "provider"

// errSameAddress: NetBird lists two peers at one address, an answer that decides nothing.
var errSameAddress = fmt.Errorf("%w: more than one peer has the same address", ErrUnavailable)

// errSameEmail: more than one NetBird user has the sign-in's e-mail address, so which one is the person is unknown.
var errSameEmail = fmt.Errorf("%w: more than one NetBird user has that e-mail address", ErrUnavailable)

// errPersonOverBudget: the questions of this person cost PersonPerMinute requests in the last minute.
var errPersonOverBudget error = personal("this person asked too often; try again in a minute")

// errDevicesUnasked: none of the devices asked reaches the server, and the person has more than MaxDevicesAsked.
var errDevicesUnasked error = personal("the person has more devices than are asked about")

// errTooManyPeers: user mode, the person's NetBird user has more than maxUserPeers peers logged in.
var errTooManyPeers error = personal(fmt.Sprintf("the person has more than %d peers", maxUserPeers))

// The sharing of the request budget (docs/GUIDE.md, "Mesh access check (NetBird)", "Capacity").
const (
	// CheckReuse is how old the answers a Check reads may be: the peers and users, and a device's reach (so that a
	// ticket and its session's opening, seconds apart, cost one question, not two).
	CheckReuse = 5 * time.Second
	// PersonPerMinute is how many API requests one person's questions (tickets, sessions opening, host lists,
	// certificates) may cost a minute: a session in peer mode costs one to three, so this leaves room for ten or more.
	PersonPerMinute = 30
	// MaxDevicesAsked bounds the devices one decision asks about (user mode: a person's peers). When none of those
	// asked reaches the server and more were left, the answer is unavailable, never a "no".
	MaxDevicesAsked = 8
	// recheckWorkers is how many devices a recheck round asks at the same time.
	recheckWorkers = 4
)

// ReserveFor is the part of a budget of perMinute that only rechecks may spend: half of it.
func ReserveFor(perMinute int) float64 { return float64(perMinute / 2) }

// Name is the provider.
func (n *NetBird) Name() string { return NetBirdName }

func (n *NetBird) overBudget() {
	if n.budgetLog.allow(n.now()) {
		n.logger.Warn("mesh rate limit reached", keyProvider, NetBirdName, "budget", n.rate)
	}
}

func (n *NetBird) tokenRefused(status int) {
	if n.tokenLog.allow(n.now()) {
		n.logger.Error("mesh token refused", keyProvider, NetBirdName, "status", status)
	}
}

// snapshot is what one decision reads: the peers, the users by ID, and how many users have each e-mail address
// (foldASCII).
type snapshot struct {
	peers  []nbPeer
	users  map[string]nbUser
	emails map[string]int
}

// reachOf returns the peers the peer with that ID may connect to: asked live, or from the cache for the host list.
type reachOf func(ctx context.Context, id string) ([]nbReachable, error)

// fresh reads the peers and the users from the API now.
func (n *NetBird) fresh(ctx context.Context) (*snapshot, error) {
	read := n.cache.nextRead()
	peers, users, err := n.api.peersAndUsers(ctx)
	if err != nil {
		return nil, err
	}
	s := &snapshot{peers: peers, users: make(map[string]nbUser, len(users)), emails: make(map[string]int, len(users))}
	for _, user := range users {
		s.users[user.ID] = user
		if user.Email != "" {
			s.emails[foldASCII(user.Email)]++
		}
	}
	if n.listed {
		n.offerSnapshot(s, read)
	}
	return s, nil
}

// offerSnapshot keeps a read of the peers and users in both caches, unless a read that started later was applied: the
// number is applied once for both, and each cache refuses it too once a later one is (cache.offer).
func (n *NetBird) offerSnapshot(s *snapshot, read uint64) {
	if !n.order.apply(snapshotKey, read) {
		return
	}
	n.cache.offer(snapshotKey, s, read)
	n.recent.offer(snapshotKey, s, read)
}

// load is from's answer for key, a load of cost requests when there is none young enough. The person whose question
// (ctx, forPerson) would start the load is charged for it before it is shared: over their limit, they alone are
// refused and no load starts. Those who wait on a load someone else started are not charged for it, and are never
// handed another person's limit. When the relay's own budget then refuses the load, nothing was sent, and the person
// is given back what they were charged (the relay's budget is still taken only when the request is sent, so neither
// is ever spent past its limit).
func (n *NetBird) load(ctx context.Context, from *cache, key string, cost float64, load func(context.Context) (any, error)) (any, error) {
	person, charged := ctx.Value(personKey{}).(string)
	admit := func() error {
		if charged && !n.api.people.allow(person, cost) {
			return errPersonOverBudget
		}
		return nil
	}
	return from.get(ctx, key, admit, func(loadCtx context.Context) (any, error) {
		value, err := load(loadCtx)
		if charged && errors.Is(err, errOverBudget) {
			n.api.people.refund(person, cost)
		}
		return value, err
	})
}

// snapshotFrom is from's peers and users.
func (n *NetBird) snapshotFrom(ctx context.Context, from *cache) (*snapshot, error) {
	value, err := n.load(ctx, from, snapshotKey, snapshotCost, func(ctx context.Context) (any, error) { return n.fresh(ctx) })
	if err != nil {
		return nil, err
	}
	return value.(*snapshot), nil
}

// reachFrom is from's reach of the device with that ID.
func (n *NetBird) reachFrom(ctx context.Context, from *cache, id string) ([]nbReachable, error) {
	value, err := n.load(ctx, from, "reach:"+id, 1, func(ctx context.Context) (any, error) { return n.api.accessible(ctx, id) })
	if err != nil {
		return nil, err
	}
	return value.([]nbReachable), nil
}

// snapshotKey is the peers and users in the caches.
const snapshotKey = "snapshot"

// shared is fresh at most CheckReuse old, one read at a time, for Check and CheckDevice.
func (n *NetBird) shared(ctx context.Context) (*snapshot, error) {
	return n.snapshotFrom(ctx, n.recent)
}

// freshReach is a device's reach at most CheckReuse old, for Check.
func (n *NetBird) freshReach(ctx context.Context, id string) ([]nbReachable, error) {
	return n.reachFrom(ctx, n.recent, id)
}

// cached is fresh at most CacheTTL old, for the host list.
func (n *NetBird) cached(ctx context.Context) (*snapshot, error) { return n.snapshotFrom(ctx, n.cache) }

func (n *NetBird) cachedReach(ctx context.Context, id string) ([]nbReachable, error) {
	return n.reachFrom(ctx, n.cache, id)
}

// Check decides about one target from answers at most CheckReuse old.
func (n *NetBird) Check(ctx context.Context, who accessapi.Person, t Target) error {
	ctx, cancel := context.WithTimeout(forPerson(ctx, who), CheckWait)
	defer cancel()
	s, devices, err := n.deviceOf(ctx, who)
	if err != nil {
		return err
	}
	return n.decide(ctx, s, devices, t, n.freshReach)
}

// CheckDevice decides about the device and its owner only (steps 1 and 2), for a certificate.
func (n *NetBird) CheckDevice(ctx context.Context, who accessapi.Person) error {
	ctx, cancel := context.WithTimeout(forPerson(ctx, who), CheckWait)
	defer cancel()
	_, _, err := n.deviceOf(ctx, who)
	return err
}

// deviceOf reads the shared snapshot and finds the person's devices in it.
func (n *NetBird) deviceOf(ctx context.Context, who accessapi.Person) (*snapshot, []nbPeer, error) {
	s, err := n.shared(ctx)
	if err != nil {
		return nil, nil, err
	}
	devices, err := n.devices(s, who)
	if err != nil {
		return nil, nil, err
	}
	return s, devices, nil
}

// Filter keeps the targets the device may reach, from answers at most CacheTTL old. A device NetBird does not know or
// that is someone else's refuses the whole list with that reason; a target it may not reach is left out, and so is
// one that none of the devices asked reaches when the person has more (errDevicesUnasked): a list grants nothing,
// and the ticket asks again.
func (n *NetBird) Filter(ctx context.Context, who accessapi.Person, ts []Target) ([]Target, error) {
	ctx, cancel := context.WithTimeout(forPerson(ctx, who), CheckWait)
	defer cancel()
	s, err := n.cached(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := n.devices(s, who)
	if err != nil {
		return nil, err
	}
	// Each device asked once for the whole list, whatever MESH_CACHE_TTL is.
	list := &roundReach{ask: n.cachedReach, asked: map[string]*entry{}}
	kept := make([]Target, 0, len(ts))
	for _, t := range ts {
		err := n.decide(ctx, s, devices, t, list.reach)
		var no *accessapi.Refused
		switch {
		case err == nil:
			kept = append(kept, t)
		case errors.As(err, &no), errors.Is(err, errDevicesUnasked):
			// Left out.
		default:
			return nil, err
		}
	}
	return kept, nil
}

// Recheck decides again about running sessions, everything read from the API now: the peers and users once, and each
// device's accessible peers once per round, recheckWorkers devices at a time. Each session is answered on its own: a
// device whose question fails leaves only the sessions that depend on it unanswered. The round's requests may spend
// the reserved part of the budget.
func (n *NetBird) Recheck(ctx context.Context, live []LiveRef) RecheckResult {
	if len(live) == 0 {
		return RecheckResult{}
	}
	ctx, cancel := context.WithTimeout(forRecheck(ctx), RecheckWait)
	defer cancel()
	s, err := n.fresh(ctx)
	if err != nil {
		return RecheckResult{Err: err}
	}
	round := &roundReach{ask: n.api.accessible, asked: map[string]*entry{}}
	answers := make([]error, len(live))
	forEach(len(live), recheckWorkers, func(i int) {
		answers[i] = n.recheckOne(ctx, s, live[i], round.reach)
	})
	return resultOf(live, answers)
}

// outranks: err is the round's more telling reason than first, the one kept so far. The first one is kept, but for
// one person's own (ErrPersonal), which a reason that is not gives way to: it says more about the mesh.
func outranks(err, first error) bool {
	return first == nil || errors.Is(first, ErrPersonal) && !errors.Is(err, ErrPersonal)
}

// roundReach asks each device's accessible peers at most once in a round, its answer or error shared by every
// session of that device, also while the question is under way.
type roundReach struct {
	ask reachOf

	mu    sync.Mutex
	asked map[string]*entry
}

func (r *roundReach) reach(ctx context.Context, id string) ([]nbReachable, error) {
	r.mu.Lock()
	found, ok := r.asked[id]
	if !ok {
		found = &entry{done: make(chan struct{})}
		r.asked[id] = found
	}
	r.mu.Unlock()
	if !ok {
		found.value, found.err = r.ask(ctx, id)
		close(found.done)
	}
	value, err := found.wait(ctx)
	if err != nil {
		return nil, err
	}
	return value.([]nbReachable), nil
}

func (n *NetBird) recheckOne(ctx context.Context, s *snapshot, session LiveRef, reach reachOf) error {
	devices, err := n.devices(s, session.Person)
	if err != nil {
		return err
	}
	return n.decide(ctx, s, devices, session.Target, reach)
}

// devices are the peers that stand for the person's device: the one at the client address (peer mode), or all of
// the person's NetBird user's peers (user mode).
func (n *NetBird) devices(s *snapshot, who accessapi.Person) ([]nbPeer, error) {
	if n.userMode {
		peers, err := s.peersOfPerson(who.Identity)
		sortDevices(peers, who.ClientAddress)
		return peers, err
	}
	device, err := s.peerAt(who.ClientAddress)
	if err != nil {
		return nil, err
	}
	if device.LoginExpired || device.ApprovalRequired {
		return nil, refused(ReasonDeviceUnknown)
	}
	owner, ok := s.users[device.UserID]
	if device.UserID == "" || !ok || !isPerson(owner) || !SameIdentity(who.Identity, owner.Email) {
		return nil, refused(ReasonIdentityMismatch)
	}
	// As in user mode: another NetBird user with the same address (another connector of the IdP, say) makes the
	// owner's address name nobody for sure.
	if s.emails[foldASCII(owner.Email)] > 1 {
		return nil, errSameEmail
	}
	return []nbPeer{device}, nil
}

// isPerson: a NetBird user that is a person who may use the network now. Only an active user is one: an invited,
// blocked or any other (future) status is not, nor a user waiting for approval.
func isPerson(user nbUser) bool {
	return user.Status == "active" && !user.IsServiceUser && !user.IsBlocked && !user.PendingApproval
}

// peerAt is the one peer at address. None: DEVICE_UNKNOWN. More than one: NetBird's answer is not usable.
func (s *snapshot) peerAt(address string) (nbPeer, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return nbPeer{}, refused(ReasonDeviceUnknown)
	}
	matches := s.peersAt(addr.Unmap())
	switch len(matches) {
	case 0:
		return nbPeer{}, refused(ReasonDeviceUnknown)
	case 1:
		return matches[0], nil
	}
	return nbPeer{}, errSameAddress
}

func (s *snapshot) peersAt(addr netip.Addr) []nbPeer {
	var matches []nbPeer
	for _, peer := range s.peers {
		if sameAddress(peer.IP, addr) || sameAddress(peer.IPv6, addr) {
			matches = append(matches, peer)
		}
	}
	return matches
}

// maxUserPeers bounds the peers of one person that user mode asks about.
const maxUserPeers = 32

// peersOfPerson: user mode. The NetBird user whose e-mail address is identity (none: DEVICE_UNKNOWN, as NetBird knows
// no device of theirs; a user that is no person: IDENTITY_MISMATCH), and that user's peers that are logged in.
func (s *snapshot) peersOfPerson(identity string) ([]nbPeer, error) {
	if identity == "" {
		return nil, refused(ReasonIdentityMismatch)
	}
	if s.emails[foldASCII(identity)] > 1 {
		return nil, errSameEmail
	}
	var owner *nbUser
	for _, user := range s.users {
		if SameIdentity(identity, user.Email) {
			owner = &user
		}
	}
	if owner == nil {
		return nil, refused(ReasonDeviceUnknown)
	}
	if !isPerson(*owner) {
		return nil, refused(ReasonIdentityMismatch)
	}
	var peers []nbPeer
	for _, peer := range s.peers {
		if peer.UserID == owner.ID && !peer.LoginExpired && !peer.ApprovalRequired {
			peers = append(peers, peer)
		}
	}
	switch {
	case len(peers) == 0:
		return nil, refused(ReasonDeviceUnknown)
	case len(peers) > maxUserPeers:
		return nil, errTooManyPeers
	}
	return peers, nil
}

// sortDevices puts a person's peers in an order that NetBird's answer does not decide, so that the same
// MaxDevicesAsked are asked each time: the peer at the client address first, then by ID.
func sortDevices(peers []nbPeer, client string) {
	addr, err := netip.ParseAddr(client)
	addr = addr.Unmap()
	rank := func(peer nbPeer) int {
		if err == nil && (sameAddress(peer.IP, addr) || sameAddress(peer.IPv6, addr)) {
			return 0
		}
		return 1
	}
	slices.SortFunc(peers, func(a, b nbPeer) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.ID, b.ID))
	})
}

// decide says whether one of devices may reach the target.
func (n *NetBird) decide(ctx context.Context, s *snapshot, devices []nbPeer, t Target, reach reachOf) error {
	server, addr, err := n.server(s, t)
	if err != nil {
		return err
	}
	// A device whose question failed decides nothing: another one may still be answered as reaching the server, and
	// only when none is, the failure is the answer (never a "no" that was not given). The same holds for the devices
	// past MaxDevicesAsked, which are not asked; a question that failed is the more telling answer.
	var failed, unasked error
	if len(devices) > MaxDevicesAsked {
		devices, unasked = devices[:MaxDevicesAsked], errDevicesUnasked
	}
	for _, device := range devices {
		reachable, err := reach(ctx, device.ID)
		if err != nil {
			failed = cmp.Or(failed, err)
			continue
		}
		if reaches(reachable, server.ID, addr) {
			return nil
		}
	}
	if failed = cmp.Or(failed, unasked); failed != nil {
		return failed
	}
	return refused(ReasonNotReachable)
}

// reaches: the server peer, at addr, is among reachable.
func reaches(reachable []nbReachable, server string, addr netip.Addr) bool {
	for _, peer := range reachable {
		if peer.ID == server && (sameAddress(peer.IP, addr) || sameAddress(peer.IPv6, addr)) {
			return true
		}
	}
	return false
}

// server is the peer the target is, and its address: the target's host must be the IP address of exactly one peer, in
// one of the server groups, that is logged in.
func (n *NetBird) server(s *snapshot, t Target) (nbPeer, netip.Addr, error) {
	addr, err := netip.ParseAddr(t.Host)
	if err != nil || addr.Zone() != "" {
		return nbPeer{}, netip.Addr{}, refused(ReasonNotAServer)
	}
	addr = addr.Unmap()
	matches := s.peersAt(addr)
	switch {
	case len(matches) == 0:
		return nbPeer{}, addr, refused(ReasonNotAServer)
	case len(matches) > 1:
		return nbPeer{}, addr, errSameAddress
	}
	server := matches[0]
	if !n.inServerGroup(server) {
		return nbPeer{}, addr, refused(ReasonNotAServer)
	}
	if server.LoginExpired || server.ApprovalRequired {
		return nbPeer{}, addr, refused(ReasonNotReachable)
	}
	return server, addr, nil
}

func (n *NetBird) inServerGroup(peer nbPeer) bool {
	for _, group := range peer.Groups {
		if n.groups[group.ID] {
			return true
		}
	}
	return false
}

// sameAddress: text is an IP address (NetBird writes them bare) equal to addr.
func sameAddress(text string, addr netip.Addr) bool {
	parsed, err := netip.ParseAddr(text)
	return err == nil && parsed.Unmap() == addr
}
