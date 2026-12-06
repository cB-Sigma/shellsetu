package mesh

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// Discovery (docs/GUIDE.md, "Servers found in the mesh"): the servers are read from the mesh instead of SSH_TARGETS or the
// access service: NetBird's peers in the groups NETBIRD_TARGET_GROUPS names, or the Tailscale nodes that carry one of
// the tags TAILSCALE_TARGET_TAGS names. It is a source, like SSH_TARGETS, never a decision: every server it lists
// still goes through the gate it belongs to (Filter for the list, Check for a ticket and a session), and a Source is
// only made from its gate (NetBird.Discover, Tailscale.Discover).

// Source lists the servers found in the mesh.
type Source interface {
	// Name is the provider ("netbird", "tailscale"), as the gate's.
	Name() string
	// Targets lists the servers, from a list at most MESH_CACHE_TTL old. An error refuses the whole list: a list that
	// could not be read is never shown partial or empty.
	Targets(ctx context.Context, who accessapi.Person) ([]Target, error)
	// Lookup finds the server with that ID in a list at most CheckReuse old (and no older than the latest one
	// read): false when that list no longer holds it. An error means no list could be read.
	Lookup(ctx context.Context, who accessapi.Person, id string) (Target, bool, error)
}

// The prefixes of the IDs of the servers found in the mesh: never addr:, which names a personal connection.
const (
	NetBirdIDPrefix   = "nb:"
	TailscaleIDPrefix = "ts:"
)

// nodeID is what a NetBird peer ID or a Tailscale stable node ID may look like to become a target's ID.
var nodeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// shownLabel is what a name shown for a server may be: a DNS label.
var shownLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$`)

// shownName is the first of candidates whose first DNS label is a plain label (a NetBird dns_label such as
// web.netbird.cloud gives web), else fallback. A host name a device chose for itself ("Ada's laptop") is not shown.
func shownName(fallback string, candidates ...string) string {
	for _, candidate := range candidates {
		label, _, _ := strings.Cut(candidate, ".")
		if shownLabel.MatchString(label) {
			return strings.ToLower(label)
		}
	}
	return fallback
}

// sortTargets orders a discovered list by name, then ID: the mesh's own order is none.
func sortTargets(ts []Target) {
	slices.SortFunc(ts, func(a, b Target) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
}

// find is the target with that ID in ts.
func find(ts []Target, id string) (Target, bool) {
	for _, t := range ts {
		if t.ID == id {
			return t, true
		}
	}
	return Target{}, false
}

// NetBirdDiscovery lists NetBird's peers in the target groups. It reads nothing of its own: the peers come from the
// gate's reads, the host list's (at most MESH_CACHE_TTL old) for the list and a decision's (at most CheckReuse old,
// shared with the gate's Check) for a ticket, with the gate's token and budget.
type NetBirdDiscovery struct {
	gate   *NetBird
	groups map[string]bool
	// unmatched warns about target groups no peer is in.
	unmatched unmatchedLog
}

// Discover makes the gate a source too: the peers in groups (group IDs). It must be called before the gate is first
// asked anything.
func (n *NetBird) Discover(groups []string) (*NetBirdDiscovery, error) {
	if len(groups) == 0 {
		return nil, errors.New("discovery needs at least one NetBird group ID")
	}
	d := &NetBirdDiscovery{gate: n, groups: map[string]bool{}}
	for _, group := range groups {
		if !nodeID.MatchString(group) {
			return nil, fmt.Errorf("%q is not a NetBird group ID", group)
		}
		d.groups[group] = true
	}
	n.listed = true
	n.cache.order, n.recent.order = &n.order, &n.order
	return d, nil
}

// Name is the provider.
func (d *NetBirdDiscovery) Name() string { return NetBirdName }

// Targets lists the peers in the target groups, from the host list's read.
func (d *NetBirdDiscovery) Targets(ctx context.Context, who accessapi.Person) ([]Target, error) {
	ctx, cancel := context.WithTimeout(forPerson(ctx, who), CheckWait)
	defer cancel()
	s, err := d.gate.cached(ctx)
	if err != nil {
		return nil, err
	}
	return d.listed(s), nil
}

// Lookup finds a peer in the target groups, from a decision's read (the one the gate's Check then uses).
func (d *NetBirdDiscovery) Lookup(ctx context.Context, who accessapi.Person, id string) (Target, bool, error) {
	if !strings.HasPrefix(id, NetBirdIDPrefix) {
		return Target{}, false, nil
	}
	ctx, cancel := context.WithTimeout(forPerson(ctx, who), CheckWait)
	defer cancel()
	s, err := d.gate.shared(ctx)
	if err != nil {
		return Target{}, false, err
	}
	t, ok := find(d.listed(s), id)
	return t, ok, nil
}

// listed are the peers of the snapshot in a target group, each at its NetBird IP address.
func (d *NetBirdDiscovery) listed(s *snapshot) []Target {
	var ts []Target
	matched := map[string]bool{}
	for _, peer := range s.peers {
		if !d.inTargetGroup(peer, matched) || !nodeID.MatchString(peer.ID) {
			continue
		}
		addr, err := netip.ParseAddr(peer.IP)
		if err != nil || addr.Zone() != "" {
			continue
		}
		ts = append(ts, Target{
			ID: NetBirdIDPrefix + peer.ID, Name: shownName(peer.ID, peer.DNSLabel, peer.Name, peer.Hostname), Host: addr.Unmap().String(),
		})
	}
	d.unmatched.note(d.gate.logger, NetBirdName, d.groups, matched)
	sortTargets(ts)
	return ts
}

// inTargetGroup: the peer is in a target group; each target group it is in is added to matched.
func (d *NetBirdDiscovery) inTargetGroup(peer nbPeer, matched map[string]bool) bool {
	in := false
	for _, group := range peer.Groups {
		if d.groups[group.ID] {
			matched[group.ID], in = true, true
		}
	}
	return in
}

// TailscaleDiscovery lists the tailnet's nodes that carry a target tag, from tailscaled's status (GET
// /localapi/v0/status, with its peers), read through the gate's socket: at most MESH_CACHE_TTL old for the list, at
// most CheckReuse old for a ticket, one read at a time, from one cache so that both answer from the latest one.
type TailscaleDiscovery struct {
	gate *Tailscale
	tags map[string]bool
	list *cache
	// unmatched warns about target tags no node carries.
	unmatched unmatchedLog
}

// tailscaleTag is a tag as the tailnet policy names it.
var tailscaleTag = regexp.MustCompile(`^tag:[A-Za-z][A-Za-z0-9-]{0,79}$`)

// ValidTag reports whether tag is a tag as the tailnet policy names it (tag:prod).
func ValidTag(tag string) bool { return tailscaleTag.MatchString(tag) }

// peersKey is the list in the discovery's cache.
const peersKey = "peers"

// Discover makes the gate a source too: the nodes that carry one of tags (tag:name), listed from a status at most
// cacheTTL old.
func (t *Tailscale) Discover(tags []string, cacheTTL time.Duration) (*TailscaleDiscovery, error) {
	if len(tags) == 0 {
		return nil, errors.New("discovery needs at least one Tailscale tag")
	}
	d := &TailscaleDiscovery{gate: t, tags: map[string]bool{}, list: &cache{ttl: max(cacheTTL, 0), now: t.now}}
	for _, tag := range tags {
		if !ValidTag(tag) {
			return nil, fmt.Errorf("%q is not a tag such as tag:prod", tag)
		}
		d.tags[tag] = true
	}
	return d, nil
}

// Name is the provider.
func (d *TailscaleDiscovery) Name() string { return TailscaleName }

// Targets lists the tagged nodes from a status at most MESH_CACHE_TTL old.
func (d *TailscaleDiscovery) Targets(ctx context.Context, who accessapi.Person) ([]Target, error) {
	return d.read(ctx, who, d.list.ttl)
}

// Lookup finds a tagged node in a status at most CheckReuse old.
func (d *TailscaleDiscovery) Lookup(ctx context.Context, who accessapi.Person, id string) (Target, bool, error) {
	if !strings.HasPrefix(id, TailscaleIDPrefix) {
		return Target{}, false, nil
	}
	ts, err := d.read(ctx, who, CheckReuse)
	if err != nil {
		return Target{}, false, err
	}
	t, ok := find(ts, id)
	return t, ok, nil
}

// read is the list at most maxAge old; a read it starts is one of the person's questions (Tailscale.admit).
func (d *TailscaleDiscovery) read(ctx context.Context, who accessapi.Person, maxAge time.Duration) ([]Target, error) {
	ctx, cancel := context.WithTimeout(ctx, CheckWait)
	defer cancel()
	admit := func() error { return d.gate.admit(who) }
	value, err := d.list.getWithin(ctx, peersKey, maxAge, admit, func(ctx context.Context) (any, error) {
		peers, err := d.gate.api.peers(ctx)
		if err != nil {
			return nil, err
		}
		return d.listed(peers), nil
	})
	if err != nil {
		return nil, err
	}
	return value.([]Target), nil
}

// listed are the nodes of this tailnet (not shared in from another) that carry a target tag, each at its first
// Tailscale IPv4 address (else its first IPv6 one).
func (d *TailscaleDiscovery) listed(peers []*tsPeer) []Target {
	var ts []Target
	matched := map[string]bool{}
	for _, peer := range peers {
		if peer.sharedIn() || !d.tagged(peer, matched) || !nodeID.MatchString(peer.ID) {
			continue
		}
		addr, ok := dialAddress(peer.TailscaleIPs)
		if !ok {
			continue
		}
		ts = append(ts, Target{ID: TailscaleIDPrefix + peer.ID, Name: shownName(peer.ID, peer.DNSName, peer.HostName), Host: addr.String()})
	}
	d.unmatched.note(d.gate.logger, TailscaleName, d.tags, matched)
	sortTargets(ts)
	return ts
}

// tagged: the node carries a target tag; each target tag it carries is added to matched.
func (d *TailscaleDiscovery) tagged(peer *tsPeer, matched map[string]bool) bool {
	has := false
	for _, tag := range peer.Tags {
		if d.tags[tag] {
			matched[tag], has = true, true
		}
	}
	return has
}

// unmatchedLog warns when the configured groups or tags that match nothing in a list read from the mesh change (a
// typo, a group emptied, a tag dropped): once per change, never once per request, and not while every one matches.
type unmatchedLog struct {
	mu   sync.Mutex
	last string
}

// note compares configured with matched in one list read.
func (u *unmatchedLog) note(logger *slog.Logger, provider string, configured, matched map[string]bool) {
	var missing []string
	for name := range configured {
		if !matched[name] {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	text := strings.Join(missing, ",")
	u.mu.Lock()
	changed := text != u.last
	u.last = text
	u.mu.Unlock()
	if changed && text != "" {
		logger.Warn("mesh discovery target unmatched", keyProvider, provider, "unmatched", text)
	}
}

// dialAddress is the first IPv4 address of ips, else the first IPv6 one.
func dialAddress(ips []string) (netip.Addr, bool) {
	var v6 netip.Addr
	for _, text := range ips {
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			return addr, true
		}
		if !v6.IsValid() {
			v6 = addr
		}
	}
	return v6, v6.IsValid()
}
