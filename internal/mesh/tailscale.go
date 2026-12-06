package mesh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// TailscaleName is the Tailscale gate's provider name, in its log lines.
const TailscaleName = "tailscale"

// TailscaleOptions configures a Tailscale gate (config.Mesh, config.Tailscale).
type TailscaleOptions struct {
	// Socket is the path of the LocalAPI socket of the tailscaled running beside the relay.
	Socket string
	// Capability is the app capability the tailnet policy grants, from people to the relay's node, naming the
	// servers they may reach (docs/GUIDE.md, "Mesh access check (Tailscale)"), e.g. example.com/cap/shellsetu.
	Capability string
	// RequestTimeout bounds one LocalAPI request; 0 means CheckWait.
	RequestTimeout time.Duration
	Logger         *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Tailscale is the gate that asks the tailscaled beside the relay (its LocalAPI, which answers from the network map
// the coordination server sent it). First, tailscaled must be running (it has a network map; otherwise nothing it
// says decides anything). Then, for each decision:
//
//  1. the device: WhoIs(client address) must be a node that has that address as its own (DEVICE_UNKNOWN when there is
//     none, or its key has expired);
//  2. its owner: a person, not a tagged node and not one shared in from another tailnet, whose login name is the
//     sign-in's identity (SameIdentity) (IDENTITY_MISMATCH otherwise);
//  3. the server: WhoIs(target address) must be a node of this tailnet that has that address as its own
//     (NOT_A_SERVER otherwise, a DNS name and a shared-in node included); a server whose key has expired is
//     NOT_REACHABLE;
//  4. the reach: the app capability the device has towards the relay (WhoIs CapMap, computed by the coordination
//     server from the policy's grants) must name the server, by one of its addresses or one of its tags
//     (NOT_REACHABLE otherwise). The relay evaluates no policy itself: it only reads the grants' lists.
//
// The capability's value is one JSON object per grant, exactly {"targets": ["100.101.102.103", "tag:prod"]}: IP
// addresses (no networks, no DNS names) and tags (tailscale_grant.go). A value of any other shape makes the answer
// unusable (ErrUnavailable), never a narrower or wider one.
//
// Every question is asked at the moment of the decision, the host list's included: the LocalAPI is local and costs
// no API budget, so nothing is cached past one decision or one recheck round, in which each address is asked once.
type Tailscale struct {
	api        *localAPI
	capability string
	logger     *slog.Logger
	now        func() time.Time
	people     *personLimit
	// loopback says once that the client address is a loopback one (tailscaled in userspace networking).
	loopback sync.Once
}

// tsWorkers is how many LocalAPI questions one host list or one recheck round asks at the same time.
const tsWorkers = 8

// NewTailscale returns the gate. It makes no request until it is asked something, so tailscaled need not be up yet.
func NewTailscale(options TailscaleOptions) (*Tailscale, error) {
	if options.Socket == "" {
		return nil, errors.New("the Tailscale LocalAPI socket is not set")
	}
	if problem := CapabilityProblem(options.Capability); problem != "" {
		return nil, errors.New("the Tailscale capability " + problem)
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.RequestTimeout <= 0 || options.RequestTimeout > CheckWait {
		options.RequestTimeout = CheckWait
	}
	return &Tailscale{
		api: newLocalAPI(options.Socket, options.RequestTimeout), capability: options.Capability, logger: options.Logger, now: options.Now,
		people: &personLimit{perMinute: PersonPerMinute, now: options.Now},
	}, nil
}

// Name is the provider.
func (t *Tailscale) Name() string { return TailscaleName }

// tsRound is what one decision, one host list or one recheck round has asked tailscaled: whether it runs, asked
// once, and each address's WhoIs, asked once, its answer or error shared by everyone who needs it, also while the
// question is under way.
type tsRound struct {
	api *localAPI

	mu    sync.Mutex
	asked map[string]*entry
	// asking is the state question under way for the 404s that arrived before it started; waiting is the next one,
	// shared by the 404s that arrived since, and asked once asking is over.
	asking, waiting *entry
}

func (t *Tailscale) round() *tsRound { return &tsRound{api: t.api, asked: map[string]*entry{}} }

// once asks load for key the first time, and gives every caller its answer.
func (r *tsRound) once(ctx context.Context, key string, load func(context.Context) (any, error)) (any, error) {
	r.mu.Lock()
	if found, ok := r.asked[key]; ok {
		r.mu.Unlock()
		value, err := found.wait(ctx)
		if err != nil && !errors.Is(err, ErrUnavailable) && !errors.Is(err, errNoNode) {
			err = fmt.Errorf("%w: %s", ErrUnavailable, describeLocal(err))
		}
		return value, err
	}
	loading := &entry{done: make(chan struct{})}
	r.asked[key] = loading
	r.mu.Unlock()
	loading.value, loading.err = load(ctx)
	close(loading.done)
	return loading.value, loading.err
}

// shared is the answer of a question someone else asked: their error as it is, or, when this caller stopped waiting,
// no answer.
func shared(err error) error {
	if err != nil && !errors.Is(err, ErrUnavailable) {
		return fmt.Errorf("%w: %s", ErrUnavailable, describeLocal(err))
	}
	return err
}

// stillRunning asks tailscaled's state again for a 404 that has just arrived, never from the round's memo: by a
// question that starts after the 404 arrived, shared with the other 404s that arrived before it started. While one is
// under way, the 404s arriving meanwhile wait for it to end and share the next.
func (r *tsRound) stillRunning(ctx context.Context) error {
	r.mu.Lock()
	switch {
	case r.waiting != nil:
		next := r.waiting
		r.mu.Unlock()
		_, err := next.wait(ctx)
		return shared(err)
	case r.asking == nil:
		mine := &entry{done: make(chan struct{})}
		r.asking = mine
		r.mu.Unlock()
		return r.askState(ctx, mine)
	}
	mine, before := &entry{done: make(chan struct{})}, r.asking
	r.waiting = mine
	r.mu.Unlock()
	_, _ = before.wait(ctx)
	r.mu.Lock()
	r.asking, r.waiting = mine, nil
	r.mu.Unlock()
	return r.askState(ctx, mine)
}

// askState asks the state for the question question, and gives its answer to those who share it.
func (r *tsRound) askState(ctx context.Context, question *entry) error {
	question.err = r.api.running(ctx)
	r.mu.Lock()
	if r.asking == question {
		r.asking = nil
	}
	r.mu.Unlock()
	close(question.done)
	return question.err
}

// whois is WhoIs(addr), believed only from a running tailscaled: a 404 from one with no network map is no answer.
// The state is asked once a round before the first WhoIs, and again before a 404 is believed (stillRunning):
// tailscaled may have restarted or been logged out while the round was under way, and a 404 it gives then would cut
// everyone.
//
// What this does not catch: a tailscaled that loses its map and gets a new one, Running again, all between the 404 and
// the state asked after it (a restart completed within those milliseconds). The 404 then reads as a refusal. Nothing in
// the status tells one map from the next; such a refusal is one ticket or one session, and asking again answers it.
func (r *tsRound) whois(ctx context.Context, addr netip.Addr) (*tsWhoIs, error) {
	if _, err := r.once(ctx, "running", func(ctx context.Context) (any, error) { return nil, r.api.running(ctx) }); err != nil {
		return nil, err
	}
	value, err := r.once(ctx, "whois:"+addr.String(), func(ctx context.Context) (any, error) {
		answer, err := r.api.whois(ctx, addr)
		if errors.Is(err, errNoNode) {
			if stopped := r.stillRunning(ctx); stopped != nil {
				return nil, stopped
			}
		}
		return answer, err
	})
	if err != nil {
		return nil, err
	}
	return value.(*tsWhoIs), nil
}

// admit spends one of the person's questions (personLimit, as NetBird's: it keeps one person from keeping tailscaled
// busy).
func (t *Tailscale) admit(who accessapi.Person) error {
	if !t.people.allow(who.Email, 1) {
		return errPersonOverBudget
	}
	return nil
}

// Check decides about one target, asking tailscaled now. The zero Target asks about the device alone (CheckDevice).
func (t *Tailscale) Check(ctx context.Context, who accessapi.Person, target Target) error {
	if target == (Target{}) {
		return t.CheckDevice(ctx, who)
	}
	if err := t.admit(who); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, CheckWait)
	defer cancel()
	round := t.round()
	grant, err := t.device(ctx, round, who)
	if err != nil {
		return err
	}
	return t.decide(ctx, round, grant, target)
}

// CheckDevice says whether the client address is a device of the signed-in person (steps 1 and 2), whatever it may
// reach: for a decision that has no server, such as signing a certificate.
func (t *Tailscale) CheckDevice(ctx context.Context, who accessapi.Person) error {
	if err := t.admit(who); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, CheckWait)
	defer cancel()
	_, err := t.device(ctx, t.round(), who)
	return err
}

// Filter keeps the targets the device may reach, tsWorkers asked at a time within the one decision's time. A
// device tailscaled does not know or that is someone else's refuses the whole list with that reason; a target it may
// not reach is left out; a target it could not be asked about refuses the whole list.
func (t *Tailscale) Filter(ctx context.Context, who accessapi.Person, ts []Target) ([]Target, error) {
	if err := t.admit(who); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, CheckWait)
	defer cancel()
	round := t.round()
	grant, err := t.device(ctx, round, who)
	if err != nil {
		return nil, err
	}
	answers := make([]error, len(ts))
	forEach(len(ts), tsWorkers, func(i int) { answers[i] = t.decide(ctx, round, grant, ts[i]) })
	return keepAllowed(ts, answers)
}

// Recheck decides again about running sessions, asking tailscaled now: each address once, tsWorkers questions at a
// time. Each session is answered on its own: one whose device or server cannot be asked about (or whose capability is
// unusable) is left unanswered, and only that one ages towards the silence limit.
func (t *Tailscale) Recheck(ctx context.Context, live []LiveRef) RecheckResult {
	if len(live) == 0 {
		return RecheckResult{}
	}
	ctx, cancel := context.WithTimeout(ctx, RecheckWait)
	defer cancel()
	round := t.round()
	answers := make([]error, len(live))
	forEach(len(live), tsWorkers, func(i int) {
		grant, err := t.device(ctx, round, live[i].Person)
		if err == nil {
			err = t.decide(ctx, round, grant, live[i].Target)
		}
		answers[i] = err
	})
	return resultOf(live, answers)
}

// device is the grant of the person's device: the node at the client address, owned by the signed-in person.
func (t *Tailscale) device(ctx context.Context, round *tsRound, who accessapi.Person) (*tsGrant, error) {
	addr, err := netip.ParseAddr(who.ClientAddress)
	if err != nil || addr.Zone() != "" {
		return nil, refused(ReasonDeviceUnknown)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		t.loopback.Do(func() {
			t.logger.Warn("the mesh sees a loopback client address: run tailscaled with kernel networking (TS_USERSPACE=false), not userspace networking")
		})
	}
	answer, err := round.whois(ctx, addr)
	switch {
	case errors.Is(err, errNoNode):
		return nil, refused(ReasonDeviceUnknown)
	case err != nil:
		return nil, err
	}
	node := answer.Node
	if !node.has(addr) || node.expired(t.now()) {
		return nil, refused(ReasonDeviceUnknown)
	}
	// A tagged node belongs to no person; a shared-in node's owner is another tailnet's user.
	if len(node.Tags) > 0 || node.shared() {
		return nil, refused(ReasonIdentityMismatch)
	}
	if answer.UserProfile.ID != node.User {
		return nil, fmt.Errorf("%w: whois: the node's owner and the profile given differ", ErrUnavailable)
	}
	if !SameIdentity(who.Identity, answer.UserProfile.LoginName) {
		return nil, refused(ReasonIdentityMismatch)
	}
	return t.grantOf(answer)
}

// decide says whether the grant names the target's node.
func (t *Tailscale) decide(ctx context.Context, round *tsRound, grant *tsGrant, target Target) error {
	addr, err := netip.ParseAddr(target.Host)
	if err != nil || addr.Zone() != "" {
		return refused(ReasonNotAServer)
	}
	addr = addr.Unmap()
	answer, err := round.whois(ctx, addr)
	switch {
	case errors.Is(err, errNoNode):
		return refused(ReasonNotAServer)
	case err != nil:
		return err
	}
	server := answer.Node
	// A shared-in node is another tailnet's: its tags are not this tailnet's to grant.
	if !server.has(addr) || server.shared() {
		return refused(ReasonNotAServer)
	}
	if server.expired(t.now()) || !grant.names(server) {
		return refused(ReasonNotReachable)
	}
	return nil
}
