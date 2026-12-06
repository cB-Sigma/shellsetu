// Package mesh is the relay's optional mesh access check: after the relay has decided as it always does (SSH_TARGETS,
// the access service or a personal connection), a Gate asks the mesh network whether the person's device may reach
// the server, and its "no" removes the access. A Gate never adds any: it is handed what was already allowed and can
// only take away. The implementations are NetBird (netbird.go) and Tailscale (tailscale.go). Off unless configured
// (internal/config, Mesh), and only with sign-in.
package mesh

import (
	"context"
	"errors"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// Target is a server as the relay has it: its ID, the name shown, and the address and port dialled. The mesh is asked
// about the address only (its access rules name no ports); a server found in the mesh (discovery) is on port 22, and
// Port 0 is 22.
type Target struct {
	ID   string
	Name string
	Host string
	Port int
}

// LiveRef is a running session the gate is asked about again: ID is the relay's own name for it.
type LiveRef struct {
	ID     string
	Person accessapi.Person
	Target Target
}

// Gate narrows every decision the relay makes; a nil Gate is no mesh. Its errors are a *accessService.Refused, whose Reason
// is one of the codes the page explains (DEVICE_UNKNOWN, IDENTITY_MISMATCH, NOT_REACHABLE, NOT_A_SERVER), or
// anything else, which means the mesh could not be asked and nothing is allowed (ErrUnavailable).
type Gate interface {
	// Name is the provider ("netbird", "tailscale").
	Name() string
	// Filter returns the targets of ts the person's device may reach, in their order. It may answer from a cache
	// at most the configured age old: the host list grants nothing. An error refuses the whole list.
	Filter(ctx context.Context, who accessapi.Person, ts []Target) ([]Target, error)
	// Check says whether the person's device may reach t now. It asks the mesh about the reach every time; what it
	// knows of the devices and their owners may be a few seconds old (NetBird: CheckReuse).
	Check(ctx context.Context, who accessapi.Person, t Target) error
	// CheckDevice says whether the person signs in from a device of theirs that the mesh knows, with no server in
	// question (the device and owner steps of Check only): for a certificate.
	CheckDevice(ctx context.Context, who accessapi.Person) error
	// Recheck asks about running sessions again and answers for each one on its own: allowed, cut, or neither (the
	// mesh gave no usable answer for it; Err says why for the first such).
	Recheck(ctx context.Context, live []LiveRef) RecheckResult
}

// RecheckResult is a Recheck's answer. A session in neither list was not answered: only that session goes on
// ageing towards the silence limit, whatever happened to the others.
type RecheckResult struct {
	// Allowed are the IDs of the sessions the mesh still allows.
	Allowed []string
	// Cut are the IDs of those it no longer allows.
	Cut []string
	// Err is why some sessions were not answered; nil when every one was.
	Err error
}

// ErrUnavailable is wrapped by every error that is not a refusal: the mesh could not be asked or did not answer in
// a usable way (network, timeout, 429, 5xx, a refused token, the relay's own rate budget spent).
var ErrUnavailable = errors.New("the mesh can't be asked")

// ErrPersonal is wrapped, with ErrUnavailable, by the errors that are one person's own and say nothing about the mesh:
// their request limit spent, or more devices than are asked about. Others are still answered.
var ErrPersonal = errors.New("a limit of this person's own")

// personal is an ErrUnavailable that is one person's own (ErrPersonal).
type personal string

func (e personal) Error() string { return ErrUnavailable.Error() + ": " + string(e) }

func (e personal) Is(target error) bool { return target == ErrUnavailable || target == ErrPersonal }

// The refusal codes a gate gives: those of the access service, which the page already explains.
const (
	ReasonDeviceUnknown    = "DEVICE_UNKNOWN"
	ReasonIdentityMismatch = "IDENTITY_MISMATCH"
	ReasonNotReachable     = "NOT_REACHABLE"
	ReasonNotAServer       = "NOT_A_SERVER"
)

// MinSilenceLimit is the least silence limit for a recheck interval: two intervals and the longest a round may take
// (RecheckWait), so that one round without an answer, however slow, never ends a session.
func MinSilenceLimit(every time.Duration) time.Duration {
	return 2*every + RecheckWait
}

// SilenceLimitFor is the default silence limit for a recheck interval: two minutes, or MinSilenceLimit when that is
// longer (2m30s with the default interval of 60s).
func SilenceLimitFor(every time.Duration) time.Duration {
	return max(DefaultSilenceLimit, MinSilenceLimit(every))
}

// refused is a gate's "no".
func refused(reason string) error { return &accessapi.Refused{Reason: reason} }

// Defaults of the relay's timing for gated sessions (config.Mesh): how often they are asked about again, and how
// long they last without an answer.
const (
	DefaultRecheckEvery = 60 * time.Second
	// DefaultSilenceLimit is the least default silence limit (SilenceLimitFor).
	DefaultSilenceLimit = 2 * time.Minute
	// RecheckWait bounds one round of Recheck: one read of the peers and users, and one question per device.
	RecheckWait = 30 * time.Second
	// CheckWait bounds one decision (a ticket, a session opening), inside the relay's 10 seconds for a ticket.
	CheckWait = 8 * time.Second
)

// SameIdentity reports whether a sign-in identity and a mesh owner's e-mail address name the same person: equal
// byte for byte except for the letter case of ASCII letters. Nothing else is normalised: no Unicode case folding
// (under which the Kelvin sign would equal "k"), no Unicode normalisation, no "+tag" stripping, no trimming. An
// empty value names nobody.
func SameIdentity(signIn, owner string) bool {
	if signIn == "" || len(signIn) != len(owner) {
		return false
	}
	for i := 0; i < len(signIn); i++ {
		if lowerASCII(signIn[i]) != lowerASCII(owner[i]) {
			return false
		}
	}
	return true
}

// foldASCII is s with its ASCII letters in lower case: two strings are SameIdentity exactly when their foldASCII
// are equal (and not empty).
func foldASCII(s string) string {
	folded := []byte(s)
	for i, b := range folded {
		folded[i] = lowerASCII(b)
	}
	return string(folded)
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
