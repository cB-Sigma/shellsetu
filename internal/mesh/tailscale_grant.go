package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

// The app capability the Tailscale gate reads, and its values: each grant's value is exactly
// {"targets": ["100.101.102.103", "tag:prod", ...]}.

// capabilityName is an app capability the relay accepts: <domain>/cap/<name>, lowercase. Its first group is the
// domain.
var capabilityName = regexp.MustCompile(`^(([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9])/cap/[a-z0-9]([a-z0-9._-]{0,126}[a-z0-9])?$`)

// reservedCapabilityDomains are Tailscale's own.
var reservedCapabilityDomains = []string{"tailscale.com", "tailscale.io"}

// CapabilityProblem says why name is not an app capability the relay accepts (TAILSCALE_CAPABILITY); "" when it is
// one. config and NewTailscale use the same rule.
func CapabilityProblem(name string) string {
	match := capabilityName.FindStringSubmatch(name)
	if match == nil {
		return "is not an app capability such as example.com/cap/shellsetu (lowercase, a domain you own, /cap/, a name)"
	}
	for _, reserved := range reservedCapabilityDomains {
		if domain := match[1]; domain == reserved || strings.HasSuffix(domain, "."+reserved) {
			return "is on " + reserved + ", which Tailscale reserves for its own capabilities: use a domain you own"
		}
	}
	return ""
}

// tsGrant is what the capability's values name, all grants together.
type tsGrant struct {
	addrs map[netip.Addr]bool
	tags  map[string]bool
	count int
}

// names: one of the node's own addresses, or one of its tags, is granted.
func (g *tsGrant) names(node *tsNode) bool {
	for _, tag := range node.Tags {
		if g.tags[tag] {
			return true
		}
	}
	for addr := range g.addrs {
		if node.has(addr) {
			return true
		}
	}
	return false
}

// maxGrantedTargets bounds what one device's capability may name, all grants together.
const maxGrantedTargets = 10000

// tagName is a Tailscale tag as a grant names it.
var tagName = regexp.MustCompile(`^tag:[A-Za-z0-9][A-Za-z0-9_-]{0,79}$`)

// add takes one grant's targets.
func (g *tsGrant) add(targets []string) error {
	for _, entry := range targets {
		if g.count++; g.count > maxGrantedTargets {
			return fmt.Errorf("more than %d targets", maxGrantedTargets)
		}
		if tagName.MatchString(entry) {
			g.tags[entry] = true
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil || addr.Zone() != "" {
			return errors.New("a target is neither an IP address nor a tag")
		}
		g.addrs[addr.Unmap()] = true
	}
	return nil
}

// grantOf reads the capability's values from a WhoIs answer of the device. No capability is an empty grant (every
// server NOT_REACHABLE); a value that is not exactly {"targets": [addresses and tags]} makes the answer unusable,
// naming the node so that an administrator finds the grant.
func (t *Tailscale) grantOf(answer *tsWhoIs) (*tsGrant, error) {
	grant := &tsGrant{addrs: map[netip.Addr]bool{}, tags: map[string]bool{}}
	for _, raw := range answer.CapMap[t.capability] {
		targets, err := parseTargets(raw)
		if err == nil {
			err = grant.add(targets)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the capability %s granted to node %s (%s) in the tailnet policy is unusable: %v",
				ErrUnavailable, t.capability, answer.Node.Name, answer.Node.StableID, err)
		}
	}
	return grant, nil
}

// errNotTargets: a value that is not exactly {"targets": [strings]}.
var errNotTargets = errors.New(`a value is not exactly {"targets": [...]}`)

// parseTargets reads one value token by token: an object whose one key is exactly "targets" (no other key, no
// duplicate, no other letter case, which encoding/json would accept), holding an array of strings, and nothing after
// it.
func parseTargets(raw json.RawMessage) ([]string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if !nextIs(decoder, json.Delim('{')) || !nextIs(decoder, "targets") || !nextIs(decoder, json.Delim('[')) {
		return nil, errNotTargets
	}
	targets := []string{}
	for decoder.More() {
		token, err := decoder.Token()
		entry, ok := token.(string)
		if err != nil || !ok {
			return nil, errNotTargets
		}
		targets = append(targets, entry)
	}
	if !nextIs(decoder, json.Delim(']')) || !nextIs(decoder, json.Delim('}')) {
		return nil, errNotTargets
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotTargets
	}
	return targets, nil
}

// nextIs: the decoder's next token is want.
func nextIs(decoder *json.Decoder, want json.Token) bool {
	token, err := decoder.Token()
	return err == nil && token == want
}
