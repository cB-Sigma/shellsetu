package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// PersonalMode says whether people may connect to an address that is not one of their listed servers ("personal
// connections").
type PersonalMode int

const (
	// PersonalOff: no personal connections. The relay reaches named servers only. This is the default.
	PersonalOff PersonalMode = iota
	// PersonalRestricted: addresses inside Networks, except those the relay refuses outright (loopback, link-local,
	// multicast, unspecified, its own).
	PersonalRestricted
)

// String names the mode for the log.
func (m PersonalMode) String() string {
	if m == PersonalRestricted {
		return "restricted"
	}
	return "off"
}

// Personal is the SSH_ALLOWED_NETWORKS setting.
type Personal struct {
	Mode PersonalMode
	// Networks are the allowed networks when Mode is PersonalRestricted; empty otherwise.
	Networks []netip.Prefix
}

const (
	keyAllowedNetworks = "SSH_ALLOWED_NETWORKS"
	// maxAllowedNetworks bounds the list: every ticket for a personal connection walks it.
	maxAllowedNetworks = 64
)

// personal reads SSH_ALLOWED_NETWORKS for a service whose sign-in is in mode access.
//
//   - unset or empty: off, with or without sign-in.
//   - a comma-separated list of networks (10.20.0.0/16, 2001:db8::/32) or single addresses: personal connections to
//     those. 0.0.0.0/0 and ::/0 are accepted and are how "every IPv4 address" and "every IPv6 address" are said;
//     without sign-in that is warned about.
//   - anything else: off, with a warning. An entry that cannot be read never widens what is allowed: the whole
//     setting is void until it is fixed.
//
// With broken sign-in settings it is off: the relay refuses everything then.
func (l *loader) personal(access AccessMode) Personal {
	value := l.text(keyAllowedNetworks)
	if value == "" || access == AccessBroken {
		return Personal{}
	}
	networks, problem := allowedNetworks(value)
	if problem != "" {
		l.warnings = append(l.warnings, fmt.Sprintf("%s %s; personal connections are off until it is fixed", keyAllowedNetworks, problem))
		return Personal{}
	}
	if access == AccessOff && coversEverything(networks) {
		l.warnings = append(l.warnings, keyAllowedNetworks+" names a /0 network without sign-in: anyone who can open the page can reach port 22 of ANY address the relay can reach, and the log names no person")
	}
	return Personal{Mode: PersonalRestricted, Networks: networks}
}

// coversEverything reports whether one of the networks is every IPv4 or every IPv6 address.
func coversEverything(networks []netip.Prefix) bool {
	for _, network := range networks {
		if network.Bits() == 0 {
			return true
		}
	}
	return false
}

// allowedNetworks reads the list; problem says, when it is not empty, why the whole value is void.
func allowedNetworks(value string) (networks []netip.Prefix, problem string) {
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		network, reason := allowedNetwork(entry)
		if reason != "" {
			return nil, fmt.Sprintf("entry %q %s", entry, reason)
		}
		networks = append(networks, network)
	}
	switch {
	case len(networks) == 0:
		return nil, "names no network"
	case len(networks) > maxAllowedNetworks:
		return nil, fmt.Sprintf("names more than %d networks", maxAllowedNetworks)
	}
	return networks, ""
}

// allowedNetwork reads one entry: a network in CIDR form whose address is the network's own (10.20.0.0/16, not
// 10.20.3.4/16, which is more likely a mistyped /32 than a wish for the whole /16), or a single address.
func allowedNetwork(entry string) (netip.Prefix, string) {
	const shape = "is not a network (10.20.0.0/16, 2001:db8::/32) or an address"
	if !strings.Contains(entry, "/") {
		addr, err := netip.ParseAddr(entry)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, shape
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), ""
	}
	network, err := netip.ParsePrefix(entry)
	switch {
	case err != nil:
		return netip.Prefix{}, shape
	case network.Addr().Is4In6():
		return netip.Prefix{}, "is an IPv4-mapped IPv6 network; write it as an IPv4 network"
	case network != network.Masked():
		return netip.Prefix{}, fmt.Sprintf("has address bits beyond its /%d (did you mean %s, or a single address?)", network.Bits(), network.Masked())
	}
	return network, ""
}
