// Package privacy holds what the relay does to personal data before it writes it anywhere but to the access service.
//
// The client address (the IP address a person's browser connected from) is personal data. LOG_CLIENT_ADDRESS says
// how much of it the relay's own log lines and its session events carry; it never changes what the access service
// is told, which needs the whole address for its device check.
package privacy

import (
	"net/netip"
	"strings"
)

// ClientAddress is how much of a client address is written: the whole address, its network, or nothing.
type ClientAddress int

const (
	// Full writes the address as it is (the default, and the relay's behaviour before the setting existed).
	Full ClientAddress = iota
	// Truncated writes the network the address is in: an IPv4 address's /24, an IPv6 address's /48.
	Truncated
	// Off writes nothing: the field is left out.
	Off
)

// The setting's values.
const (
	ValueFull      = "full"
	ValueTruncated = "truncated"
	ValueOff       = "off"
)

// The networks a truncated address is cut to.
const (
	truncatedIPv4Bits = 24
	truncatedIPv6Bits = 48
)

// Parse reads a LOG_CLIENT_ADDRESS value (letter case and surrounding spaces aside); ok is false for anything but
// full, truncated or off. An empty value is Full.
func Parse(value string) (ClientAddress, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", ValueFull:
		return Full, true
	case ValueTruncated:
		return Truncated, true
	case ValueOff:
		return Off, true
	}
	return Off, false
}

// String names the setting's value.
func (c ClientAddress) String() string {
	switch c {
	case Truncated:
		return ValueTruncated
	case Off:
		return ValueOff
	}
	return ValueFull
}

// Apply returns what may be written of address: the address, its network in CIDR form ("192.0.2.0/24",
// "2001:db8:5::/48"), or "" when nothing may be. Truncated, something that is not an IP address is "": nothing is
// written that the setting was meant to cut.
func (c ClientAddress) Apply(address string) string {
	switch c {
	case Full:
		return address
	case Truncated:
		return truncate(address)
	}
	return ""
}

func truncate(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	addr = addr.Unmap().WithZone("")
	bits := truncatedIPv6Bits
	if addr.Is4() {
		bits = truncatedIPv4Bits
	}
	return netip.PrefixFrom(addr, bits).Masked().String()
}
