// Package sshaddr reads and writes the port of an SSH server, and the address a person types for a connection of
// their own ("addr:<IP>" or "addr:<IP>:<port>"), the one way the relay, its command-line client and the page write
// them. What may be dialled is not decided here: the relay decides (internal/http, personal.go), and whatever port is
// dialled, it carries only SSH (internal/http, sshgate.go).
package sshaddr

import (
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// DefaultPort is SSH's port: the one dialled when none is given, and the one never written out.
const DefaultPort = 22

// MaxPort is the highest TCP port.
const MaxPort = 65535

// Valid reports whether port is a TCP port a server can listen on: 1 to 65535.
func Valid(port int) bool { return port >= 1 && port <= MaxPort }

// OrDefault is port, or DefaultPort when it is 0 (not given).
func OrDefault(port int) int {
	if port == 0 {
		return DefaultPort
	}
	return port
}

// ParsePort reads a port written the one way: decimal digits, no sign, no leading zero, no space, 1 to 65535.
// "022", "+22", " 22", "0" and "65536" are not ports.
func ParsePort(text string) (int, bool) {
	if text == "" || len(text) > 5 || text[0] == '0' {
		return 0, false
	}
	for _, char := range text {
		if char < '0' || char > '9' {
			return 0, false
		}
	}
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || !Valid(int(port)) {
		return 0, false
	}
	return int(port), true
}

// Display is host as people read it with its port: host alone on port 22 (or none), "host:port" otherwise, and
// "[host]:port" when host is an IPv6 address, as OpenSSH writes it in known_hosts.
func Display(host string, port int) string {
	port = OrDefault(port)
	if port == DefaultPort {
		return host
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// ParsePersonal reads what follows "addr:" in the ID of a personal connection, in its one written form:
//
//   - "<IPv4>" or "<IPv6>": port 22;
//   - "<IPv4>:<port>" or "[<IPv6>]:<port>": that port, which is never 22 (port 22 is written by leaving it out) and
//     is read by ParsePort.
//
// An IPv6 address with a port takes brackets, and only an IPv6 address does; an unbracketed IPv6 address is always
// port 22, since its last group could not be told from a port. An IPv4-mapped IPv6 address is the IPv4 address it
// stands for, with or without a port. A zone, a space, a name or anything else is not read.
func ParsePersonal(text string) (netip.AddrPort, bool) {
	if strings.HasPrefix(text, "[") {
		return bracketed(text)
	}
	if addr, err := netip.ParseAddr(text); err == nil {
		return withPort(addr, DefaultPort)
	}
	host, portText, found := strings.Cut(text, ":")
	if !found || strings.Contains(portText, ":") {
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(host)
	port, ok := explicitPort(portText)
	if err != nil || !addr.Is4() || !ok {
		return netip.AddrPort{}, false
	}
	return withPort(addr, port)
}

// bracketed reads "[<IPv6>]:<port>".
func bracketed(text string) (netip.AddrPort, bool) {
	inner, portText, found := strings.Cut(text[1:], "]:")
	if !found {
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(inner)
	port, ok := explicitPort(portText)
	if err != nil || !addr.Is6() || !ok {
		return netip.AddrPort{}, false
	}
	return withPort(addr, port)
}

// explicitPort is a port that is written out: any but 22, which is written by leaving it out.
func explicitPort(text string) (int, bool) {
	port, ok := ParsePort(text)
	return port, ok && port != DefaultPort
}

// withPort is addr (unmapped) on port, refusing an address with a zone.
func withPort(addr netip.Addr, port int) (netip.AddrPort, bool) {
	if addr.Zone() != "" || port < 1 || port > math.MaxUint16 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// PersonalText is what follows "addr:" for that address and port, in the form ParsePersonal reads.
func PersonalText(endpoint netip.AddrPort) string {
	return Display(endpoint.Addr().String(), int(endpoint.Port()))
}

// ParseTyped reads an address as a person types it for a connection of their own, on the command line or in a
// form: what ParsePersonal reads, optionally after "addr:", and also port 22 written out ("192.0.2.10:22",
// "[2001:db8::1]:22"), which is read as the address alone. What it returns is written the one way by PersonalText.
func ParseTyped(text string) (netip.AddrPort, bool) {
	text = strings.TrimPrefix(text, "addr:")
	if endpoint, ok := ParsePersonal(text); ok {
		return endpoint, true
	}
	base, found := strings.CutSuffix(text, ":22")
	if !found {
		return netip.AddrPort{}, false
	}
	if inner, bracketed := strings.CutPrefix(base, "["); bracketed {
		inner, closed := strings.CutSuffix(inner, "]")
		addr, err := netip.ParseAddr(inner)
		if !closed || err != nil || !addr.Is6() {
			return netip.AddrPort{}, false
		}
		return withPort(addr, DefaultPort)
	}
	addr, err := netip.ParseAddr(base)
	if err != nil || !addr.Is4() {
		return netip.AddrPort{}, false
	}
	return withPort(addr, DefaultPort)
}

// KnownHostsKey is what a host key is remembered under for the listed server called name on port, as OpenSSH's
// known_hosts writes a host on another port: the name alone on port 22 (so what was remembered before ports existed
// still holds), "[name]:port" on any other. The same name on two ports is two servers, each with its own key. "[",
// "]", ":" and "%" in a name are written %5B, %5D, %3A and %25, so that no name can stand for another name on another
// port, nor for a personal connection, whose key is its "addr:" ID (PersonalKnownHostsKey).
func KnownHostsKey(name string, port int) string {
	name = keyEscaper.Replace(name)
	port = OrDefault(port)
	if port == DefaultPort {
		return name
	}
	return "[" + name + "]:" + strconv.Itoa(port)
}

var keyEscaper = strings.NewReplacer("%", "%25", "[", "%5B", "]", "%5D", ":", "%3A")

// PersonalKnownHostsKey is what a personal connection's host key is remembered under: its ID ("addr:" and the address,
// with its port when not 22), whatever the person calls it, so that renaming it or giving another entry its old name
// changes nothing. legacy is what it was remembered under before ports existed (its name, on port 22 only), to be
// read when nothing is kept under the key; empty on another port.
func PersonalKnownHostsKey(endpoint netip.AddrPort, name string) (key, legacy string) {
	key = "addr:" + PersonalText(endpoint)
	if endpoint.Port() == DefaultPort {
		legacy = name
	}
	return key, legacy
}
