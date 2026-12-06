package httpapi

import (
	"net"
	"net/netip"
	"regexp"
)

// loopbackOrigin is exactly http://127.0.0.1:<port> or http://[::1]:<port>, with at most a "/" after it.
var loopbackOrigin = regexp.MustCompile(`^http://(127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}/?$`)

// checkedFor is the keychain settings a relay served under publicHost may tell the page. A cloud keychain's test
// endpoint (AWS's or GCP's; only the end-to-end suite's server sets one: no setting of cmd/server can) is kept only
// where both it and the relay are on the loopback interface, so a relay that people reach can never send their ID
// tokens or cloud credentials to it. Anywhere else that keychain is off: never the real endpoints in its place, and no
// other driver. A test endpoint beside another driver is dropped.
func (k KeychainSettings) checkedFor(publicHost string) KeychainSettings {
	if k.AWS != nil && k.AWS.TestEndpoint != "" && (k.Driver != keychainAWS || !testable(k.AWS.TestEndpoint, publicHost)) {
		k.AWS = nil
		if k.Driver == keychainAWS {
			k.Driver = keychainOff
		}
	}
	if k.Driver != keychainGCP {
		// GCP settings beside another driver are not told at all.
		k.GCP = nil
	}
	if k.GCP != nil && (!gcpLocation(k.GCP.Location) || k.GCP.TestEndpoint != "" && !testable(k.GCP.TestEndpoint, publicHost)) {
		k.GCP = nil
		if k.Driver == keychainGCP {
			k.Driver = keychainOff
		}
	}
	return k
}

// gcpRegion is a region as config reads KEYCHAIN_GCP_LOCATION: it becomes part of a host name in the policy.
var gcpRegion = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]{1,2}$`)

// gcpLocation: no location (global secrets), or a region; anything else would put another host in the policy.
func gcpLocation(location string) bool {
	return location == "" || gcpRegion.MatchString(location)
}

// testable: a test endpoint that is a loopback origin, told by a relay on loopback.
func testable(endpoint, publicHost string) bool {
	return loopbackOrigin.MatchString(endpoint) && loopbackHost(publicHost)
}

// loopbackHost: publicHost (host:port, or a host) is a loopback IP address. An empty one (no PUBLIC_HOST) is not.
func loopbackHost(publicHost string) bool {
	host := publicHost
	if name, _, err := net.SplitHostPort(publicHost); err == nil {
		host = name
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}
