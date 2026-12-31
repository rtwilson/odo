package resources

import (
	"net"
	"net/netip"
)

// IsResourceIP permits public unicast and explicit RFC1918/ULA resource addresses.
// Loopback, link-local (including metadata endpoints), multicast and reserved
// destinations are never resource exceptions.
func IsResourceIP(ip net.IP) bool {
	return ip != nil && (ip.IsPrivate() || IsPublicUpstreamIP(ip))
}

// URLHost brackets IPv6 literals for use in a URL authority without a port.
func URLHost(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return "[" + ip.String() + "]"
	}
	return host
}

// IsPublicUpstreamIP is the shared destination check for DNS answers and
// ordinary outbound connections; it grants no private-network exception.
func IsPublicUpstreamIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if !ip.IsGlobalUnicast() {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range blockedAddressPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

var blockedAddressPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}
