package netprobe

import (
	"errors"
	"net/netip"
)

// ErrNotSupported is returned by an implementation that cannot do its job on
// the current platform. Callers degrade to a warning rather than failing.
var ErrNotSupported = errors.New("not supported on this platform")

// AddrClass names where an IP address sits in the address space. The values are
// stable strings because they appear verbatim in --json output.
type AddrClass string

const (
	ClassInvalid       AddrClass = "invalid"
	ClassUnspecified   AddrClass = "unspecified"
	ClassLoopback      AddrClass = "loopback"
	ClassLinkLocal     AddrClass = "link-local"
	ClassPrivate       AddrClass = "private"
	ClassCGNAT         AddrClass = "cgnat"
	ClassMulticast     AddrClass = "multicast"
	ClassBroadcast     AddrClass = "broadcast"
	ClassDocumentation AddrClass = "documentation"
	ClassBenchmark     AddrClass = "benchmark"
	ClassReserved      AddrClass = "reserved"
	ClassSixToFour     AddrClass = "6to4"
	ClassTeredo        AddrClass = "teredo"
	ClassNAT64         AddrClass = "nat64"
	ClassPublic        AddrClass = "public"
)

// Describe returns a short human phrase for a class, used in report lines.
func (c AddrClass) Describe() string {
	switch c {
	case ClassUnspecified:
		return "the unspecified address (wildcard)"
	case ClassLoopback:
		return "loopback, reachable only from this machine"
	case ClassLinkLocal:
		return "link-local (self-assigned, no DHCP answer)"
	case ClassPrivate:
		return "a private LAN address (RFC 1918 / RFC 4193)"
	case ClassCGNAT:
		return "carrier-grade NAT space (RFC 6598)"
	case ClassMulticast:
		return "multicast"
	case ClassBroadcast:
		return "the broadcast address"
	case ClassDocumentation:
		return "documentation-only space, never routed"
	case ClassBenchmark:
		return "benchmark-only space, never routed"
	case ClassReserved:
		return "reserved space"
	case ClassSixToFour:
		return "a 6to4 tunnel address"
	case ClassTeredo:
		return "a Teredo tunnel address"
	case ClassNAT64:
		return "a NAT64 translation address"
	case ClassPublic:
		return "a public, globally routable address"
	default:
		return "not a valid IP address"
	}
}

var (
	// IPv4 special-purpose ranges, most specific first where they overlap.
	cgnatV4    = netip.MustParsePrefix("100.64.0.0/10")
	thisNetV4  = netip.MustParsePrefix("0.0.0.0/8")
	loopV4     = netip.MustParsePrefix("127.0.0.0/8")
	linkV4     = netip.MustParsePrefix("169.254.0.0/16")
	privateV4  = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	docV4      = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	benchV4    = netip.MustParsePrefix("198.18.0.0/15")
	protoV4    = netip.MustParsePrefix("192.0.0.0/24")
	relay6to4  = netip.MustParsePrefix("192.88.99.0/24")
	mcastV4    = netip.MustParsePrefix("224.0.0.0/4")
	reservedV4 = netip.MustParsePrefix("240.0.0.0/4")

	// IPv6 special-purpose ranges.
	ulaV6      = netip.MustParsePrefix("fc00::/7")
	linkV6     = netip.MustParsePrefix("fe80::/10")
	mcastV6    = netip.MustParsePrefix("ff00::/8")
	docV6      = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20")}
	benchV6    = netip.MustParsePrefix("2001:2::/48")
	teredoV6   = netip.MustParsePrefix("2001::/32")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	nat64V6    = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocV6 = netip.MustParsePrefix("64:ff9b:1::/48")
	discardV6  = netip.MustParsePrefix("100::/64")
	globalV6   = netip.MustParsePrefix("2000::/3")
	orchidV6   = netip.MustParsePrefix("2001:20::/28")
	ietfV6     = netip.MustParsePrefix("2001::/23")
)

// Classify places an address in the IP address space. IPv4-mapped IPv6
// addresses (::ffff:a.b.c.d) are classified by their embedded IPv4 address,
// which is what every operating system does when routing them.
func Classify(a netip.Addr) AddrClass {
	if !a.IsValid() {
		return ClassInvalid
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.Is4() {
		return classifyV4(a)
	}
	return classifyV6(a)
}

func classifyV4(a netip.Addr) AddrClass {
	switch {
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return ClassBroadcast
	case thisNetV4.Contains(a):
		return ClassUnspecified
	case loopV4.Contains(a):
		return ClassLoopback
	case linkV4.Contains(a):
		return ClassLinkLocal
	case cgnatV4.Contains(a):
		return ClassCGNAT
	case benchV4.Contains(a):
		return ClassBenchmark
	case relay6to4.Contains(a):
		return ClassSixToFour
	case protoV4.Contains(a):
		return ClassReserved
	case mcastV4.Contains(a):
		return ClassMulticast
	case reservedV4.Contains(a):
		return ClassReserved
	}
	for _, p := range privateV4 {
		if p.Contains(a) {
			return ClassPrivate
		}
	}
	for _, p := range docV4 {
		if p.Contains(a) {
			return ClassDocumentation
		}
	}
	return ClassPublic
}

func classifyV6(a netip.Addr) AddrClass {
	switch {
	case a == netip.IPv6Unspecified():
		return ClassUnspecified
	case a == netip.IPv6Loopback():
		return ClassLoopback
	case linkV6.Contains(a):
		return ClassLinkLocal
	case ulaV6.Contains(a):
		return ClassPrivate
	case mcastV6.Contains(a):
		return ClassMulticast
	case nat64V6.Contains(a), nat64LocV6.Contains(a):
		return ClassNAT64
	case discardV6.Contains(a):
		return ClassReserved
	case benchV6.Contains(a):
		return ClassBenchmark
	}
	for _, p := range docV6 {
		if p.Contains(a) {
			return ClassDocumentation
		}
	}
	switch {
	case teredoV6.Contains(a):
		return ClassTeredo
	case sixToFour.Contains(a):
		return ClassSixToFour
	case orchidV6.Contains(a):
		return ClassReserved
	case ietfV6.Contains(a):
		// 2001::/23 is IETF protocol assignments; the interesting sub-ranges
		// are handled above, the rest is reserved.
		return ClassReserved
	case globalV6.Contains(a):
		return ClassPublic
	}
	return ClassReserved
}

// IsPublic reports whether an address is globally routable as-is.
func IsPublic(a netip.Addr) bool { return Classify(a) == ClassPublic }

// IsPrivateLAN reports whether an address belongs to a private LAN range
// (RFC 1918 for IPv4, RFC 4193 unique-local for IPv6).
func IsPrivateLAN(a netip.Addr) bool { return Classify(a) == ClassPrivate }

// IsCGNAT reports whether an address is inside 100.64.0.0/10, the range ISPs
// use for carrier-grade NAT. Nothing a customer does can make an inbound
// connection to such an address work.
func IsCGNAT(a netip.Addr) bool { return Classify(a) == ClassCGNAT }

// IsWildcard reports whether an address is 0.0.0.0 or :: exactly, i.e. a socket
// bound to it accepts connections on every interface.
func IsWildcard(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	return a == netip.AddrFrom4([4]byte{0, 0, 0, 0}) || a == netip.IPv6Unspecified()
}
