package netprobe

import (
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		addr string
		want AddrClass
	}{
		// IPv4 private space.
		{"10.0.0.1", ClassPrivate},
		{"10.255.255.255", ClassPrivate},
		{"172.15.0.1", ClassPublic},
		{"172.16.0.1", ClassPrivate},
		{"172.31.255.254", ClassPrivate},
		{"172.32.0.1", ClassPublic},
		{"192.168.1.50", ClassPrivate},
		{"192.169.0.1", ClassPublic},

		// Carrier-grade NAT, RFC 6598. The whole point of the tool.
		{"100.63.255.255", ClassPublic},
		{"100.64.0.0", ClassCGNAT},
		{"100.64.0.1", ClassCGNAT},
		{"100.100.100.100", ClassCGNAT},
		{"100.127.255.255", ClassCGNAT},
		{"100.128.0.0", ClassPublic},

		// Other IPv4 special-purpose ranges.
		{"0.0.0.0", ClassUnspecified},
		{"0.1.2.3", ClassUnspecified},
		{"127.0.0.1", ClassLoopback},
		{"127.53.1.9", ClassLoopback},
		{"169.254.10.5", ClassLinkLocal},
		{"192.0.0.8", ClassReserved},
		{"192.0.2.5", ClassDocumentation},
		{"198.51.100.7", ClassDocumentation},
		{"203.0.113.9", ClassDocumentation},
		{"192.88.99.1", ClassSixToFour},
		{"198.18.0.1", ClassBenchmark},
		{"198.19.255.255", ClassBenchmark},
		{"224.0.0.251", ClassMulticast},
		{"239.255.255.250", ClassMulticast},
		{"240.0.0.1", ClassReserved},
		{"255.255.255.255", ClassBroadcast},
		{"8.8.8.8", ClassPublic},
		{"1.1.1.1", ClassPublic},
		{"93.184.216.34", ClassPublic},

		// IPv6.
		{"::", ClassUnspecified},
		{"::1", ClassLoopback},
		{"fe80::1", ClassLinkLocal},
		{"febf:ffff::1", ClassLinkLocal},
		{"fec0::1", ClassReserved},
		{"fc00::1", ClassPrivate},
		{"fd00:1234::5", ClassPrivate},
		{"fdff:ffff::1", ClassPrivate},
		{"ff02::1", ClassMulticast},
		{"2001:db8::1", ClassDocumentation},
		{"3fff::1", ClassDocumentation},
		{"2001:2::1", ClassBenchmark},
		{"2001::5ef5:79fd", ClassTeredo},
		{"2001:20::1", ClassReserved},
		{"2001:1::1", ClassReserved},
		{"2002:c000:204::1", ClassSixToFour},
		{"64:ff9b::808:808", ClassNAT64},
		{"64:ff9b:1::1", ClassNAT64},
		{"100::1", ClassReserved},
		{"2606:4700:4700::1111", ClassPublic},
		{"2a00:1450:4001:80f::200e", ClassPublic},
		{"4000::1", ClassReserved},

		// IPv4-mapped IPv6 is classified by the embedded IPv4 address.
		{"::ffff:127.0.0.1", ClassLoopback},
		{"::ffff:192.168.0.5", ClassPrivate},
		{"::ffff:100.64.1.1", ClassCGNAT},
		{"::ffff:8.8.4.4", ClassPublic},
	}

	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			a := netip.MustParseAddr(tc.addr)
			if got := Classify(a); got != tc.want {
				t.Fatalf("Classify(%s) = %q, want %q", tc.addr, got, tc.want)
			}
		})
	}
}

func TestClassifyInvalid(t *testing.T) {
	var zero netip.Addr
	if got := Classify(zero); got != ClassInvalid {
		t.Fatalf("Classify(zero) = %q, want %q", got, ClassInvalid)
	}
	if got := Classify(zero).Describe(); got == "" {
		t.Fatal("Describe() returned an empty string for the invalid class")
	}
}

func TestClassDescribeCoversEveryClass(t *testing.T) {
	all := []AddrClass{
		ClassInvalid, ClassUnspecified, ClassLoopback, ClassLinkLocal, ClassPrivate,
		ClassCGNAT, ClassMulticast, ClassBroadcast, ClassDocumentation, ClassBenchmark,
		ClassReserved, ClassSixToFour, ClassTeredo, ClassNAT64, ClassPublic,
	}
	seen := map[string]AddrClass{}
	for _, c := range all {
		d := c.Describe()
		if d == "" {
			t.Fatalf("class %q has no description", c)
		}
		if prev, dup := seen[d]; dup && c != ClassInvalid {
			t.Fatalf("classes %q and %q share the description %q", prev, c, d)
		}
		seen[d] = c
	}
}

func TestHelpers(t *testing.T) {
	tests := []struct {
		addr                                   string
		public, privateLAN, cgnat, wildcardish bool
	}{
		{"8.8.8.8", true, false, false, false},
		{"192.168.0.1", false, true, false, false},
		{"100.70.0.1", false, false, true, false},
		{"0.0.0.0", false, false, false, true},
		{"::", false, false, false, true},
		{"::ffff:0.0.0.0", false, false, false, true},
		{"fd00::1", false, true, false, false},
		{"127.0.0.1", false, false, false, false},
	}
	for _, tc := range tests {
		a := netip.MustParseAddr(tc.addr)
		if got := IsPublic(a); got != tc.public {
			t.Errorf("IsPublic(%s) = %v, want %v", tc.addr, got, tc.public)
		}
		if got := IsPrivateLAN(a); got != tc.privateLAN {
			t.Errorf("IsPrivateLAN(%s) = %v, want %v", tc.addr, got, tc.privateLAN)
		}
		if got := IsCGNAT(a); got != tc.cgnat {
			t.Errorf("IsCGNAT(%s) = %v, want %v", tc.addr, got, tc.cgnat)
		}
		if got := IsWildcard(a); got != tc.wildcardish {
			t.Errorf("IsWildcard(%s) = %v, want %v", tc.addr, got, tc.wildcardish)
		}
	}
	var zero netip.Addr
	if IsWildcard(zero) {
		t.Error("IsWildcard(invalid) = true, want false")
	}
}
