package checks

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func mtuEnv(t *testing.T, ifaceMTU, routeMTU int) *Env {
	t.Helper()
	env := testEnv(t, "http://media.example.com:8096")
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.IfaceMTU("lo", 65536, true, true, "127.0.0.1/8"),
		fake.IfaceMTU("enp3s0", ifaceMTU, true, false, "192.168.1.50/24"),
	}}
	env.PathMTU = &fake.PathMTU{Reading: netprobe.MTUReading{
		Interface: "enp3s0",
		RouteMTU:  routeMTU,
		Source:    "ip route get 192.0.2.1",
	}}
	return env
}

func TestPathMTUPassesOnAnOrdinaryEthernetLink(t *testing.T) {
	got := runPathMTU(context.Background(), mtuEnv(t, 1500, 1500))

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "1500", "mss of 1460", "black hole")
	if got.Facts["mss"] != 1460 {
		t.Errorf("mss fact = %v, want 1460", got.Facts["mss"])
	}
	if got.Facts["mss_ipv6"] != 1440 {
		t.Errorf("mss_ipv6 fact = %v, want 1440", got.Facts["mss_ipv6"])
	}
}

// The classic case. 1492 is PPPoE, and saying so is most of the value.
func TestPathMTUNamesThePPPoECase(t *testing.T) {
	got := runPathMTU(context.Background(), mtuEnv(t, 1492, 1492))

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got,
		"1492", "mss of 1452", "pppoe",
		"clamp the tcp mss",
		"--clamp-mss-to-pmtu",
		// The symptom, in the words the user would describe it in.
		"small pages load", "stops dead",
	)
}

// A route MTU below the interface MTU is not a guess: something already sent a
// packet that was too big and was told so.
func TestPathMTUReportsACachedDiscovery(t *testing.T) {
	got := runPathMTU(context.Background(), mtuEnv(t, 1500, 1492))

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "lowered the route", "1500 to 1492", "not a guess")
	if got.Facts["route_mtu"] != 1492 {
		t.Errorf("route_mtu fact = %v, want 1492", got.Facts["route_mtu"])
	}
}

func TestPathMTUFailsBelowTheIPv6Minimum(t *testing.T) {
	got := runPathMTU(context.Background(), mtuEnv(t, 1200, 1200))

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "1280", "ipv6")
}

func TestPathMTUMentionsTunnelsOnTheHost(t *testing.T) {
	env := mtuEnv(t, 1500, 1500)
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.IfaceMTU("enp3s0", 1500, true, false, "192.168.1.50/24"),
		fake.IfaceMTU("wg0", 1420, true, false, "10.7.0.2/24"),
	}}

	got := runPathMTU(context.Background(), env)

	wantMentions(t, got, "wg0 at 1420 bytes")
}

func TestPathMTUSkipsWhenNothingCanBeRead(t *testing.T) {
	env := mtuEnv(t, 0, 0)
	env.PathMTU = nil

	got := runPathMTU(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "could not be read")
}

func TestPathMTUSkipsForAnotherMachine(t *testing.T) {
	env := mtuEnv(t, 1492, 1492)
	env.Target.Host = "203.0.113.7"
	env.Target.IP = netip.MustParseAddr("203.0.113.7")

	got := runPathMTU(context.Background(), env)

	wantStatus(t, got, StatusSkip)
}

// The routing query has to go to a documentation address: it decides a route
// and sends nothing, and it must not name a real third party.
func TestPathMTUAsksTheRoutingTableAboutADocumentationAddress(t *testing.T) {
	env := mtuEnv(t, 1500, 1500)
	reader := env.PathMTU.(*fake.PathMTU)

	runPathMTU(context.Background(), env)

	if len(reader.Asked) != 1 || reader.Asked[0] != "192.0.2.1" {
		t.Errorf("the routing table was asked about %v, want [192.0.2.1] (RFC 5737)", reader.Asked)
	}
}

func TestPathMTUProofMatchesThePlatform(t *testing.T) {
	tests := map[string]string{
		"linux":   "ping -M do -s 1472",
		"darwin":  "ping -D -s 1472",
		"windows": "ping -f -l 1472",
	}
	for goos, want := range tests {
		t.Run(goos, func(t *testing.T) {
			env := mtuEnv(t, 1492, 1492)
			env.GOOS = goos

			got := runPathMTU(context.Background(), env)

			wantMentions(t, got, want)
		})
	}
}

// Blocking ICMP harder is the intuitive reaction and the exact wrong one.
func TestPathMTUSaysNotToBlockICMPHarder(t *testing.T) {
	got := runPathMTU(context.Background(), mtuEnv(t, 1492, 1492))

	wantMentions(t, got, "do not fix this by blocking icmp", "fragmentation needed")
}

func TestPathMTUFallsBackToTheInterfaceHoldingTheLANAddress(t *testing.T) {
	env := mtuEnv(t, 1492, 0)
	env.PathMTU = &fake.PathMTU{Err: netprobe.ErrNotSupported}

	got := runPathMTU(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "enp3s0", "1492")
}

// Reporting "whose MTU is 0 bytes" would be worse than saying nothing.
func TestPathMTUDoesNotPrintAnUnknownInterfaceMTU(t *testing.T) {
	env := mtuEnv(t, 0, 1492)

	got := runPathMTU(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	for _, line := range got.Detail {
		if strings.Contains(line, "0 bytes") {
			t.Errorf("an unknown MTU was printed as a number: %q", line)
		}
	}
	wantMentions(t, got, "did not report")
}

// Windows holds no cached path MTU anywhere, so what it can report is the
// egress link's own size. Reading that as a route MTU below the interface MTU
// invents a discovery: "something upstream told this host that a full-size
// packet was too big", about a host nothing upstream has said anything to.
func TestPathMTUNeverReadsALinkMTUAsACachedDiscovery(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.GOOS = "windows"
	env.State.LANAddrs = []netip.Addr{netip.MustParseAddr("192.168.1.25")}
	env.Interfaces = &fake.Interfaces{Err: errors.New("the adapter list is not readable here")}
	env.PathMTU = &fake.PathMTU{Reading: netprobe.MTUReading{
		Interface: "Ethernet",
		LinkMTU:   1420,
		Source:    "netsh interface ipv4 show route",
	}}

	got := runPathMTU(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	if got.Facts["route_mtu"] != 0 {
		t.Errorf("route_mtu fact = %v, want 0: netsh reported no cached path MTU", got.Facts["route_mtu"])
	}
	if got.Facts["interface_mtu"] != 1420 {
		t.Errorf("interface_mtu fact = %v, want the link MTU the platform reported", got.Facts["interface_mtu"])
	}
	for _, line := range append(got.Detail, got.Summary) {
		for _, forbidden := range []string{"routing table reports", "already lowered", "cached path MTU"} {
			if strings.Contains(line, forbidden) {
				t.Errorf("a link MTU was reported as a cached discovery: %q", line)
			}
		}
	}
	wantMentions(t, got, "ethernet", "1420")
}
