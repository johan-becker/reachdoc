package checks

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// PathMTUAndMSS reports how big a packet may be on the way out of this host,
// and what that means for TCP.
//
// It exists for the failure nobody diagnoses correctly: the connection is
// established, small responses arrive, and anything large hangs forever. That
// is a path MTU black hole. The handshake and the first few packets are small
// enough to pass; the first full-size segment is too big; the router that has
// to drop it should answer with an ICMP "fragmentation needed", and something
// on the path filters ICMP, so the sender never learns and simply retransmits
// the same too-big packet until the connection dies. Every other diagnostic
// says the service is up, because by every other measure it is.
//
// reachdoc cannot measure a path MTU without a raw socket, so this step
// reports the two things it can read honestly -- the MTU of the link the
// packets leave by, and any smaller MTU the kernel has already cached for a
// route -- and hands over the one command that settles the rest.
func PathMTUAndMSS() Check {
	return New("path_mtu", "Path MTU and MSS", runPathMTU)
}

// probeDestinationV4 is the address the routing table is asked about. It is a
// documentation address (RFC 5737), so the query follows the default route
// without naming a real third party, and a route lookup sends no packets.
var probeDestinationV4 = netip.MustParseAddr("192.0.2.1")

func runPathMTU(ctx context.Context, env *Env) Result {
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is somewhere else, so this host's packet size says nothing about the path to it.", env.Target.Host))
	}

	reading := readRouteMTU(ctx, env)
	iface, ifaceMTU := egressInterface(env, reading.Interface)
	if ifaceMTU == 0 && reading.LinkMTU > 0 {
		// The platform named the egress link's own MTU and this host's
		// interface list does not spell the adapter the same way. It is still
		// a link MTU, so it goes where a link MTU goes.
		ifaceMTU = reading.LinkMTU
	}
	if ifaceMTU == 0 && reading.RouteMTU == 0 {
		return skip("The size of a packet on the way out of this host could not be read on this platform.")
	}

	mtu := ifaceMTU
	if mtu == 0 || (reading.RouteMTU > 0 && reading.RouteMTU < mtu) {
		mtu = reading.RouteMTU
	}
	mss := netprobe.MSSFor(mtu, false)

	res := Result{Facts: map[string]any{
		"interface":     iface,
		"interface_mtu": ifaceMTU,
		"route_mtu":     reading.RouteMTU,
		"mtu":           mtu,
		"mss":           mss,
		"mss_ipv6":      netprobe.MSSFor(mtu, true),
	}}
	if iface != "" && ifaceMTU > 0 {
		res = res.withDetail(fmt.Sprintf("Packets leave by %s, whose MTU is %d bytes.", iface, ifaceMTU))
	} else if iface != "" {
		res = res.withDetail(fmt.Sprintf("Packets leave by %s, whose own MTU this platform did not report.", iface))
	}
	if reading.RouteMTU > 0 && reading.Source != "" {
		res = res.withDetail(fmt.Sprintf("The routing table reports an MTU of %d for the route to the internet (%s).", reading.RouteMTU, reading.Source))
	}
	res = res.withDetail(fmt.Sprintf("A %d byte MTU implies a TCP MSS of %d over IPv4 and %d over IPv6.", mtu, mss, netprobe.MSSFor(mtu, true)))
	if why := netprobe.DescribeMTU(mtu); why != "" {
		res = res.withDetail("That is " + why + ".")
	}
	if tunnels := tunnelInterfaces(env, iface); len(tunnels) > 0 {
		res = res.withDetail("This host also has " + joinStrings(tunnels) + ". Traffic routed through one of those carries a smaller MTU than the figure above.")
	}

	switch {
	case reading.RouteMTU > 0 && ifaceMTU > 0 && reading.RouteMTU < ifaceMTU:
		// The kernel lowered the MTU for this route, which only happens after
		// something already sent a packet that was too big and was told so.
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("Path MTU discovery has already lowered the route to the internet from %d to %d bytes.", ifaceMTU, reading.RouteMTU)
		res = res.withDetail(
			"A cached path MTU below the interface MTU is not a guess: something upstream told this host that a full-size packet was too big. Every device on the path has to be told the same thing, and the ones that are not will keep sending packets that get dropped.",
			blackHoleExplanation)
		res.Fix = append(mssClampFix(env, reading.RouteMTU), pathMTUProof(env)...)
		return res

	case mtu > 0 && mtu < netprobe.MinIPv6MTU:
		// Below 1280 IPv6 is not merely degraded, it is not allowed to run.
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("The link out of this host carries only %d byte packets, below the %d byte minimum IPv6 requires (RFC 8200).", mtu, netprobe.MinIPv6MTU)
		res = res.withDetail(
			"IPv6 has no in-flight fragmentation, so a link that cannot carry 1280 bytes cannot carry IPv6 at all. IPv4 still works, at an MSS small enough to cost real throughput.")
		res.Fix = append([]string{
			fmt.Sprintf("Raise the MTU of this link to at least %d, or IPv6 cannot run over it.", netprobe.MinIPv6MTU),
		}, mssClampFix(env, mtu)...)
		return res

	case mtu > 0 && mtu < 1500:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The link out of this host carries %d byte packets, not 1500, so TCP has to negotiate an MSS of %d.", mtu, mss)
		res = res.withDetail(
			"That works as long as every device on the path agrees. It stops working the moment one of them assumes 1500 and something drops the oversized packet without saying so.",
			blackHoleExplanation)
		res.Fix = append(mssClampFix(env, mtu), pathMTUProof(env)...)
		return res

	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The link out of this host carries full-size %d byte packets, implying a TCP MSS of %d.", mtu, mss)
		res = res.withDetail(
			"Nothing on this host reduces the packet size. That does not rule out a smaller link further along -- a PPPoE router two hops away is invisible from here -- and the symptom to watch for is a service that connects, answers small requests, and hangs on large ones.",
			blackHoleExplanation)
		res = res.withFix(pathMTUProof(env)...)
		return res
	}
}

// blackHoleExplanation is the paragraph the whole check exists to deliver.
const blackHoleExplanation = "The failure this causes does not look like a network failure. TCP connects, " +
	"small pages load, and any response bigger than one segment stops dead: a large photo, a file download, " +
	"a page with a long list. The too-big packet should come back as an ICMP \"fragmentation needed\", and a " +
	"firewall that blocks all ICMP swallows it, so the sender never finds out and retransmits the same packet " +
	"until the connection times out. That is a path MTU black hole."

// mssClampFix is the remedy: make the router rewrite the MSS in the SYN so
// that neither end ever offers a segment the path cannot carry.
func mssClampFix(env *Env, mtu int) []string {
	mss := netprobe.MSSFor(mtu, false)
	fix := []string{
		fmt.Sprintf("Clamp the TCP MSS on the router that owns the small link, so no connection ever negotiates more than %d bytes:", mss),
		"Linux router: sudo iptables -t mangle -A FORWARD -p tcp --syn -j TCPMSS --clamp-mss-to-pmtu",
		fmt.Sprintf("nftables router: sudo nft add rule inet filter forward tcp flags syn tcp option maxseg size set %d", mss),
		"Consumer router: the setting is usually called \"MSS clamping\", \"MTU\" or \"MSS\" on the WAN or PPPoE page. Most routers do it by default; the ones that do not cause exactly this.",
		"Do not fix this by blocking ICMP harder. Path MTU discovery is carried by ICMP type 3 code 4 (fragmentation needed) and ICMPv6 type 2 (packet too big); allowing those two is what makes the problem disappear on its own.",
	}
	if env != nil && len(env.State.GlobalV6) > 0 {
		fix = append(fix, "IPv6 has no fragmentation at all: a router cannot split an oversized packet, only reject it. Allowing ICMPv6 \"packet too big\" inbound is not optional there.")
	}
	return fix
}

// pathMTUProof is the one command that settles what the real path MTU is: a
// don't-fragment ping, shrunk until it gets through.
func pathMTUProof(env *Env) []string {
	switch env.GOOS {
	case "linux", "android":
		return []string{
			"Measure the real path MTU: ping -M do -s 1472 -c 2 1.1.1.1 sends a full 1500 byte packet that may not be fragmented. Lower 1472 until it succeeds; the last working size plus 28 is the path MTU.",
		}
	case "windows":
		return []string{
			"Measure the real path MTU: ping -f -l 1472 -n 2 1.1.1.1 sends a full 1500 byte packet that may not be fragmented. Lower 1472 until it succeeds; the last working size plus 28 is the path MTU.",
		}
	default:
		return []string{
			"Measure the real path MTU: ping -D -s 1472 -c 2 1.1.1.1 sends a full 1500 byte packet that may not be fragmented. Lower 1472 until it succeeds; the last working size plus 28 is the path MTU.",
		}
	}
}

// readRouteMTU asks the routing table about the way to the internet. The
// lookup is local: it decides a route, it sends nothing.
func readRouteMTU(ctx context.Context, env *Env) netprobe.MTUReading {
	if env.PathMTU == nil {
		return netprobe.MTUReading{}
	}
	cctx, cancel := context.WithTimeout(ctx, env.timeout())
	defer cancel()
	reading, err := env.PathMTU.Read(cctx, probeDestinationV4)
	if err != nil {
		return netprobe.MTUReading{}
	}
	return reading
}

// egressInterface picks the interface packets leave by: the one the routing
// table named, or failing that the one holding this host's LAN address.
func egressInterface(env *Env, named string) (name string, mtu int) {
	if env.Interfaces == nil {
		return named, 0
	}
	ifaces, err := env.Interfaces.Interfaces()
	if err != nil {
		return named, 0
	}
	if named != "" {
		for _, ifc := range ifaces {
			if ifc.Name == named {
				return ifc.Name, ifc.MTU
			}
		}
	}
	for _, want := range env.State.LANAddrs {
		for _, ifc := range ifaces {
			if ifc.Loopback || !ifc.Up {
				continue
			}
			for _, p := range ifc.Addrs {
				if p.Addr().Unmap() == want.Unmap() {
					return ifc.Name, ifc.MTU
				}
			}
		}
	}
	return named, 0
}

// tunnelInterfaces names the up interfaces that carry a smaller MTU than the
// one traffic is leaving by, because a route through one of them behaves
// differently from the figure this check reports.
func tunnelInterfaces(env *Env, egress string) []string {
	if env.Interfaces == nil {
		return nil
	}
	ifaces, err := env.Interfaces.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifaces {
		if ifc.Loopback || !ifc.Up || ifc.Name == egress || ifc.MTU == 0 || ifc.MTU >= 1500 {
			continue
		}
		out = append(out, fmt.Sprintf("%s at %d bytes", ifc.Name, ifc.MTU))
	}
	return out
}
