package checks

import (
	"context"
	"fmt"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// DualStack is the last step: it compares what DNS promises about IPv6 with
// what this host can actually do over IPv6.
//
// The failure it exists for is an AAAA record left behind on a host that has no
// working IPv6. Clients with IPv6 try the AAAA first, so they wait for a
// timeout on every visit while the owner, testing from an IPv4-only network,
// sees nothing wrong at all.
func DualStack() Check {
	return New("dual_stack", "IPv6 and dual stack", runDualStack)
}

func runDualStack(_ context.Context, env *Env) Result {
	if local, known := targetIsThisHost(env); known && !local {
		// Everything this step reasons from -- this host's IPv6 addresses, its
		// default routes, its public address -- belongs to this machine, so
		// for a service somewhere else it would be advice about the wrong host.
		return skip(fmt.Sprintf("%s is somewhere else, so this host's IPv6 situation says nothing about how it is published.", env.Target.Host))
	}
	var (
		aaaa        = env.State.DNSAAAA
		a           = env.State.DNSA
		globalV6    = env.State.GlobalV6
		hasGlobalV6 = len(globalV6) > 0
		publicV6    = env.State.PublicV6.Addr
		hasV6Route  = hasIPv6Gateway(env.State.Gateways)
	)

	res := Result{Facts: map[string]any{
		"aaaa_records":       recordStrings(aaaa),
		"host_ipv6":          addrStrings(globalV6),
		"ipv6_default_route": hasV6Route,
	}}
	if publicV6.IsValid() {
		res.Facts["public_ipv6"] = publicV6.String()
	}
	res = res.withDetail(
		"AAAA records for the target: "+joinStrings(recordStrings(aaaa)),
		"Globally routable IPv6 addresses on this host: "+joinStrings(addrStrings(globalV6)),
	)

	if env.Target.IsIP() && env.Target.IP.Is6() && !hasGlobalV6 {
		return res.withStatus(StatusFail, fmt.Sprintf("The target %s is an IPv6 address, but this host has no globally routable IPv6 address.", env.Target.Host)).
			withDetail("Without an IPv6 address of its own, this host cannot open an IPv6 connection at all, so it cannot test the target either.").
			withFix("Diagnose from a host that has IPv6, or use the service's IPv4 address instead.")
	}

	switch {
	case len(aaaa) > 0 && !hasGlobalV6:
		return res.withStatus(StatusFail, fmt.Sprintf("%s publishes an AAAA record, but this host has no globally routable IPv6 address.", env.Target.Host)).
			withDetail(
				"Every client with IPv6 tries the AAAA record first. It leads nowhere, so those visitors wait for a connection timeout on each attempt before falling back to IPv4, and some give up first.",
				"From an IPv4-only network -- most mobile data, many offices -- the site looks perfectly fine, which is why this one survives for months.").
			withFix(
				fmt.Sprintf("Remove the AAAA record for %s until IPv6 works here. A missing AAAA costs nothing; a wrong one costs every IPv6 visitor a timeout.", env.Target.Host),
				"Or fix IPv6 on this host: check that the router hands out a prefix (a /56 or /64 via DHCPv6-PD) and that this interface accepts router advertisements.",
			)

	case len(aaaa) > 0 && !hasV6Route && len(env.State.Gateways) > 0:
		return res.withStatus(StatusWarn, fmt.Sprintf("%s publishes an AAAA record and this host has an IPv6 address, but there is no IPv6 default route.", env.Target.Host)).
			withDetail("An address without a route reaches the local network and nothing beyond it, so inbound IPv6 may work while outbound does not, or neither may.").
			withFix(
				"Check for a default route: ip -6 route show default. If there is none, the router is not sending router advertisements with a default lifetime.",
			)

	case len(aaaa) > 0 && !publicV6.IsValid():
		return res.withStatus(StatusWarn, fmt.Sprintf("%s publishes an AAAA record, but this host could not confirm that it reaches the IPv6 internet.", env.Target.Host)).
			withDetail("The address exists locally; whether packets get out could not be established. IPv6 that half works is worse than no IPv6, because clients prefer it.").
			withFix("Test it directly: curl -6 https://api6.ipify.org")

	case len(aaaa) > 0 && len(a) == 0:
		return res.withStatus(StatusWarn, fmt.Sprintf("%s is reachable over IPv6 only: there is no A record.", env.Target.Host)).
			withDetail("Clients on IPv4-only networks cannot reach it at all, and that is still most mobile networks and a great many offices.").
			withFix(
				"Add an A record as well if the service is meant for the general public.",
				"If this line has no usable public IPv4 address, put the service behind a dual-stack relay or reverse proxy so IPv4 clients have something to connect to.",
			)

	case len(aaaa) > 0:
		return res.withStatus(StatusPass, fmt.Sprintf("%s is dual stack: an A record and an AAAA record, and this host has working IPv6.", env.Target.Host))

	case hasGlobalV6 && env.State.NATv4 == NATCarrier:
		return res.withStatus(StatusWarn, "This host has working IPv6 but publishes no AAAA record, which is the way out of carrier-grade NAT.").
			withDetail(
				fmt.Sprintf("IPv6 gives this host its own globally routable address (%s) with no carrier NAT in front of it. That is the one path to the service that does not depend on the ISP handing out a public IPv4 address.", joinAddrs(globalV6)),
				"IPv6 has no port forwarding: inbound works as soon as the router's IPv6 firewall allows the port.").
			withFix(
				fmt.Sprintf("Publish an AAAA record for %s pointing at %s.", env.Target.Host, globalV6[0]),
				"Allow inbound TCP to that address and port in the router's IPv6 firewall.",
				"Check whether the prefix is stable. Many ISPs hand out a new one on reconnect, in which case the AAAA record needs a dynamic-DNS updater too.",
			)

	case hasGlobalV6:
		return res.withStatus(StatusPass, "IPv4 works and this host also has IPv6, which is not being advertised.").
			withDetail(fmt.Sprintf("Adding an AAAA record for %s pointing at %s would make the service reachable from IPv6-only clients as well. Nothing is broken without it.", env.Target.Host, globalV6[0]))

	default:
		return res.withStatus(StatusPass, "This host is IPv4-only, and nothing promises otherwise.").
			withDetail("No AAAA record and no IPv6 address, which is consistent. Clients will use IPv4 and no one waits for a failing IPv6 attempt.")
	}
}

func hasIPv6Gateway(gateways []netprobe.Gateway) bool {
	for _, g := range gateways {
		if g.Addr.Is6() && !g.Addr.Is4In6() {
			return true
		}
	}
	return false
}
