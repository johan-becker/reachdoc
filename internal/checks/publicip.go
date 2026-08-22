package checks

import (
	"context"
	"fmt"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// PublicIP reports the addresses the public internet sees for this host. The
// discovery itself is memoised on Env, because the NAT check needs the answer
// one step earlier than this check reports it.
func PublicIP() Check {
	return New("public_ip", "Public IP", runPublicIP)
}

func runPublicIP(ctx context.Context, env *Env) Result {
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is somewhere else, so this machine's public address is not the one that matters.", env.Target.Host))
	}

	v4, v6, err4, err6 := env.PublicAddrs(ctx)
	res := Result{Facts: map[string]any{}}
	if v4.Addr.IsValid() {
		res.Facts["ipv4"] = v4.Addr.String()
		res.Facts["ipv4_source"] = v4.Source
		res = res.withDetail(fmt.Sprintf("IPv4: %s (reported by %s)", v4.Addr, v4.Source))
	} else if err4 != nil {
		res = res.withDetail("IPv4: not discovered - " + err4.Error())
	}
	if v6.Addr.IsValid() {
		res.Facts["ipv6"] = v6.Addr.String()
		res.Facts["ipv6_source"] = v6.Source
		res = res.withDetail(fmt.Sprintf("IPv6: %s (reported by %s)", v6.Addr, v6.Source))
	} else if err6 != nil {
		res = res.withDetail("IPv6: not discovered - " + err6.Error())
	}

	switch {
	case v4.Addr.IsValid() && v6.Addr.IsValid():
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The internet sees this host as %s and %s.", v4.Addr, v6.Addr)
		return res
	case v4.Addr.IsValid():
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The internet sees this host as %s.", v4.Addr)
		res = res.withDetail("No public IPv6 address was found, so this line is IPv4-only. That is common and not a fault, but it does remove IPv6 as a way around carrier-grade NAT.")
		return res
	case v6.Addr.IsValid():
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("This host has public IPv6 (%s) but no public IPv4 address could be discovered.", v6.Addr)
		res = res.withDetail("Everyone on an IPv4-only network -- which is still most mobile networks and many offices -- cannot reach an IPv6-only service.")
		res.Fix = []string{
			"If IPv4 is supposed to work, check that this host has an IPv4 default route and that outbound IPv4 is not blocked.",
			"If the line really is IPv6-only, put the service behind a relay or a dual-stack reverse proxy so IPv4 clients have something to connect to.",
		}
		return res
	default:
		res.Status = StatusFail
		res.Summary = "This host could not discover its own public address, which means it may have no working internet connection at all."
		res = res.withDetail("Every address-discovery endpoint failed. That is what a broken default route, a DNS failure or a captive portal looks like from here.")
		res.Fix = []string{
			"Confirm that ordinary outbound traffic works from this host, for example: curl -sS https://api.ipify.org",
			"If that fails too, fix outbound connectivity first; nothing inbound can work while the host cannot reach the internet.",
			"If outbound works but reachdoc still cannot discover the address, pass --public-ip=ADDRESS to supply it by hand.",
		}
		if err4 != nil {
			res = res.withErr(err4)
		} else if err6 != nil {
			res = res.withErr(err6)
		}
		return res
	}
}

// ExternalReachability asks a third party to connect to the service from the
// public internet. It is off unless --external is given, because it means
// telling somebody else which port of yours to knock on.
func ExternalReachability() Check {
	return New("external_port", "External port reachability", runExternal)
}

func runExternal(ctx context.Context, env *Env) Result {
	port := env.Target.Port
	if !env.External {
		return skip("The outside-in port probe is off by default.").
			withDetail(
				fmt.Sprintf("Turning it on with --external sends your public address and the port number (%d) to the prober endpoint you name with --external-prober, and nothing else.", port),
				"Everything else reachdoc does happens between this host and its own network.")
	}
	if env.ExternalProber == nil {
		return warn("--external was given but no prober endpoint was configured.").
			withFix(
				"Pass --external-prober=URL as well.",
				netprobe.ProbeContract,
			)
	}

	host := externalProbeHost(env)
	if host == "" {
		return warn("There is no address to ask an external prober about.").
			withDetail("The public address of this host is not known, so the prober would have nothing to connect to.")
	}

	cctx, cancel := context.WithTimeout(ctx, env.timeout())
	defer cancel()
	probe, err := env.ExternalProber.ProbePort(cctx, host, port)

	res := Result{Facts: map[string]any{"host": host, "port": port, "endpoint": probe.Endpoint}}
	if err != nil {
		return res.
			withStatus(StatusWarn, fmt.Sprintf("The external prober could not be asked whether %s is open.", hostPort(host, port))).
			withDetail(probe.Detail).
			withFix("Check the --external-prober URL, then try it by hand with curl.", netprobe.ProbeContract).
			withErr(err)
	}
	res.Facts["open"] = probe.Open
	res = res.withDetail(probe.Detail)
	env.State.ExternalPort = netprobe.No
	if probe.Open {
		env.State.ExternalPort = netprobe.Yes
	}

	if probe.Open {
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("%s accepts connections from the public internet.", hostPort(host, port))
		res = res.withDetail("This is the only step that proves the whole path works from the outside in, rather than inferring it.")
		return res
	}

	res.Status = StatusFail
	res.Summary = fmt.Sprintf("%s is not reachable from the public internet.", hostPort(host, port))
	res = res.withDetail("Everything up to the router looked healthy, so the packets are being stopped at or before the router.")
	res.Fix = []string{
		fmt.Sprintf("Add a port forward on the router: external TCP %d to %s on this host. The external and internal ports do not have to match, but the external one is the one clients use.", port, hostPort(internalTarget(env), port)),
		"Check that the forward points at this host's current LAN address. A DHCP lease that moved sends the packets to whatever machine holds the old address now.",
		"For IPv6 there is no forwarding: allow inbound TCP to the host's IPv6 address in the router's firewall instead.",
	}
	switch {
	case env.State.NATv4 == NATCarrier:
		res.Fix = append(res.Fix, "Note that this line is behind carrier-grade NAT, so none of the above can work over IPv4. See the NAT step for what does.")
	case port == 25 || port == 80 || port == 443:
		res.Fix = append(res.Fix, fmt.Sprintf("Many consumer ISPs block inbound port %d outright. If the forward is definitely correct, try a different external port (for example 8443) before assuming the router is at fault.", port))
	}
	return res
}

// externalProbeHost picks what to tell the prober to connect to: the public
// address of this host, or the target's own name when it is somewhere else.
func externalProbeHost(env *Env) string {
	if local, known := targetIsThisHost(env); known && !local {
		return env.Target.Host
	}
	if v4 := env.State.PublicV4.Addr; v4.IsValid() {
		return v4.String()
	}
	if !env.Target.IsIP() && env.Target.Host != "" {
		return env.Target.Host
	}
	if v6 := env.State.PublicV6.Addr; v6.IsValid() {
		return v6.String()
	}
	return ""
}

// internalTarget is the address to point a port forward, or a split-horizon
// DNS answer, at.
//
// It is not simply the first of this host's addresses. LANAddrs carries every
// address the host holds, carrier-grade NAT space included, and they are
// sorted numerically -- so on any machine running Tailscale the 100.64.0.0/10
// tailnet address sorts ahead of the RFC 1918 one and used to win. A router
// cannot route to a tailnet address: offering one as a forwarding target names
// exactly the mistake reachdoc exists to catch, and --fix-script writes it
// into a file the README tells the reader to run.
func internalTarget(env *Env) string {
	// RFC 1918 and RFC 4193 first: those are the addresses a router on this
	// LAN can actually deliver to.
	for _, a := range env.State.LANAddrs {
		if netprobe.Classify(a) == netprobe.ClassPrivate {
			return a.String()
		}
	}
	// Then anything that is not carrier-grade space -- a host holding a public
	// address directly is behind no NAT at all, and its own address is the
	// right one to name.
	for _, a := range env.State.LANAddrs {
		if netprobe.Classify(a) != netprobe.ClassCGNAT {
			return a.String()
		}
	}
	if len(env.State.LANAddrs) > 0 {
		return env.State.LANAddrs[0].String()
	}
	return "this host's LAN address"
}
