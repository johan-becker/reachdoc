package checks

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// gatewayProbePorts are ports a home router is likely to answer on. Either a
// connection or a refusal proves the gateway is there; only silence does not.
var gatewayProbePorts = []int{80, 443, 53}

// DefaultGateway finds the default route and confirms the router answers.
func DefaultGateway() Check {
	return New("default_gateway", "Default gateway", runDefaultGateway)
}

func runDefaultGateway(ctx context.Context, env *Env) Result {
	if env.Gateways == nil {
		return warn("No way to read the routing table was configured.")
	}
	gws, err := env.Gateways.DefaultGateways(ctx)
	if err != nil {
		if errors.Is(err, netprobe.ErrNotSupported) {
			return warn("The routing table cannot be read on this platform.").
				withDetail("Everything after this step still works; only the router-is-reachable confirmation is missing.").
				withErr(err)
		}
		return warn("The default route could not be read.").withErr(err)
	}
	if len(gws) == 0 {
		return fail("This host has no default route, so it cannot reach anything outside its own subnet.").
			withFix(
				"Check that the router handed out a gateway address over DHCP, or set one manually.",
				"On Linux: ip route show default. On macOS: netstat -rn | head. On Windows: route print.",
			).
			withFact("gateways", []string{})
	}
	env.State.Gateways = gws

	var names []string
	for _, g := range gws {
		names = append(names, GatewayName(g))
	}
	res := Result{Facts: map[string]any{"gateways": names}}

	if env.Dialer == nil {
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("Default gateway: %s.", joinGateways(gws))
		return res
	}

	var answered []string
	var detail []string
	for _, g := range gws {
		var got netprobe.DialOutcome
		for _, port := range gatewayProbePorts {
			outcome, _, _ := probeAddr(ctx, env, gatewayDialAddr(g), port)
			got = outcome
			if outcome.HostAnswered() {
				answered = append(answered, GatewayName(g))
				break
			}
		}
		detail = append(detail, fmt.Sprintf("%s via %s - %s", GatewayName(g), ifaceName(g), got.Describe()))
	}
	res.Detail = detail
	res.Facts["answered"] = answered

	if len(answered) > 0 {
		res.Status = StatusPass
		// Name the routers that actually answered rather than all of them: a
		// host with tunnels has several default routes and most of them are
		// silent by design.
		res.Summary = fmt.Sprintf("The default gateway %s is reachable.", joinStrings(answered))
		if len(answered) < len(gws) {
			res.Detail = append(res.Detail,
				fmt.Sprintf("There are %d default routes on this host; the others did not answer, which is normal for VPN and tunnel interfaces.", len(gws)))
		}
		return res
	}
	res.Status = StatusWarn
	res.Summary = fmt.Sprintf("The default gateway %s did not answer on any probed port.", joinGateways(gws))
	res.Detail = append(res.Detail,
		"That is not conclusive: many routers drop unsolicited traffic to themselves, and reachdoc only knocks on a few common ports rather than sending ICMP, which would need root.")
	res.Fix = []string{
		fmt.Sprintf("If the internet works from this host, ignore this. If it does not, ping %s to confirm the router is up.", GatewayName(gws[0])),
	}
	return res
}

// gatewayDialAddr is the address to actually connect to.
//
// The IPv6 default route on an ordinary host is "default via fe80::1 dev eth0",
// and a link-local address means nothing without the interface it belongs to:
// the kernel cannot choose one for an unqualified fe80:: destination, so every
// probe fails and a perfectly healthy router is reported as silent. netip
// carries the zone, and AddrPort renders it as [fe80::1%eth0]:80.
func gatewayDialAddr(g netprobe.Gateway) netip.Addr {
	if g.Interface == "" || g.Addr.Zone() != "" || !g.Addr.Is6() || !g.Addr.IsLinkLocalUnicast() {
		return g.Addr
	}
	return g.Addr.WithZone(g.Interface)
}

func ifaceName(g netprobe.Gateway) string {
	if g.Interface == "" {
		return "an unnamed interface"
	}
	return g.Interface
}

// GatewayName renders a gateway the way the operating system writes it. A
// link-local address is ambiguous without the interface it belongs to -- a host
// with four tunnels really does have four different routers called fe80:: --
// so the zone is put back on.
func GatewayName(g netprobe.Gateway) string {
	if g.Interface != "" && g.Addr.Is6() && g.Addr.IsLinkLocalUnicast() {
		return g.Addr.String() + "%" + g.Interface
	}
	return g.Addr.String()
}

func joinGateways(gws []netprobe.Gateway) string {
	out := make([]string, 0, len(gws))
	for _, g := range gws {
		out = append(out, GatewayName(g))
	}
	return joinStrings(out)
}

func joinStrings(in []string) string {
	switch len(in) {
	case 0:
		return "(none)"
	case 1:
		return in[0]
	}
	s := ""
	for i, v := range in {
		switch {
		case i == 0:
			s = v
		case i == len(in)-1:
			s += " and " + v
		default:
			s += ", " + v
		}
	}
	return s
}
