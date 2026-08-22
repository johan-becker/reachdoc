package checks

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// LANReachability connects to the service on the host's own LAN address. It is
// the first step that sends a packet through the network stack rather than
// reading configuration, so it is where a local firewall shows up.
func LANReachability() Check {
	return New("lan_reachability", "LAN reachability", runLANReachability)
}

func runLANReachability(ctx context.Context, env *Env) Result {
	port := env.Target.Port
	if local, known := targetIsThisHost(env); known && !local {
		// Connecting to this host's own addresses on the target's port number
		// measures whatever happens to run here, not the service being
		// diagnosed, and either verdict would be about the wrong machine.
		return skip(fmt.Sprintf("%s is somewhere else, so this host's own LAN addresses say nothing about it.", env.Target.Host)).
			withDetail("Run reachdoc on the machine that serves the service for the steps that read local state.")
	}
	addrs := env.State.LANAddrs
	if len(addrs) == 0 {
		return skip("This host has no LAN address to connect to.")
	}
	if env.Dialer == nil {
		return warn("No dialer was configured, so LAN reachability could not be tested.")
	}

	type attempt struct {
		addr    netip.Addr
		outcome netprobe.DialOutcome
	}
	var attempts []attempt
	var connected []netip.Addr
	var refused, timedOut, unreachable, failed []netip.Addr

	for _, a := range addrs {
		outcome, _, _ := probeAddr(ctx, env, a, port)
		attempts = append(attempts, attempt{a, outcome})
		switch outcome {
		case netprobe.OutcomeConnected:
			connected = append(connected, a)
		case netprobe.OutcomeRefused:
			refused = append(refused, a)
		case netprobe.OutcomeTimeout:
			timedOut = append(timedOut, a)
		case netprobe.OutcomeUnreachable:
			unreachable = append(unreachable, a)
		default:
			failed = append(failed, a)
		}
	}

	detail := make([]string, 0, len(attempts)+1)
	facts := map[string]string{}
	for _, at := range attempts {
		detail = append(detail, fmt.Sprintf("%s - %s", addrPort(at.addr, port), at.outcome.Describe()))
		facts[at.addr.String()] = string(at.outcome)
	}

	res := Result{Facts: map[string]any{"port": port, "attempts": facts}}
	res.Detail = detail

	switch {
	case len(connected) > 0:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The service accepts connections on this host's own LAN address (%s).", joinAddrs(connected))
		res.Detail = append(res.Detail,
			"This connection came from the host itself. A host firewall that filters by source interface can still block other machines, so this is good news rather than proof.")
	case len(refused) > 0:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("The host refused the connection on %s, so nothing is listening on that interface.", addrPort(refused[0], port))
		res.Detail = append(res.Detail,
			"A refusal means the packet arrived and the kernel answered with RST: there is no firewall dropping it, there is simply no socket bound to that address.")
		res.Fix = []string{
			"Bind the service to 0.0.0.0 (all IPv4 interfaces) or :: rather than to a single address, then restart it.",
			fmt.Sprintf("If it is deliberately bound elsewhere, point reachdoc at the address it is bound to instead of %s.", refused[0]),
		}
	case len(timedOut) > 0:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Connections to this host's own LAN address %s are being dropped.", addrPort(timedOut[0], port))
		res.Detail = append(res.Detail,
			"The packets are not being refused, they disappear. That is what a firewall DROP rule looks like, as opposed to a closed port, which answers with RST.")
		res.Fix = []string{
			"Check the local firewall result above and add an allow rule for this port.",
			"If the service runs in a container or a VM, check the container's own network namespace as well: a published port with nothing listening inside the container behaves exactly like this.",
		}
	case len(unreachable) > 0:
		// The kernel refused to send the packet at all. That is a routing or
		// interface problem, and calling it a firewall DROP -- which is what
		// the timeout branch says -- sends people to the wrong rule list.
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("This host has no route to its own address %s.", addrPort(unreachable[0], port))
		res.Detail = append(res.Detail,
			"The connection attempt never left the host: the kernel had no route for that destination. Nothing was dropped and no firewall was involved.")
		res.Fix = []string{
			fmt.Sprintf("Check that the interface holding %s is up and that its route is present: ip route get %s on Linux, route -n get %s on macOS.", unreachable[0], unreachable[0], unreachable[0]),
			"An address left over from an interface that is now down looks exactly like this.",
		}
	default:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The connection to this host's own LAN address %s could not be completed.", addrPort(failed[0], port))
		res.Detail = append(res.Detail,
			"The attempt failed for a reason that is neither a refusal, a timeout nor a missing route, so nothing can be concluded about a firewall from it.")
		res.Fix = []string{
			fmt.Sprintf("Try it by hand and read the error: nc -vz %s %d, or curl -v telnet://%s.", failed[0], port, addrPort(failed[0], port)),
		}
	}
	return res
}
