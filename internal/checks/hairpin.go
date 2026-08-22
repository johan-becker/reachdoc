package checks

import (
	"context"
	"fmt"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// HairpinNAT connects to this line's own public address from inside the LAN.
//
// It exists for the complaint that wastes whole evenings: "it works from my
// phone on mobile data but not from my laptop at home". A router that does not
// support NAT loopback -- hairpinning -- drops a packet whose source and
// destination are both on its inside, so the service looks broken from the one
// place its owner tests it from and works perfectly for everybody else.
//
// The verdict is never a failure. A missing hairpin does not stop a single
// visitor from reaching the service, and calling it one would send people to
// rebuild a port forward that is already correct.
func HairpinNAT() Check {
	return New("hairpin_nat", "Hairpin NAT", runHairpin)
}

func runHairpin(ctx context.Context, env *Env) Result {
	port := env.Target.Port
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is somewhere else, so this LAN's loopback behaviour says nothing about it.", env.Target.Host))
	}
	public := env.State.PublicV4.Addr
	if !public.IsValid() {
		return skip("This line's public IPv4 address is not known, so there is nothing to connect back to.")
	}
	if env.Dialer == nil {
		return skip("No dialer was configured, so the loopback path could not be tested.")
	}
	switch env.State.NATv4 {
	case NATDirect:
		return skip("This host holds the public address itself, so there is no router to hairpin through.")
	case NATCarrier:
		return skip(fmt.Sprintf("%s belongs to the carrier, not to this line, so connecting to it from here proves nothing.", public))
	case NATUnknown:
		return skip("How many translations sit in front of this host is not known, so a failed connection back to the public address could not be interpreted.")
	}

	outcome, _, _ := probeAddr(ctx, env, public, port)
	res := Result{Facts: map[string]any{
		"public_ipv4": public.String(),
		"port":        port,
		"outcome":     string(outcome),
	}}
	res = res.withDetail(fmt.Sprintf("%s from inside the LAN - %s", addrPort(public, port), outcome.Describe()))

	if outcome == netprobe.OutcomeConnected {
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The router hairpins: %s answers from inside the LAN as well as from outside.", addrPort(public, port))
		res = res.withDetail("NAT loopback works here, so the same address and the same name behave the same way at home as they do anywhere else. That is worth knowing, because it means a failure you see from this network is a real failure.")
		return res
	}

	res.Status = StatusWarn
	res = res.withDetail(
		"A packet sent from inside the LAN to this line's own public address has to be turned around by the router, translated twice, and handed back in. Many consumer routers simply drop it. That is called missing NAT loopback, or missing hairpinning.",
		"It affects only clients on this network. Everyone on the internet, and everyone on mobile data, is unaffected -- which is exactly why it survives so long: the one person who tests it is standing on the one network where it cannot work.")

	switch env.State.ExternalPort {
	case netprobe.Yes:
		// The outside says the port is open, so the forward is right and the
		// only thing that failed is the turn-around inside the router.
		res.Summary = fmt.Sprintf("The port is open from the internet but %s cannot be reached from inside the LAN: the router does not hairpin.", addrPort(public, port))
		res = res.withDetail("An external prober reached this port from the internet during this run, so the port forward is correct and nothing is blocking it. Only the loopback path is missing.")
		res.Fix = []string{
			"Nothing is broken for your visitors. Do not change the port forward.",
			splitHorizonFix(env, port),
			"Some routers call the missing feature NAT loopback, hairpin NAT or reflection, and can turn it on. Most consumer routers cannot.",
		}
	default:
		res.Summary = fmt.Sprintf("%s could not be reached from inside the LAN, which from here is either a missing port forward or a router that does not hairpin.", addrPort(public, port))
		res = res.withDetail("Those two look identical from inside the network and have opposite fixes, and no test run on this side of the router can tell them apart.")
		res.Fix = []string{
			"Settle it from outside: open the service from a phone on mobile data with Wi-Fi turned off, or run reachdoc again with --external and --external-prober=URL.",
			"If it works from outside, the forward is fine and this is only missing NAT loopback. " + splitHorizonFix(env, port),
			fmt.Sprintf("If it fails from outside too, the forward is the problem: external TCP %d -> %s port %d on the router.", port, internalTarget(env), port),
		}
	}
	return res
}

// splitHorizonFix is what clients on this LAN should be told to do when the
// router will not turn a packet around.
//
// A name can be answered differently inside the LAN than outside it. An
// address cannot: there is nothing to point anywhere, and telling somebody to
// "point 192.168.1.25 at 192.168.1.25 in the router's DNS" is a report
// contradicting itself four lines after it has said "the target is an address,
// so no name has to resolve".
func splitHorizonFix(env *Env, port int) string {
	if env.Target.IsIP() {
		return fmt.Sprintf("Clients on this LAN should connect to %s directly; only the public address needs the router to turn a packet around.",
			hostPort(internalTarget(env), port))
	}
	return fmt.Sprintf("To make the name work at home as well, give your LAN a split-horizon answer: point %s at %s in the router's DNS, in Pi-hole, in dnsmasq, or in /etc/hosts on the machines that need it.",
		env.Target.Host, internalTarget(env))
}
