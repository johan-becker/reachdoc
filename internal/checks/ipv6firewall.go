package checks

import (
	"context"
	"fmt"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// IPv6Firewall reports the host's IPv6 packet filter separately from its IPv4
// one.
//
// A Linux host keeps two rulesets. The IPv4 one gets written, because that is
// the one a port forward needs; the IPv6 one is left at whatever the
// distribution shipped, which is usually a default-deny policy with no rule
// for the service. The result is a host that is reachable over IPv4 and
// silently unreachable over IPv6, published in an AAAA record that every
// IPv6 client tries first.
//
// The rule this check exists to enforce is that one family's success never
// stands in for the other's. reachdoc reports each family on its own evidence
// and says which one it is talking about.
func IPv6Firewall() Check {
	return New("ipv6_firewall", "IPv6 firewall", runIPv6Firewall)
}

func runIPv6Firewall(ctx context.Context, env *Env) Result {
	port := env.Target.Port
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is not this machine, so its IPv6 ruleset cannot be inspected from here.", env.Target.Host))
	}
	if len(env.State.GlobalV6) == 0 {
		return skip("This host has no globally routable IPv6 address, so there is no inbound IPv6 path to filter.").
			withDetail("A firewall rule for a family the host does not have changes nothing. The dual-stack step covers whether IPv6 ought to be working here.")
	}
	if env.Firewall == nil {
		return warn("No firewall inspector was configured, so the IPv6 ruleset was not read.")
	}

	statuses, err := env.Firewall.Inspect(ctx, port, "tcp")
	if err != nil || len(statuses) == 0 {
		return warn("The IPv6 ruleset on this host could not be inspected.").
			withDetail("Reading it usually needs root.").
			withFix(
				fmt.Sprintf("sudo ip6tables -S | grep -- '--dport %d'", port),
				"sudo nft list ruleset ip6",
				"sudo ufw status verbose  (ufw writes both families from one rule set)",
			).
			withFact("tools", []string{}).
			withErr(err)
	}

	var (
		blockers []netprobe.FirewallStatus
		unknowns []netprobe.FirewallStatus
		allowers []netprobe.FirewallStatus
		detail   []string
		tools    []string
		facts    = map[string]string{}
	)
	for _, st := range statuses {
		if !st.Family.Covers(netprobe.FamilyIPv6) {
			continue
		}
		tools = append(tools, st.Tool)
		facts[st.Tool] = st.PortAllowed.String()
		detail = append(detail, fmt.Sprintf("%s: %s", st.Tool, st.Summary))
		for _, n := range st.Notes {
			detail = append(detail, "  "+n)
		}
		switch {
		case st.PortAllowed == netprobe.No && st.Active == netprobe.Yes:
			blockers = append(blockers, st)
		case st.PortAllowed == netprobe.Yes && st.Active == netprobe.Yes:
			allowers = append(allowers, st)
		default:
			unknowns = append(unknowns, st)
		}
	}

	res := Result{Detail: detail, Facts: map[string]any{
		"tools":        tools,
		"port_allowed": facts,
		"ipv4_verdict": familyVerdict(statuses, netprobe.FamilyIPv4).String(),
		"ipv6_verdict": familyVerdict(statuses, netprobe.FamilyIPv6).String(),
	}}
	if len(tools) == 0 {
		return res.
			withStatus(StatusWarn, fmt.Sprintf("Nothing on this host reports on inbound IPv6 TCP port %d.", port)).
			withDetail("The tools that answered cover IPv4 only, so the IPv6 ruleset is unread rather than open.").
			withFix(fmt.Sprintf("sudo ip6tables -S | grep -- '--dport %d'", port), "sudo nft list ruleset ip6")
	}

	v4 := familyVerdict(statuses, netprobe.FamilyIPv4)
	address := env.State.GlobalV6[0]

	switch {
	case len(blockers) > 0:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("The IPv6 firewall (%s) blocks inbound TCP port %d, which IPv4 says nothing about.", joinStrings(toolNames(blockers)), port)
		res = res.withDetail(
			fmt.Sprintf("This host holds the globally routable address %s. Over IPv6 there is no NAT and no port forward: the only thing between a visitor and this socket is a firewall rule, and there is none.", address),
			"Two rulesets, two answers. The IPv4 one gets written because a port forward needs it; the IPv6 one keeps whatever the distribution shipped.")
		if v4 == netprobe.Yes {
			res = res.withDetail("IPv4 allows this port. Every test done over IPv4 will pass, and every visitor whose network prefers IPv6 -- which is most mobile networks and a growing share of home lines -- will fail.")
		}
		for _, b := range blockers {
			res.Fix = append(res.Fix, firewallFix(b.Tool, port)...)
		}
		res.Fix = append(res.Fix,
			fmt.Sprintf("Then allow inbound TCP %d to %s in the router's IPv6 firewall as well. reachdoc cannot read that one, and it denies inbound by default on almost every consumer router.", port, address))
		return res

	case len(unknowns) > 0 && len(allowers) == 0:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("Whether inbound IPv6 TCP port %d is allowed on this host could not be established.", port)
		res.Fix = append(res.Fix, "Re-run with sudo for a definite answer, or read the IPv6 ruleset by hand:")
		for _, u := range unknowns {
			res.Fix = append(res.Fix, firewallFix(u.Tool, port)...)
		}
		return res

	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The IPv6 firewall on this host allows inbound TCP port %d.", port)
		res = res.withDetail(
			fmt.Sprintf("This host's globally routable address is %s, and the local ruleset lets the port through.", address),
			"That is only the near half. IPv6 has no port forwarding at all, so the router's own IPv6 firewall is the whole of the remaining path -- and reachdoc cannot read it from here, because it belongs to the router rather than to this host.")
		res = res.withFix(
			fmt.Sprintf("If IPv6 clients still cannot connect, allow inbound TCP %d to %s in the router's IPv6 firewall. It is a separate list from the port-forwarding page, and it denies inbound by default on almost every consumer router.", port, address))
		return res
	}
}

// familyVerdict collapses every ruleset covering one family into a single
// answer, so the two families can be compared in one line.
func familyVerdict(statuses []netprobe.FirewallStatus, family netprobe.AddrFamily) netprobe.Tristate {
	verdict := netprobe.Unknown
	for _, st := range statuses {
		if !st.Family.Covers(family) {
			continue
		}
		switch {
		case st.PortAllowed == netprobe.No && st.Active == netprobe.Yes:
			return netprobe.No
		case st.PortAllowed == netprobe.Yes && st.Active == netprobe.Yes:
			verdict = netprobe.Yes
		}
	}
	return verdict
}
