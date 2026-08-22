package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// LocalFirewall reads whatever local firewall the host runs and reports whether
// it lets the target port in.
//
// This check degrades to a warning rather than a failure whenever it cannot
// read the state: firewall inspection usually needs root, and claiming a
// firewall is the problem when it could not even be read would send people
// chasing the wrong thing.
func LocalFirewall() Check {
	return New("local_firewall", "Local firewall", runLocalFirewall)
}

func runLocalFirewall(ctx context.Context, env *Env) Result {
	port := env.Target.Port
	if local, known := targetIsThisHost(env); known && !local {
		return skip(fmt.Sprintf("%s is not this machine, so its local firewall cannot be inspected from here.", env.Target.Host))
	}
	if env.Firewall == nil {
		return warn("No firewall inspector was configured.").withFix(osFirewallGuidance(env.GOOS, port)...)
	}

	statuses, err := env.Firewall.Inspect(ctx, port, "tcp")
	if err != nil || len(statuses) == 0 {
		res := warn("No local firewall could be inspected on this host.").
			withDetail("Either none of the known firewall tools is installed, or reading their state needs privileges this process does not have.").
			withFix(osFirewallGuidance(env.GOOS, port)...).
			withFact("tools", []string{})
		return res.withErr(err)
	}

	var (
		blockers []netprobe.FirewallStatus
		allowers []netprobe.FirewallStatus
		unknowns []netprobe.FirewallStatus
		detail   []string
		tools    []string
		facts    = map[string]string{}
	)
	for _, st := range statuses {
		if !st.Family.Covers(netprobe.FamilyIPv4) {
			// An IPv6-only ruleset says nothing about IPv4, and letting it
			// stand for both is how one family's answer hides the other's.
			// The IPv6 firewall step reports those.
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
		case st.PortAllowed == netprobe.No:
			// The rules say the port is blocked but whether the tool is even
			// running could not be established. That is evidence, not proof.
			unknowns = append(unknowns, st)
		case st.PortAllowed == netprobe.Yes && st.Active == netprobe.Yes:
			allowers = append(allowers, st)
		case st.PortAllowed == netprobe.Unknown:
			unknowns = append(unknowns, st)
		}
	}

	res := Result{Detail: detail, Facts: map[string]any{"tools": tools, "port_allowed": facts}}
	if len(tools) == 0 {
		return res.
			withStatus(StatusWarn, fmt.Sprintf("Nothing on this host reports on inbound IPv4 TCP port %d.", port)).
			withDetail("Only IPv6 rulesets could be read. The IPv6 firewall step covers those; this one has nothing to go on.").
			withFix(osFirewallGuidance(env.GOOS, port)...)
	}
	switch {
	case len(blockers) > 0 && len(allowers) > 0:
		// Two tools looking at the same kernel state disagree. One of them is
		// reading a rule the other cannot see, and there is no way to tell
		// which from here, so say so rather than picking a side.
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The local firewall tools disagree about inbound TCP port %d: %s says it is allowed, %s says it is blocked.",
			port, joinStrings(toolNames(allowers)), joinStrings(toolNames(blockers)))
		res.Fix = append(res.Fix, "Check the rule lists by hand: the tools below are looking at the same host and reporting different things, so one of them is reading a rule the other cannot see.")
		for _, b := range blockers {
			res.Fix = append(res.Fix, firewallFix(b.Tool, port)...)
		}
	case len(blockers) > 0:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("The local firewall (%s) is blocking inbound TCP port %d.", strings.Join(toolNames(blockers), ", "), port)
		for _, b := range blockers {
			res.Fix = append(res.Fix, firewallFix(b.Tool, port)...)
		}
	case len(unknowns) > 0:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("The local firewall state for port %d could not be established with certainty.", port)
		res.Fix = append(res.Fix, "Re-run with sudo for a definite answer, or check the rule list by hand using the commands below.")
		for _, u := range unknowns {
			res.Fix = append(res.Fix, firewallFix(u.Tool, port)...)
		}
	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("The local firewall allows inbound TCP port %d.", port)
	}
	return res
}

func toolNames(statuses []netprobe.FirewallStatus) []string {
	out := make([]string, 0, len(statuses))
	for _, st := range statuses {
		out = append(out, st.Tool)
	}
	return out
}

// firewallFix returns the exact command that opens the port for a given tool.
func firewallFix(tool string, port int) []string {
	switch tool {
	case "ufw":
		return []string{fmt.Sprintf("sudo ufw allow %d/tcp", port)}
	case "firewalld":
		return []string{
			fmt.Sprintf("sudo firewall-cmd --permanent --add-port=%d/tcp", port),
			"sudo firewall-cmd --reload",
		}
	case "nftables":
		return []string{
			fmt.Sprintf("sudo nft add rule inet filter input tcp dport %d accept", port),
			"That rule is lost on reboot; add it to /etc/nftables.conf to keep it.",
		}
	case "iptables":
		return []string{
			fmt.Sprintf("sudo iptables -I INPUT -p tcp --dport %d -j ACCEPT", port),
			"That rule is lost on reboot; persist it with iptables-save or the iptables-persistent package.",
		}
	case "ip6tables":
		return []string{
			fmt.Sprintf("sudo ip6tables -I INPUT -p tcp --dport %d -j ACCEPT", port),
			"That rule is lost on reboot; persist it with ip6tables-save or the iptables-persistent package.",
		}
	case "pf":
		return []string{
			fmt.Sprintf("Add to /etc/pf.conf:  pass in proto tcp from any to any port %d", port),
			"sudo pfctl -f /etc/pf.conf",
		}
	case "macos-application-firewall":
		return []string{
			"The macOS firewall allows or blocks whole applications, not ports. Approve the service's binary:",
			"sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /path/to/your/binary",
			"sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp /path/to/your/binary",
		}
	case "windows-firewall":
		return []string{
			fmt.Sprintf(`New-NetFirewallRule -DisplayName "Allow TCP %d" -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow`, port, port),
			"Run that in an elevated PowerShell. Check that the rule's profile matches how Windows has classified the network (Private or Public).",
		}
	default:
		return nil
	}
}

// osFirewallGuidance is what to suggest when nothing could be inspected.
func osFirewallGuidance(goos string, port int) []string {
	switch goos {
	case "linux":
		return []string{
			"Check by hand, whichever of these exists: sudo ufw status verbose, sudo firewall-cmd --list-all, sudo nft list ruleset, sudo iptables -S.",
			fmt.Sprintf("If one of them is active and has no rule for port %d, that is very likely the problem.", port),
		}
	case "darwin":
		return []string{
			"Check System Settings > Network > Firewall. macOS filters by application, so a binary that was never approved is blocked even though the port is free.",
			"sudo pfctl -s info also shows whether pf is enabled.",
		}
	case "windows":
		return []string{
			"Run in an elevated PowerShell: Get-NetFirewallProfile | Select-Object Name, Enabled",
			fmt.Sprintf(`Get-NetFirewallRule -Direction Inbound | Where-Object Enabled -eq True | Get-NetFirewallPortFilter | Where-Object LocalPort -eq %d`, port),
		}
	default:
		return []string{"Check the host's packet filter by hand; reachdoc has no reader for this platform."}
	}
}
