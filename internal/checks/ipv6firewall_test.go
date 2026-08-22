package checks

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func ipv6FirewallEnv(t *testing.T, statuses ...netprobe.FirewallStatus) *Env {
	t.Helper()
	env := testEnv(t, "http://media.example.com:8096")
	env.State.GlobalV6 = []netip.Addr{netip.MustParseAddr("2a02:8071:3d1:1a00::50")}
	env.Firewall = &fake.Firewall{List: statuses}
	return env
}

func v4Allowed() netprobe.FirewallStatus {
	return netprobe.FirewallStatus{
		Tool: "iptables", Present: true, Family: netprobe.FamilyIPv4,
		Active: netprobe.Yes, PortAllowed: netprobe.Yes,
		Summary: "The iptables INPUT policy is ACCEPT and nothing blocks this port.",
	}
}

func v6Blocked() netprobe.FirewallStatus {
	return netprobe.FirewallStatus{
		Tool: "ip6tables", Present: true, Family: netprobe.FamilyIPv6,
		Active: netprobe.Yes, PortAllowed: netprobe.No, DefaultInboundDeny: netprobe.Yes,
		Summary: "The ip6tables INPUT policy is DROP and no rule in any chain it reaches accepts 8096/tcp.",
	}
}

// The whole point: an open IPv4 forward must never stand in for a closed IPv6
// firewall.
func TestIPv6FirewallFailsWhenOnlyIPv4IsOpen(t *testing.T) {
	env := ipv6FirewallEnv(t, v4Allowed(), v6Blocked())

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got,
		"ip6tables",
		"blocks inbound tcp port 8096",
		"no nat and no port forward",
		"ipv4 allows this port",
		"sudo ip6tables -I INPUT -p tcp --dport 8096 -j ACCEPT",
		"router's ipv6 firewall",
	)
	if got.Facts["ipv4_verdict"] != "yes" || got.Facts["ipv6_verdict"] != "no" {
		t.Errorf("verdicts = %v / %v, want yes / no", got.Facts["ipv4_verdict"], got.Facts["ipv6_verdict"])
	}
}

// And the IPv4 step must not report on the IPv6 ruleset either.
func TestLocalFirewallIgnoresTheIPv6Ruleset(t *testing.T) {
	env := ipv6FirewallEnv(t, v4Allowed(), v6Blocked())

	got := runLocalFirewall(context.Background(), env)

	wantStatus(t, got, StatusPass)
	tools, _ := got.Facts["tools"].([]string)
	for _, tool := range tools {
		if tool == "ip6tables" {
			t.Errorf("the IPv4 firewall step reported on %q", tool)
		}
	}
}

func TestLocalFirewallWarnsWhenOnlyIPv6RulesetsAnswered(t *testing.T) {
	env := ipv6FirewallEnv(t, v6Blocked())

	got := runLocalFirewall(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "nothing on this host reports on inbound ipv4")
}

func TestIPv6FirewallPassesAndPointsAtTheRouter(t *testing.T) {
	env := ipv6FirewallEnv(t, netprobe.FirewallStatus{
		Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.Yes,
		Summary: "ufw is active and allows 8096/tcp from anywhere.",
	})

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusPass)
	// ufw writes both families from one rule, so it counts for IPv6 too.
	wantMentions(t, got, "allows inbound tcp port 8096", "no port forwarding at all", "router's ipv6 firewall")
}

func TestIPv6FirewallWarnsWhenTheRulesetCannotBeRead(t *testing.T) {
	env := ipv6FirewallEnv(t, netprobe.FirewallStatus{
		Tool: "ip6tables", Present: true, Family: netprobe.FamilyIPv6,
		PortAllowed: netprobe.Unknown,
		Summary:     "The ip6tables ruleset could not be read; run reachdoc as root to inspect it.",
	})

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "could not be established", "sudo")
}

func TestIPv6FirewallWarnsWhenNothingCoversIPv6(t *testing.T) {
	env := ipv6FirewallEnv(t, v4Allowed())

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "unread rather than open")
}

func TestIPv6FirewallSkipsAHostWithoutGlobalIPv6(t *testing.T) {
	env := ipv6FirewallEnv(t, v6Blocked())
	env.State.GlobalV6 = nil

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "no inbound ipv6 path to filter")
}

func TestIPv6FirewallSkipsForAnotherMachine(t *testing.T) {
	env := ipv6FirewallEnv(t, v6Blocked())
	env.Target.Host = "203.0.113.7"
	env.Target.IP = netip.MustParseAddr("203.0.113.7")
	env.Interfaces = lanInterfaces()

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusSkip)
}

func TestIPv6FirewallWarnsWhenInspectionFails(t *testing.T) {
	env := ipv6FirewallEnv(t)
	env.Firewall = &fake.Firewall{Err: errors.New("operation not permitted")}

	got := runIPv6Firewall(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "could not be inspected", "ip6tables")
}

func TestFamilyVerdict(t *testing.T) {
	statuses := []netprobe.FirewallStatus{v4Allowed(), v6Blocked()}
	if got := familyVerdict(statuses, netprobe.FamilyIPv4); got != netprobe.Yes {
		t.Errorf("IPv4 verdict = %s, want yes", got)
	}
	if got := familyVerdict(statuses, netprobe.FamilyIPv6); got != netprobe.No {
		t.Errorf("IPv6 verdict = %s, want no", got)
	}
	if got := familyVerdict(nil, netprobe.FamilyIPv6); got != netprobe.Unknown {
		t.Errorf("an empty set verdict = %s, want unknown", got)
	}
}

func TestAddrFamilyCovers(t *testing.T) {
	if !netprobe.FamilyBoth.Covers(netprobe.FamilyIPv4) || !netprobe.FamilyBoth.Covers(netprobe.FamilyIPv6) {
		t.Error("a ruleset covering both families answers for both")
	}
	if netprobe.FamilyIPv4.Covers(netprobe.FamilyIPv6) {
		t.Error("an IPv4 ruleset must never answer for IPv6")
	}
}
