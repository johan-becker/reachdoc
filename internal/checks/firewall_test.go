package checks

import (
	"context"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func TestLocalFirewallBlockingPortFails(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
		Tool:               "ufw",
		Present:            true,
		Active:             netprobe.Yes,
		DefaultInboundDeny: netprobe.Yes,
		PortAllowed:        netprobe.No,
		Summary:            "ufw is active, denies incoming traffic by default, and has no rule for 8096/tcp.",
	}}}

	got := runLocalFirewall(context.Background(), env)

	wantStatus(t, got, StatusFail)
	// The fix must be the exact command, not a description of one.
	wantMentions(t, got, "ufw", "sudo ufw allow 8096/tcp")
}

func TestLocalFirewallAllowedPasses(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
		Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.Yes,
		Summary: "ufw is active and allows 8096/tcp from anywhere.",
	}}}

	got := runLocalFirewall(context.Background(), env)

	wantStatus(t, got, StatusPass)
	allowed, ok := got.Facts["port_allowed"].(map[string]string)
	if !ok || allowed["ufw"] != "yes" {
		t.Errorf("port_allowed fact = %v", got.Facts["port_allowed"])
	}
}

func TestLocalFirewallUnreadableStateOnlyWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
		Tool: "nftables", Present: true, PortAllowed: netprobe.Unknown,
		Summary: "The nftables ruleset could not be read; run reachdoc as root to inspect it.",
	}}}

	got := runLocalFirewall(context.Background(), env)

	// Guessing "the firewall did it" from a ruleset we could not read would
	// send people chasing the wrong thing.
	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "sudo", "nft add rule inet filter input tcp dport 8096 accept")
}

func TestLocalFirewallInactiveToolDoesNotBlock(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
		Tool: "ufw", Present: true, Active: netprobe.No, PortAllowed: netprobe.Yes,
		Summary: "ufw is installed but inactive, so it is not blocking anything.",
	}}}

	wantStatus(t, runLocalFirewall(context.Background(), env), StatusPass)
}

func TestLocalFirewallReportsEveryBlockingTool(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{
		{Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.No, Summary: "blocked"},
		{Tool: "firewalld", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.No, Summary: "blocked"},
	}}

	got := runLocalFirewall(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "sudo ufw allow 8096/tcp", "firewall-cmd --permanent --add-port=8096/tcp", "firewall-cmd --reload")
}

func TestLocalFirewallNothingInspectableWarnsWithOSGuidance(t *testing.T) {
	for _, tc := range []struct {
		goos   string
		expect string
	}{
		{"linux", "ufw status verbose"},
		{"darwin", "System Settings"},
		{"windows", "Get-NetFirewallProfile"},
		{"plan9", "reachdoc has no reader for this platform"},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			env := testEnv(t, "http://media.example.com:8096")
			env.GOOS = tc.goos
			env.Firewall = &fake.Firewall{Err: netprobe.ErrNotSupported}

			got := runLocalFirewall(context.Background(), env)

			wantStatus(t, got, StatusWarn)
			wantMentions(t, got, tc.expect)
		})
	}
}

func TestLocalFirewallSkipsRemoteTargets(t *testing.T) {
	env := testEnv(t, "45.83.12.9:8096")
	env.Interfaces = lanInterfaces()
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{
		{Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.No, Summary: "blocked"},
	}}

	got := runLocalFirewall(context.Background(), env)

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "not this machine")
}

func TestFirewallFixCoversEveryToolTheInspectorReports(t *testing.T) {
	tools := []string{"ufw", "firewalld", "nftables", "iptables", "pf", "macos-application-firewall", "windows-firewall"}
	for _, tool := range tools {
		if got := firewallFix(tool, 8096); len(got) == 0 {
			t.Errorf("firewallFix(%q) returned no remediation", tool)
		}
	}
}
