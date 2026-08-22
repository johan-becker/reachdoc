package netprobe

import (
	"context"
	"strings"
	"testing"
)

const ufwActiveAllowed = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
8096/tcp                   ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
8096/tcp (v6)              ALLOW IN    Anywhere (v6)
`

const ufwActiveNoRule = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`

const ufwLANOnly = `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
8096                       ALLOW IN    192.168.0.0/16
`

const ufwDenied = `Status: active
Default: allow (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
8096/tcp                   DENY IN     Anywhere
`

const ufwInactive = `Status: inactive
`

func TestParseUFW(t *testing.T) {
	tests := []struct {
		name        string
		text        string
		wantActive  Tristate
		wantAllowed Tristate
		wantDeny    Tristate
	}{
		{"active with a matching rule", ufwActiveAllowed, Yes, Yes, Yes},
		{"active without a rule", ufwActiveNoRule, Yes, No, Yes},
		{"allowed from the LAN only", ufwLANOnly, Yes, Unknown, Yes},
		{"explicit deny", ufwDenied, Yes, No, No},
		{"inactive", ufwInactive, No, Yes, Unknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseUFW(tc.text, 8096, "tcp")
			if got.Active != tc.wantActive {
				t.Errorf("Active = %v, want %v", got.Active, tc.wantActive)
			}
			if got.PortAllowed != tc.wantAllowed {
				t.Errorf("PortAllowed = %v, want %v", got.PortAllowed, tc.wantAllowed)
			}
			if got.DefaultInboundDeny != tc.wantDeny {
				t.Errorf("DefaultInboundDeny = %v, want %v", got.DefaultInboundDeny, tc.wantDeny)
			}
			if got.Summary == "" {
				t.Error("summary is empty")
			}
		})
	}
}

func TestParseUFWServiceProfile(t *testing.T) {
	text := `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
OpenSSH                    ALLOW IN    Anywhere
`
	if got := ParseUFW(text, 22, "tcp"); got.PortAllowed != Yes {
		t.Fatalf("PortAllowed = %v, want the OpenSSH profile to cover 22/tcp", got.PortAllowed)
	}
	if got := ParseUFW(text, 8096, "tcp"); got.PortAllowed != No {
		t.Fatalf("PortAllowed = %v, want 8096 to remain blocked", got.PortAllowed)
	}
}

const firewalldListAll = `public (active)
  target: default
  icmp-block-inversion: no
  interfaces: enp3s0
  sources:
  services: dhcpv6-client ssh
  ports: 8096/tcp 32400/tcp
  protocols:
  forward: yes
  masquerade: no
  forward-ports:
  source-ports:
  icmp-blocks:
  rich rules:
`

func TestParseFirewalld(t *testing.T) {
	got := ParseFirewalld("running\n", firewalldListAll, 8096, "tcp")
	if got.Active != Yes || got.PortAllowed != Yes {
		t.Fatalf("got %+v, want an active firewalld that allows the port", got)
	}
	if !strings.Contains(got.Summary, "public") {
		t.Errorf("summary %q should name the zone", got.Summary)
	}

	got = ParseFirewalld("running\n", firewalldListAll, 8443, "tcp")
	if got.PortAllowed != No || got.DefaultInboundDeny != Yes {
		t.Fatalf("got %+v, want an unlisted port to be reported as blocked", got)
	}

	got = ParseFirewalld("running\n", firewalldListAll, 22, "tcp")
	if got.PortAllowed != Yes {
		t.Fatalf("got %+v, want the ssh service to cover port 22", got)
	}

	got = ParseFirewalld("not running\n", "FirewallD is not running\n", 8096, "tcp")
	if got.Active != No || got.PortAllowed != Yes {
		t.Fatalf("got %+v, want a stopped firewalld to block nothing", got)
	}
}

const nftRuleset = `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif "lo" accept
		tcp dport 22 accept
		tcp dport { 80, 443 } accept
		tcp dport 9000-9100 accept
		tcp dport 8096 drop
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

func TestParseNFTables(t *testing.T) {
	tests := []struct {
		port int
		want Tristate
		why  string
	}{
		{22, Yes, "explicitly accepted"},
		{443, Yes, "accepted through a set"},
		{9050, Yes, "accepted through a range"},
		{8096, No, "explicitly dropped"},
		{5000, No, "not mentioned, and the chain policy is drop"},
	}
	for _, tc := range tests {
		got := ParseNFTables(nftRuleset, tc.port, "tcp")
		if got.PortAllowed != tc.want {
			t.Errorf("port %d: PortAllowed = %v, want %v (%s)", tc.port, got.PortAllowed, tc.want, tc.why)
		}
		if got.DefaultInboundDeny != Yes {
			t.Errorf("port %d: DefaultInboundDeny = %v, want yes", tc.port, got.DefaultInboundDeny)
		}
	}
}

func TestParseNFTablesEmptyAndDenied(t *testing.T) {
	if got := ParseNFTables("", 8096, "tcp"); got.PortAllowed != Yes || got.Active != No {
		t.Errorf("empty ruleset: got %+v, want inactive and not blocking", got)
	}
	if got := ParseNFTables("Error: Operation not permitted", 8096, "tcp"); got.PortAllowed != Unknown {
		t.Errorf("unreadable ruleset: got %+v, want unknown", got)
	}
	accept := `table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}
}
`
	if got := ParseNFTables(accept, 8096, "tcp"); got.PortAllowed != Yes || got.DefaultInboundDeny != No {
		t.Errorf("policy accept: got %+v, want the port treated as open", got)
	}
}

const iptablesSave = `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 8096 -j REJECT --reject-with icmp-port-unreachable
`

func TestParseIPTables(t *testing.T) {
	tests := []struct {
		port int
		want Tristate
	}{
		{22, Yes},
		{443, Yes},
		{8096, No},
		{5000, No},
	}
	for _, tc := range tests {
		got := ParseIPTables(iptablesSave, tc.port, "tcp")
		if got.PortAllowed != tc.want {
			t.Errorf("port %d: PortAllowed = %v, want %v", tc.port, got.PortAllowed, tc.want)
		}
	}
	if got := ParseIPTables("iptables: Permission denied (you must be root)", 22, "tcp"); got.PortAllowed != Unknown {
		t.Errorf("unreadable ruleset: got %+v, want unknown", got)
	}
	accept := "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n"
	if got := ParseIPTables(accept, 8096, "tcp"); got.PortAllowed != Yes {
		t.Errorf("policy accept: got %+v, want the port treated as open", got)
	}
}

func TestParsePF(t *testing.T) {
	enabled := "Status: Enabled for 4 days 02:11:55           Debug: Urgent\n"
	disabled := "Status: Disabled                              Debug: Urgent\n"
	rules := `scrub-anchor "com.apple/*" all fragment reassemble
block drop in all
pass in proto tcp from any to any port = 22 flags S/SA keep state
block drop in proto tcp from any to any port = 8096
`
	if got := ParsePF(disabled, "", 8096, "tcp"); got.Active != No || got.PortAllowed != Yes {
		t.Errorf("disabled pf: got %+v", got)
	}
	if got := ParsePF(enabled, rules, 22, "tcp"); got.PortAllowed != Yes {
		t.Errorf("passed port: got %+v", got)
	}
	if got := ParsePF(enabled, rules, 8096, "tcp"); got.PortAllowed != No {
		t.Errorf("blocked port: got %+v", got)
	}
	if got := ParsePF(enabled, "block drop in all\n", 8096, "tcp"); got.PortAllowed != No {
		t.Errorf("default deny: got %+v", got)
	}
	if got := ParsePF("pfctl: Operation not permitted", "", 8096, "tcp"); got.PortAllowed != Unknown {
		t.Errorf("unreadable: got %+v", got)
	}
	permissive := ParsePF(enabled, "scrub-anchor \"com.apple/*\" all fragment reassemble\n", 8096, "tcp")
	if permissive.PortAllowed != Unknown || len(permissive.Notes) == 0 {
		t.Errorf("macOS default ruleset: got %+v, want unknown with an explanatory note", permissive)
	}
}

func TestParseMacAppFirewall(t *testing.T) {
	on := ParseMacAppFirewall("Firewall is enabled. (State = 1)\n")
	if on.Active != Yes || on.PortAllowed != Unknown || len(on.Notes) == 0 {
		t.Errorf("enabled: got %+v", on)
	}
	off := ParseMacAppFirewall("Firewall is disabled. (State = 0)\n")
	if off.Active != No || off.PortAllowed != Yes {
		t.Errorf("disabled: got %+v", off)
	}
	unknown := ParseMacAppFirewall("")
	if unknown.PortAllowed != Unknown {
		t.Errorf("empty: got %+v", unknown)
	}
}

const netshAllProfiles = `
Domain Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Firewall Policy                       BlockInbound,AllowOutbound

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
`

func TestParseWindowsFirewall(t *testing.T) {
	got := ParseWindowsFirewall(netshAllProfiles)
	if got.Active != Yes || got.DefaultInboundDeny != Yes || got.PortAllowed != Unknown {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got.Summary, "Private") || !strings.Contains(got.Summary, "Public") {
		t.Errorf("summary %q should name the profiles that are on", got.Summary)
	}
	allOff := strings.ReplaceAll(netshAllProfiles, "ON", "OFF")
	if got := ParseWindowsFirewall(allOff); got.Active != No || got.PortAllowed != Yes {
		t.Errorf("all profiles off: got %+v", got)
	}
}

func TestPortMatches(t *testing.T) {
	tests := []struct {
		spec  string
		port  int
		proto string
		want  bool
	}{
		{"8096", 8096, "tcp", true},
		{"8096/tcp", 8096, "tcp", true},
		{"8096/udp", 8096, "tcp", false},
		{"8000:9000/tcp", 8096, "tcp", true},
		{"8000:9000/tcp", 9001, "tcp", false},
		{"9000-9100", 9050, "tcp", true},
		{"9000-9100", 8999, "tcp", false},
		{"", 8096, "tcp", false},
		{"nonsense", 8096, "tcp", false},
		{"80,443", 443, "tcp", false},
	}
	for _, tc := range tests {
		if got := PortMatches(tc.spec, tc.port, tc.proto); got != tc.want {
			t.Errorf("PortMatches(%q, %d, %q) = %v, want %v", tc.spec, tc.port, tc.proto, got, tc.want)
		}
	}
}

func TestSystemFirewallLinux(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"ufw": "/usr/sbin/ufw", "nft": "/usr/sbin/nft"},
		out: map[string][]byte{
			"ufw status verbose": []byte(ufwActiveNoRule),
			"nft list ruleset":   []byte(nftRuleset),
		},
	}
	fw := &SystemFirewall{GOOS: "linux", Cmd: cmd}
	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d statuses, want one per detected tool", len(got))
	}
	if got[0].Tool != "ufw" || got[0].PortAllowed != No {
		t.Errorf("ufw status = %+v", got[0])
	}
	if got[1].Tool != "nftables" || got[1].PortAllowed != No {
		t.Errorf("nftables status = %+v", got[1])
	}
}

func TestSystemFirewallNothingInstalled(t *testing.T) {
	fw := &SystemFirewall{GOOS: "linux", Cmd: &stubCommander{}}
	if _, err := fw.Inspect(context.Background(), 8096, "tcp"); err == nil {
		t.Fatal("expected an error when no firewall tool is present")
	}
	fw = &SystemFirewall{GOOS: "plan9", Cmd: &stubCommander{}}
	if _, err := fw.Inspect(context.Background(), 8096, "tcp"); err == nil {
		t.Fatal("expected an error on an unsupported platform")
	}
}

func TestSystemFirewallDarwin(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{
			"pfctl": "/sbin/pfctl",
			"/usr/libexec/ApplicationFirewall/socketfilterfw": "/usr/libexec/ApplicationFirewall/socketfilterfw",
		},
		out: map[string][]byte{
			"pfctl -s info": []byte("Status: Enabled for 4 days 02:11:55\n"),
			"/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate": []byte("Firewall is enabled. (State = 1)\n"),
		},
	}
	fw := &SystemFirewall{GOOS: "darwin", Cmd: cmd}
	got, err := fw.Inspect(context.Background(), 8096, "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0].Tool != "pf" || got[1].Tool != "macos-application-firewall" {
		t.Fatalf("got %+v", got)
	}
}
